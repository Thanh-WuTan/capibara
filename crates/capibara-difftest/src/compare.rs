//! Comparison of one instruction.

use capibara_ir::{Lifter, Stop};
use capibara_sleigh::Sleigh;
use iced_x86::{
    Decoder, DecoderOptions, FormatMnemonicOptions, Formatter, IntelFormatter, Mnemonic, OpKind,
    Register,
};
use serde::Serialize;

use crate::{Class, Example};

/// The longest x86 instruction is 15 bytes. Both decoders get one more byte
/// than that, so that an instruction that Sleigh decodes as longer than the
/// limit shows up as a disagreement instead of as truncation.
const WINDOW: usize = 16;

/// The processor mode to decode in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bitness {
    /// 32-bit protected mode.
    Bits32,
    /// 64-bit long mode.
    Bits64,
}

impl Bitness {
    /// Returns 32 or 64.
    pub fn bits(self) -> u32 {
        match self {
            Bitness::Bits32 => 32,
            Bitness::Bits64 => 64,
        }
    }
}

/// What disagreed, in the order that the comparison checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    /// iced-x86 decodes the bytes and Sleigh doesn't.
    SleighRejects,
    /// Sleigh decodes the bytes and iced-x86 doesn't.
    IcedRejects,
    /// The decoders disagree on the length.
    Length,
    /// Sleigh's lifter and its disassembler disagree on the length. This
    /// points to a bug in the bridge.
    LiftLength,
    /// The decoders disagree on the mnemonic.
    Mnemonic,
    /// A register that iced-x86 reports doesn't appear in Sleigh's
    /// operands.
    Operands,
    /// The decoders disagree on the target of a relative branch.
    BranchTarget,
}

impl DiffKind {
    /// Returns the name used in class keys.
    pub fn name(self) -> &'static str {
        match self {
            DiffKind::SleighRejects => "sleigh_rejects",
            DiffKind::IcedRejects => "iced_rejects",
            DiffKind::Length => "length",
            DiffKind::LiftLength => "lift_length",
            DiffKind::Mnemonic => "mnemonic",
            DiffKind::Operands => "operands",
            DiffKind::BranchTarget => "branch_target",
        }
    }
}

/// The result of comparing one instruction.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// Both decoders reject the bytes.
    BothInvalid,
    /// Both decoders agree.
    Agree {
        /// The instruction length.
        length: usize,
    },
    /// The decoders disagree.
    Disagree {
        /// The class of the disagreement.
        class: Class,
        /// The instruction, for the report.
        example: Example,
        /// How far a sweep should move on.
        advance: usize,
    },
}

impl Outcome {
    /// Returns how many bytes a sweep should move on after this
    /// instruction.
    pub fn advance(&self) -> usize {
        match self {
            Outcome::BothInvalid => 1,
            Outcome::Agree { length } => *length,
            Outcome::Disagree { advance, .. } => *advance,
        }
    }
}

/// An instruction as iced-x86 decodes it.
struct IcedView {
    length: usize,
    mnemonic: String,
    registers: Vec<String>,
    branch_target: Option<u64>,
    text: String,
}

/// An instruction as Sleigh decodes it.
struct SleighView {
    length: usize,
    mnemonic: String,
    operands: String,
}

impl SleighView {
    fn text(&self) -> String {
        format!("{} {}", self.mnemonic, self.operands)
            .trim()
            .to_string()
    }
}

/// Decoder options that let iced-x86 decode instructions that only old or
/// discontinued processors have: MPX, the 386 and 486 test registers, old
/// x87 instructions, LOADALL, and others.
const OBSOLETE: u32 = DecoderOptions::UMOV
    | DecoderOptions::XBTS
    | DecoderOptions::CMPXCHG486A
    | DecoderOptions::OLD_FPU
    | DecoderOptions::PCOMMIT
    | DecoderOptions::LOADALL286
    | DecoderOptions::LOADALL386
    | DecoderOptions::CL1INVMB
    | DecoderOptions::MOV_TR
    | DecoderOptions::JMPE
    | DecoderOptions::MPX;

/// Ways to make iced-x86 decode more, in the order tried, with the tag
/// that a disagreement gets if iced-x86 then agrees with Sleigh.
const RETRIES: &[(&str, u32)] = &[
    // Sleigh decodes an instruction that only old processors have.
    ("obsolete", OBSOLETE),
    // Sleigh follows AMD processors where they differ from Intel ones.
    ("amd", DecoderOptions::AMD),
    // Sleigh skips a validity check that processors make, such as
    // rejecting LOCK on an instruction that can't be locked.
    ("lax", DecoderOptions::NO_INVALID_CHECK),
];

/// Compares the decoding of the instruction at the start of `bytes`.
///
/// When the decoders disagree, the comparison looks for the cause, and
/// the class of the disagreement gets a tag after `@` that names it:
///
/// 1. If the instruction has an unusual combination of prefixes, the
///    comparison runs again with the prefixes reduced to what a processor
///    acts on. If the decoders then agree, the tag names the prefix quirk.
///    Otherwise the reduced instruction is used from here on.
/// 2. If removing one prefix, or every legacy prefix, explains the
///    disagreement, the tag says how; see [`single_prefix_cause`].
/// 3. If changing up to three fields of a VEX or EVEX prefix explains the
///    disagreement, the tag is `vex_field` or `evex_field`; see
///    [`vector_field_cause`].
/// 4. If setting the mod field of the ModRM byte to 11 explains the
///    disagreement, the tag is `modrm_mod`; see [`modrm_cause`].
/// 5. The comparison runs again with each entry of [`RETRIES`]. If iced-x86
///    then agrees with Sleigh, the tag is the entry's name.
/// 6. If the instruction exists only outside 64-bit mode, the tag is
///    `not_in_64bit`; see [`not_in_64_bit_mode`].
/// 7. If Sleigh drops R12D as a SIB index under an address-size prefix,
///    the tag is `r12_index`; see [`r12_index`].
/// 8. Otherwise, instructions in the VEX, EVEX, XOP, or 3DNow! encodings
///    get the encoding as their tag.
pub fn compare(sleigh: &mut Sleigh, bitness: Bitness, address: u64, bytes: &[u8]) -> Outcome {
    let outcome = compare_once(sleigh, bitness, address, bytes, DecoderOptions::NONE);
    let Outcome::Disagree {
        class,
        example,
        advance,
    } = outcome
    else {
        return outcome;
    };
    let tagged = |class: Class, tag: Option<&str>| {
        let mnemonic = match tag {
            Some(tag) => format!("{}@{tag}", class.mnemonic),
            None => class.mnemonic,
        };
        Outcome::Disagree {
            class: Class {
                bits: class.bits,
                kind: class.kind,
                mnemonic,
            },
            example: example.clone(),
            advance,
        }
    };

    // A reduction counts only if iced-x86 decodes the reduced bytes exactly
    // as it decoded the original ones, which shows that the removed
    // prefixes changed nothing for the processor.
    // Fewer prefix bytes would move the end of the instruction and with it
    // every relative branch target, so the shorter instruction is decoded
    // at a higher address that keeps its end in place.
    let shifted = |shorter: &[u8]| address.wrapping_add((bytes.len() - shorter.len()) as u64);
    let reduction = reduce_prefixes(bitness, bytes).filter(|(_, reduced)| {
        let original = decode_iced(bitness, address, bytes, DecoderOptions::NONE);
        let reduced = decode_iced(bitness, shifted(reduced), reduced, DecoderOptions::NONE);
        match (original, reduced) {
            (Some(a), Some(b)) => {
                a.mnemonic == b.mnemonic
                    && a.registers == b.registers
                    && a.branch_target == b.branch_target
                    && strip_prefix_words(&a.text) == strip_prefix_words(&b.text)
            }
            (None, None) => true,
            _ => false,
        }
    });
    let (cause_bytes, cause_address, cause_class) = match reduction {
        Some((quirk, reduced)) => {
            let reduced_address = shifted(&reduced);
            match compare_once(
                sleigh,
                bitness,
                reduced_address,
                &reduced,
                DecoderOptions::NONE,
            ) {
                Outcome::Disagree { class, .. } => (reduced, reduced_address, class),
                _ => return tagged(class, Some(quirk)),
            }
        }
        None => (bytes.to_vec(), address, class),
    };
    let address = cause_address;
    if let Some(tag) = single_prefix_cause(sleigh, bitness, address, &cause_bytes) {
        return tagged(cause_class, Some(tag));
    }
    if let Some(tag) = vector_field_cause(sleigh, bitness, address, &cause_bytes) {
        return tagged(cause_class, Some(tag));
    }
    if let Some(tag) = modrm_cause(sleigh, bitness, address, &cause_bytes) {
        return tagged(cause_class, Some(tag));
    }
    for &(tag, options) in RETRIES {
        if let Outcome::Agree { .. } = compare_once(sleigh, bitness, address, &cause_bytes, options)
        {
            return tagged(cause_class, Some(tag));
        }
    }
    if not_in_64_bit_mode(sleigh, bitness, address, &cause_bytes) {
        return tagged(cause_class, Some("not_in_64bit"));
    }
    if r12_index(sleigh, bitness, address, &cause_bytes) {
        return tagged(cause_class, Some("r12_index"));
    }
    let encoding = encoding_family(bitness, &cause_bytes);
    tagged(cause_class, encoding)
}

/// Returns a short name for a prefix byte, for tags.
fn prefix_name(byte: u8) -> &'static str {
    match byte {
        0x66 => "66",
        0x67 => "67",
        0xf0 => "lock",
        0xf2 => "f2",
        0xf3 => "f3",
        0x40..=0x4f => "rex",
        _ => "segment",
    }
}

/// Removes one prefix at a time and looks for one that explains the
/// disagreement:
///
/// - `ignored_<prefix>`: iced-x86 decodes the instruction the same way
///   without the prefix, so the processor ignores it, and without it the
///   decoders agree. Sleigh mishandles a prefix that has no effect.
/// - `invalid_with_<prefix>`: iced-x86 rejects the instruction, and without
///   the prefix it accepts it and agrees with Sleigh, which decoded the
///   instruction the same way with or without the prefix. The prefix makes
///   the instruction invalid, and Sleigh ignores it.
fn single_prefix_cause(
    sleigh: &mut Sleigh,
    bitness: Bitness,
    address: u64,
    bytes: &[u8],
) -> Option<&'static str> {
    let prefixes = scan_prefixes(bitness, bytes);
    let original = decode_iced(bitness, address, bytes, DecoderOptions::NONE);
    let original_sleigh = sleigh.disassemble(address, bytes).ok();
    let same_sleigh = |sleigh: &mut Sleigh, at: u64, other: &[u8]| {
        sleigh.disassemble(at, other).ok().is_some_and(|asm| {
            original_sleigh.as_ref().is_some_and(|first| {
                first.mnemonic == asm.mnemonic && first.operands == asm.operands
            })
        })
    };
    // If iced-x86 rejects the instruction, try it without any legacy
    // prefix: processors may reject a combination that no single prefix
    // explains, such as 66 and F3 on EMMS.
    if original.is_none() && prefixes.legacy.len() > 1 {
        let without: Vec<u8> = bytes[..prefixes.length]
            .iter()
            .copied()
            .filter(|byte| !LEGACY_PREFIXES.contains(byte))
            .chain(bytes[prefixes.length..].iter().copied())
            .collect();
        let at = address.wrapping_add((bytes.len() - without.len()) as u64);
        if matches!(
            compare_once(sleigh, bitness, at, &without, DecoderOptions::NONE),
            Outcome::Agree { .. }
        ) && same_sleigh(sleigh, at, &without)
        {
            return Some("invalid_with_prefixes");
        }
    }
    // Without one byte, the instruction is decoded one address higher, so
    // that its end and its relative branch targets stay in place.
    let later = address.wrapping_add(1);
    for index in 0..prefixes.length {
        let mut removed = bytes.to_vec();
        let byte = removed.remove(index);
        if !matches!(
            compare_once(sleigh, bitness, later, &removed, DecoderOptions::NONE),
            Outcome::Agree { .. }
        ) {
            continue;
        }
        let without = decode_iced(bitness, later, &removed, DecoderOptions::NONE);
        match (&original, &without) {
            (Some(a), Some(b))
                if a.mnemonic == b.mnemonic
                    && a.registers == b.registers
                    && a.branch_target == b.branch_target
                    && strip_prefix_words(&a.text) == strip_prefix_words(&b.text) =>
            {
                return Some(match prefix_name(byte) {
                    "66" => "ignored_66",
                    "67" => "ignored_67",
                    "lock" => "ignored_lock",
                    "f2" => "ignored_f2",
                    "f3" => "ignored_f3",
                    "rex" => "ignored_rex",
                    _ => "ignored_segment",
                });
            }
            (None, Some(_)) if same_sleigh(sleigh, later, &removed) => {
                return Some(match prefix_name(byte) {
                    "66" => "invalid_with_66",
                    "67" => "invalid_with_67",
                    "lock" => "invalid_with_lock",
                    "f2" => "invalid_with_f2",
                    "f3" => "invalid_with_f3",
                    "rex" => "invalid_with_rex",
                    _ => "invalid_with_segment",
                });
            }
            _ => {}
        }
    }
    None
}

/// Changes up to three fields of a VEX or EVEX prefix and looks for changes
/// after which the decoders agree on the same instruction. The
/// instruction must keep its mnemonic: the one iced-x86 gave the original
/// bytes, or the one Sleigh gave them if iced-x86 rejected them.
///
/// The fields are the ones that processors ignore or restrict: the vector
/// length (L and L'L), the W bit, an unused vvvv, the top register bits
/// that 32-bit mode ignores, and, for EVEX, zeroing, broadcast, and V'.
/// The tag doesn't say which field it was; the class kind says whether
/// Sleigh rejects a value that processors accept or ignore, accepts a value
/// that processors reject, or reads a bit that processors ignore.
fn vector_field_cause(
    sleigh: &mut Sleigh,
    bitness: Bitness,
    address: u64,
    bytes: &[u8],
) -> Option<&'static str> {
    let prefixes = scan_prefixes(bitness, bytes);
    let at = prefixes.length;
    let family = encoding_family(bitness, bytes)?;
    // Each change is (byte index after the prefixes, bits to clear, bits to
    // set). Up to three changes are combined, because invalid encodings
    // often break more than one rule.
    let mut changes: Vec<(usize, u8, u8)> = Vec::new();
    let mut change = |index: usize, clear: u8, set: u8| changes.push((index, clear, set));
    let bits32 = bitness == Bitness::Bits32;
    match (family, bytes[at]) {
        ("vex", 0xc5) => {
            change(1, 0x04, 0x00);
            change(1, 0x00, 0x04);
            change(1, 0x00, 0x78);
            if bits32 {
                change(1, 0x00, 0x40);
            }
        }
        ("vex", _) => {
            change(2, 0x04, 0x00);
            change(2, 0x00, 0x04);
            change(2, 0x80, 0x00);
            change(2, 0x00, 0x80);
            change(2, 0x00, 0x78);
            if bits32 {
                change(2, 0x00, 0x40);
                change(1, 0x00, 0xe0);
            }
        }
        ("evex", _) => {
            change(3, 0x80, 0x00);
            change(3, 0x60, 0x00);
            change(3, 0x60, 0x20);
            change(3, 0x60, 0x40);
            change(3, 0x10, 0x00);
            change(3, 0x00, 0x10);
            change(3, 0x00, 0x08);
            change(2, 0x80, 0x00);
            change(2, 0x00, 0x80);
            change(2, 0x00, 0x78);
            if bits32 {
                change(2, 0x00, 0x40);
                change(1, 0x00, 0xf0);
            }
        }
        _ => return None,
    }
    let apply = |picked: &[&(usize, u8, u8)]| -> Option<Vec<u8>> {
        let mut changed = bytes.to_vec();
        for &&(index, clear, set) in picked {
            let byte = changed.get_mut(at + index)?;
            *byte = (*byte & !clear) | set;
        }
        (changed != bytes).then_some(changed)
    };
    let mut variants: Vec<Vec<u8>> = Vec::new();
    for a in &changes {
        variants.extend(apply(&[a]));
    }
    for (i, a) in changes.iter().enumerate() {
        for b in &changes[i + 1..] {
            variants.extend(apply(&[a, b]));
        }
    }
    for (i, a) in changes.iter().enumerate() {
        for (j, b) in changes.iter().enumerate().skip(i + 1) {
            for c in &changes[j + 1..] {
                variants.extend(apply(&[a, b, c]));
            }
        }
    }
    variants.dedup();
    let wanted = match decode_iced(bitness, address, bytes, DecoderOptions::NONE) {
        Some(iced) => canonical(&iced.mnemonic),
        None => canonical(&sleigh_mnemonic(
            &sleigh.disassemble(address, bytes).ok()?.mnemonic,
        )),
    };
    for variant in variants {
        let agrees = matches!(
            compare_once(sleigh, bitness, address, &variant, DecoderOptions::NONE),
            Outcome::Agree { .. }
        );
        let same = decode_iced(bitness, address, &variant, DecoderOptions::NONE)
            .is_some_and(|iced| canonical(&iced.mnemonic) == wanted);
        if agrees && same {
            return Some(if family == "vex" {
                "vex_field"
            } else {
                "evex_field"
            });
        }
    }
    None
}

/// Returns the offset of the ModRM byte of an instruction, for the opcode
/// maps where every instruction has one: 0F 38, 0F 3A, VEX, and EVEX, and
/// the 0F map for the opcodes that this check needs. Returns `None` for
/// other instructions.
fn modrm_offset(bitness: Bitness, bytes: &[u8]) -> Option<usize> {
    let at = scan_prefixes(bitness, bytes).length;
    let body = bytes.get(at..)?;
    let offset = match (encoding_family(bitness, bytes), body) {
        (Some("vex"), [0xc5, ..]) => 3,
        (Some("vex"), [0xc4, ..]) => 4,
        (Some("evex"), _) => 5,
        (None, [0x0f, 0x38 | 0x3a, ..]) => 3,
        // Opcodes in the 0F map whose register forms this check covers:
        // MOV with control and debug registers, the forms of 0F AE, 0F C5,
        // 0F C7, 0F 50, 0F D6, 0F D7, 0F F7, 0F 78, and 0F 79.
        (
            None,
            [
                0x0f,
                0x20..=0x23 | 0xae | 0xc5 | 0xc7 | 0x50 | 0xd6 | 0xd7 | 0xf7 | 0x78 | 0x79,
                ..,
            ],
        ) => 2,
        _ => return None,
    };
    (at + offset < bytes.len()).then_some(at + offset)
}

/// Looks at the mod field of the ModRM byte. Some instructions exist only
/// in a register form, and processors either reject the other mod values or
/// ignore the field. Setting mod to 11 and finding that the decoders then
/// agree on the same instruction confirms that the two decoders treat the
/// field differently. The tag is `modrm_mod`.
fn modrm_cause(
    sleigh: &mut Sleigh,
    bitness: Bitness,
    address: u64,
    bytes: &[u8],
) -> Option<&'static str> {
    let offset = modrm_offset(bitness, bytes)?;
    if bytes[offset] >= 0xc0 {
        return None;
    }
    let mut changed = bytes.to_vec();
    changed[offset] |= 0xc0;
    let wanted = match decode_iced(bitness, address, bytes, DecoderOptions::NONE) {
        Some(iced) => canonical(&iced.mnemonic),
        None => canonical(&sleigh_mnemonic(
            &sleigh.disassemble(address, bytes).ok()?.mnemonic,
        )),
    };
    let agrees = matches!(
        compare_once(sleigh, bitness, address, &changed, DecoderOptions::NONE),
        Outcome::Agree { .. }
    );
    let same = decode_iced(bitness, address, &changed, DecoderOptions::NONE)
        .is_some_and(|iced| canonical(&iced.mnemonic) == wanted);
    (agrees && same).then_some("modrm_mod")
}

/// Returns true if the instruction uses R12D as a scaled index with 32-bit
/// addressing in 64-bit mode, and the decoders agree when the index is R13D
/// instead. Sleigh drops R12D as an index under an address-size prefix.
fn r12_index(sleigh: &mut Sleigh, bitness: Bitness, address: u64, bytes: &[u8]) -> bool {
    if bitness != Bitness::Bits64 {
        return false;
    }
    let prefixes = scan_prefixes(bitness, bytes);
    let rex_x = prefixes.rex.last().is_some_and(|rex| rex & 0x02 != 0);
    if !prefixes.legacy.contains(&0x67) || !rex_x {
        return false;
    }
    // Find a ModRM byte with a SIB byte whose index field is 100.
    let body = &bytes[prefixes.length..];
    let modrm_at = match body {
        [0x0f, 0x38 | 0x3a, ..] => 3,
        [0x0f, ..] => 2,
        _ => 1,
    };
    let (Some(&modrm), Some(&sib)) = (body.get(modrm_at), body.get(modrm_at + 1)) else {
        return false;
    };
    if modrm >= 0xc0 || modrm & 0x07 != 0x04 || (sib >> 3) & 0x07 != 0x04 {
        return false;
    }
    let mut changed = bytes.to_vec();
    changed[prefixes.length + modrm_at + 1] = (sib & !0x38) | (0x05 << 3);
    matches!(
        compare_once(sleigh, bitness, address, &changed, DecoderOptions::NONE),
        Outcome::Agree { .. }
    )
}

/// Returns true if iced-x86 rejects the instruction in 64-bit mode but
/// decodes it in 32-bit mode, with the REX prefixes removed, under the same
/// mnemonic that Sleigh gives it in 64-bit mode. Such instructions, like
/// DAA or far JMP with an immediate pointer, don't exist in 64-bit mode.
fn not_in_64_bit_mode(sleigh: &mut Sleigh, bitness: Bitness, address: u64, bytes: &[u8]) -> bool {
    if bitness != Bitness::Bits64 || decode_iced(bitness, address, bytes, 0).is_some() {
        return false;
    }
    let Ok(asm) = sleigh.disassemble(address, bytes) else {
        return false;
    };
    let prefixes = scan_prefixes(bitness, bytes);
    let without_rex: Vec<u8> = bytes[..prefixes.length]
        .iter()
        .copied()
        .filter(|byte| !(0x40..=0x4f).contains(byte))
        .chain(bytes[prefixes.length..].iter().copied())
        .collect();
    decode_iced(Bitness::Bits32, address, &without_rex, OBSOLETE)
        .is_some_and(|iced| canonical(&iced.mnemonic) == canonical(&sleigh_mnemonic(&asm.mnemonic)))
}

/// Removes the prefix words that iced-x86 prints before a mnemonic, and
/// segment overrides inside memory operands, so that two decodings that
/// differ only in redundant prefixes compare equal.
fn strip_prefix_words(text: &str) -> String {
    const WORDS: &[&str] = &[
        "data16",
        "data32",
        "addr16",
        "addr32",
        "rep",
        "repe",
        "repne",
        "lock",
        "xacquire",
        "xrelease",
        "bnd",
        "notrack",
        "hint-taken",
        "hint-not-taken",
        "cs",
        "ss",
        "ds",
        "es",
        "fs",
        "gs",
    ];
    let mut words: Vec<&str> = text.split_whitespace().collect();
    while words.first().is_some_and(|word| WORDS.contains(word)) {
        words.remove(0);
    }
    let mut result = words.join(" ");
    for segment in ["cs:", "ss:", "ds:", "es:", "fs:", "gs:"] {
        result = result.replace(segment, "");
    }
    result
}

/// Names the encoding family of an instruction if it isn't a legacy
/// encoding, from its first bytes after the prefixes.
fn encoding_family(bitness: Bitness, bytes: &[u8]) -> Option<&'static str> {
    let prefixes = scan_prefixes(bitness, bytes);
    let body = &bytes[prefixes.length..];
    let first = *body.first()?;
    let second = body.get(1).copied();
    // In 32-bit mode, C4, C5, and 62 are LES, LDS, and BOUND unless the
    // next byte has both top bits set.
    let escapes = bitness == Bitness::Bits64 || second.is_some_and(|byte| byte >= 0xc0);
    match (first, second) {
        (0xc4 | 0xc5, Some(_)) if escapes => Some("vex"),
        (0x62, Some(_)) if escapes => Some("evex"),
        (0x8f, Some(byte)) if byte & 0x1f >= 8 => Some("xop"),
        (0x0f, Some(0x0f)) => Some("3dnow"),
        _ => None,
    }
}

fn compare_once(
    sleigh: &mut Sleigh,
    bitness: Bitness,
    address: u64,
    bytes: &[u8],
    options: u32,
) -> Outcome {
    let window = &bytes[..bytes.len().min(WINDOW)];
    let iced = decode_iced(bitness, address, window, options);
    let sleigh_view = sleigh
        .disassemble(address, window)
        .ok()
        .map(|asm| SleighView {
            length: usize::from(asm.length),
            mnemonic: asm.mnemonic,
            operands: asm.operands,
        });

    let disagree = |kind: DiffKind, mnemonic: String, advance: usize, iced: &str, sleigh: &str| {
        let length = advance.clamp(1, window.len());
        Outcome::Disagree {
            class: Class {
                bits: bitness.bits(),
                kind,
                mnemonic,
            },
            example: Example {
                address: format!("{address:#x}"),
                bytes: hex(&window[..length]),
                following: hex(&window[length..]),
                iced: iced.to_string(),
                sleigh: sleigh.to_string(),
            },
            advance,
        }
    };

    let (iced, sleigh_view) = match (iced, sleigh_view) {
        (None, None) => return Outcome::BothInvalid,
        (Some(iced), None) => {
            return disagree(
                DiffKind::SleighRejects,
                iced.mnemonic.clone(),
                iced.length,
                &iced.text,
                "invalid",
            );
        }
        (None, Some(view)) => {
            return disagree(
                DiffKind::IcedRejects,
                sleigh_mnemonic(&view.mnemonic),
                view.length,
                "invalid",
                &view.text(),
            );
        }
        (Some(iced), Some(view)) => (iced, view),
    };
    let sleigh_text = sleigh_view.text();
    let fail = |kind: DiffKind, mnemonic: String| {
        disagree(kind, mnemonic, iced.length, &iced.text, &sleigh_text)
    };

    if iced.length != sleigh_view.length {
        return fail(DiffKind::Length, iced.mnemonic.clone());
    }

    // Pass the same bytes as to the disassembler. A shorter slice would
    // change the fetched bytes and make Sleigh discard its caches.
    let lifted = sleigh.lift(address, window, 1);
    let lift_length = lifted
        .instructions
        .first()
        .map(|instruction| usize::from(instruction.length));
    if lift_length != Some(sleigh_view.length) || matches!(lifted.stop, Stop::Error(_)) {
        return fail(DiffKind::LiftLength, iced.mnemonic.clone());
    }

    // Sleigh prints some forms of 66 90 as `XCHG AX,AX`, which has no
    // effect, like NOP.
    let sleigh_name = match sleigh_mnemonic(&sleigh_view.mnemonic).as_str() {
        "xchg"
            if sleigh_view
                .operands
                .replace(' ', "")
                .eq_ignore_ascii_case("ax,ax") =>
        {
            "nop".to_string()
        }
        name => name.to_string(),
    };
    if canonical(&iced.mnemonic) != canonical(&sleigh_name) {
        return fail(
            DiffKind::Mnemonic,
            format!("{}/{}", iced.mnemonic, sleigh_name),
        );
    }

    let tokens = operand_tokens(&sleigh_view.operands);
    if iced
        .registers
        .iter()
        .any(|register| !tokens.iter().any(|token| token == register))
    {
        return fail(DiffKind::Operands, iced.mnemonic.clone());
    }

    if let Some(target) = iced.branch_target
        && !shows_target(&sleigh_view.operands, target, bitness)
    {
        return fail(DiffKind::BranchTarget, iced.mnemonic.clone());
    }

    Outcome::Agree {
        length: iced.length,
    }
}

/// Legacy prefixes that change the operand size, the address size,
/// repetition, locking, or the segment.
const LEGACY_PREFIXES: &[u8] = &[
    0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65,
];
const SEGMENT_PREFIXES: &[u8] = &[0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65];

/// Names an unusual combination of prefixes, which compilers never emit
/// but which processors accept with defined rules. In order of precedence:
///
/// - `multi_rex`: more than one REX prefix. Processors use the last one.
/// - `rex_misplaced`: a legacy prefix after a REX prefix. Processors
///   ignore a REX prefix that doesn't come right before the opcode.
/// - `dup_prefix`: the same legacy prefix twice. Processors treat it as
///   one.
/// - `mixed_rep`: both `F2` and `F3`. Processors use the last one.
/// - `multi_segment`: more than one segment override. Processors use the
///   last one.
/// - `mandatory_66`: `66` together with `F2` or `F3`. On instructions
///   that take a mandatory prefix, processors use `F2` or `F3` and ignore
///   `66`.
fn prefix_quirk(bitness: Bitness, bytes: &[u8]) -> Option<&'static str> {
    let prefixes = scan_prefixes(bitness, bytes);
    let legacy = &prefixes.legacy;
    let repeated = legacy
        .iter()
        .enumerate()
        .any(|(i, byte)| legacy[..i].contains(byte));
    let segments = legacy
        .iter()
        .filter(|byte| SEGMENT_PREFIXES.contains(byte))
        .count();
    if prefixes.rex.len() > 1 {
        Some("multi_rex")
    } else if prefixes.rex_misplaced {
        Some("rex_misplaced")
    } else if repeated {
        Some("dup_prefix")
    } else if legacy.contains(&0xf2) && legacy.contains(&0xf3) {
        Some("mixed_rep")
    } else if segments > 1 {
        Some("multi_segment")
    } else if legacy.contains(&0x66) && (legacy.contains(&0xf2) || legacy.contains(&0xf3)) {
        Some("mandatory_66")
    } else {
        None
    }
}

/// The prefixes at the start of an instruction.
struct Prefixes {
    legacy: Vec<u8>,
    rex: Vec<u8>,
    rex_misplaced: bool,
    length: usize,
}

fn scan_prefixes(bitness: Bitness, bytes: &[u8]) -> Prefixes {
    let is_rex = |byte: u8| bitness == Bitness::Bits64 && (0x40..=0x4f).contains(&byte);
    let mut prefixes = Prefixes {
        legacy: Vec::new(),
        rex: Vec::new(),
        rex_misplaced: false,
        length: 0,
    };
    for &byte in bytes {
        if is_rex(byte) {
            prefixes.rex.push(byte);
        } else if LEGACY_PREFIXES.contains(&byte) {
            if !prefixes.rex.is_empty() {
                prefixes.rex_misplaced = true;
            }
            prefixes.legacy.push(byte);
        } else {
            break;
        }
        prefixes.length += 1;
    }
    prefixes
}

/// Rewrites the prefixes of an instruction with a prefix quirk into the
/// prefixes that a processor would act on, and returns the quirk and the
/// rewritten bytes. Returns `None` for instructions without a quirk.
///
/// The rewrite keeps the last of repeated or conflicting prefixes, and
/// keeps a REX prefix only if it comes right before the opcode.
fn reduce_prefixes(bitness: Bitness, bytes: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let quirk = prefix_quirk(bitness, bytes)?;
    let prefixes = scan_prefixes(bitness, bytes);
    let group = |byte: u8| match byte {
        0xf0 | 0xf2 | 0xf3 => 1,
        0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => 2,
        0x66 => 3,
        _ => 4,
    };
    let mut kept: Vec<u8> = Vec::new();
    let drop_66 = quirk == "mandatory_66";
    for (i, &byte) in prefixes.legacy.iter().enumerate() {
        if drop_66 && byte == 0x66 {
            continue;
        }
        // Keep a prefix only if no later prefix replaces it. LOCK doesn't
        // replace a repeat prefix, so they stay together.
        let replaced = prefixes.legacy[i + 1..].iter().any(|&later| {
            later == byte || (group(later) == group(byte) && byte != 0xf0 && later != 0xf0)
        });
        if !replaced {
            kept.push(byte);
        }
    }
    let last_is_rex = prefixes.length > 0
        && bitness == Bitness::Bits64
        && (0x40..=0x4f).contains(&bytes[prefixes.length - 1]);
    if last_is_rex {
        kept.push(bytes[prefixes.length - 1]);
    }
    kept.extend_from_slice(&bytes[prefixes.length..]);
    Some((quirk, kept))
}

fn decode_iced(bitness: Bitness, address: u64, bytes: &[u8], options: u32) -> Option<IcedView> {
    let mut decoder = Decoder::with_ip(bitness.bits(), bytes, address, options);
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return None;
    }
    let mut registers = Vec::new();
    let mut branch_target = None;
    for i in 0..instruction.op_count() {
        match instruction.op_kind(i) {
            OpKind::Register => registers.push(instruction.op_register(i)),
            OpKind::Memory => {
                registers.push(instruction.memory_base());
                registers.push(instruction.memory_index());
            }
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                branch_target = Some(instruction.near_branch_target());
            }
            _ => {}
        }
    }
    let mut formatter = IntelFormatter::new();
    let mut text = String::new();
    formatter.format(&instruction, &mut text);
    // The printed mnemonic, which uses the names that people read, such as
    // `xchg` for `66 90` and `vpclmullqlqdq` for one form of `vpclmulqdq`.
    let mut mnemonic = String::new();
    formatter.format_mnemonic_options(
        &instruction,
        &mut mnemonic,
        FormatMnemonicOptions::NO_PREFIXES,
    );
    // Compare only registers that iced-x86 prints. Its operand list also
    // holds implicit registers, such as AL for STOSB, and sometimes a wider
    // register than it prints. Sleigh shows RIP-relative operands as
    // absolute addresses, so RIP and EIP are left out too.
    let printed = operand_tokens(&text);
    let registers = registers
        .into_iter()
        .filter(|register| !matches!(register, Register::None | Register::RIP | Register::EIP))
        .map(|register| formatter.format_register(register).to_lowercase())
        .filter(|name| {
            if name.contains('(') {
                text.contains(name.as_str())
            } else {
                printed.iter().any(|token| token == name)
            }
        })
        .map(|name| name.replace(['(', ')'], ""))
        .collect();

    // iced-x86 prints the NOP forms of 66 90 as `xchg ax,ax`. Compare them
    // as `nop`, which is what they are.
    let mnemonic = if instruction.mnemonic() == Mnemonic::Nop {
        "nop".to_string()
    } else {
        mnemonic.trim().to_lowercase()
    };
    Some(IcedView {
        length: instruction.len(),
        mnemonic,
        registers,
        branch_target,
        text,
    })
}

/// Lowercases a Sleigh mnemonic and drops the suffixes that Sleigh
/// appends: prefix names such as `.REP` or `.LOCK`, and `/reserved` on the
/// hint `NOP` encodings.
fn sleigh_mnemonic(mnemonic: &str) -> String {
    mnemonic
        .split(['.', '/'])
        .next()
        .unwrap_or(mnemonic)
        .to_lowercase()
}

/// Names that differ only by convention, mapped to one name. Each pair is
/// the same instruction:
///
/// - `loopz` and `loopnz` are other names for `loope` and `loopne`.
/// - `xlat` is Sleigh's name for `xlatb`.
/// - `reservednop` is iced-x86's name for the hint `nop` encodings in
///   `0F 18` to `0F 1F`, which Sleigh calls `nop`.
/// - `sal` is the name of `D0 /6` and its relatives, which behave like
///   `shl`, as Sleigh calls them.
/// - `fwait` is another name for `wait`.
/// - `prefetch_exclusive` and `prefetch_reserved` are iced-x86's names
///   for forms of `0F 0D`, which Sleigh calls `prefetch`.
/// - `pcmpestri64` and `pcmpestrm64` are iced-x86's names for the REX.W
///   forms of `pcmpestri` and `pcmpestrm`.
const MNEMONIC_ALIASES: &[(&str, &str)] = &[
    ("loopz", "loope"),
    ("loopnz", "loopne"),
    ("xlat", "xlatb"),
    ("reservednop", "nop"),
    ("sal", "shl"),
    ("fwait", "wait"),
    ("prefetch_exclusive", "prefetch"),
    ("prefetch_reserved", "prefetch"),
    ("pcmpestri64", "pcmpestri"),
    ("pcmpestrm64", "pcmpestrm"),
];

/// Maps the different names of the same instruction to one name, so that
/// `jz` and `je` compare equal.
fn canonical(mnemonic: &str) -> String {
    // iced-x86 prints far branches as `call far`, `jmp far`, and `ret far`,
    // which Sleigh calls CALLF, JMPF, and RETF.
    if let Some(near) = mnemonic.strip_suffix(" far") {
        return format!("{near}f");
    }
    if let Some((_, name)) = MNEMONIC_ALIASES
        .iter()
        .find(|(alias, _)| *alias == mnemonic)
    {
        return (*name).to_string();
    }
    const CONDITIONS: &[(&str, &str)] = &[
        ("z", "e"),
        ("nz", "ne"),
        ("c", "b"),
        ("nae", "b"),
        ("nc", "ae"),
        ("nb", "ae"),
        ("na", "be"),
        ("nbe", "a"),
        ("pe", "p"),
        ("po", "np"),
        ("nge", "l"),
        ("nl", "ge"),
        ("ng", "le"),
        ("nle", "g"),
    ];
    for prefix in ["cmov", "set", "j"] {
        if let Some(condition) = mnemonic.strip_prefix(prefix)
            && let Some((_, name)) = CONDITIONS.iter().find(|(alias, _)| *alias == condition)
        {
            return format!("{prefix}{name}");
        }
    }
    mnemonic.to_string()
}

/// Returns true if Sleigh's operands show the branch target. Sleigh prints
/// targets at or above the sign bit as negative numbers, such as
/// `-0x10693f7d` for `0xef96c083` in 32-bit mode.
fn shows_target(operands: &str, target: u64, bitness: Bitness) -> bool {
    let first = operands
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let value = match first.strip_prefix('-') {
        Some(magnitude) => {
            let Ok(magnitude) = u64::from_str_radix(magnitude.trim_start_matches("0x"), 16) else {
                return false;
            };
            let modulus_bits = bitness.bits();
            if modulus_bits == 64 {
                magnitude.wrapping_neg()
            } else {
                (1u64 << modulus_bits).wrapping_sub(magnitude)
            }
        }
        None => match u64::from_str_radix(first.trim_start_matches("0x"), 16) {
            Ok(value) => value,
            Err(_) => return false,
        },
    };
    value == target
}

/// Splits Sleigh's operand text into lowercase words and numbers.
fn operand_tokens(operands: &str) -> Vec<String> {
    operands
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_codes_have_one_name() {
        assert_eq!(canonical("jz"), "je");
        assert_eq!(canonical("je"), "je");
        assert_eq!(canonical("cmovnc"), "cmovae");
        assert_eq!(canonical("setnle"), "setg");
        // Words that only start like a prefix stay the same.
        assert_eq!(canonical("jmp"), "jmp");
        assert_eq!(canonical("setssbsy"), "setssbsy");
    }

    #[test]
    fn aliases_have_one_name() {
        assert_eq!(canonical("loopnz"), canonical("loopne"));
        assert_eq!(canonical("call far"), canonical("callf"));
        assert_eq!(canonical("ret far"), "retf");
        assert_ne!(canonical("ret far"), canonical("ret"));
        assert_eq!(canonical("reservednop"), canonical("nop"));
    }

    #[test]
    fn prefix_quirks() {
        let quirk = |bytes: &[u8]| prefix_quirk(Bitness::Bits64, bytes);
        assert_eq!(quirk(&[0x48, 0x89, 0xe5]), None);
        assert_eq!(quirk(&[0x66, 0x48, 0x89, 0xe5]), None);
        assert_eq!(quirk(&[0x4d, 0x44, 0xb1, 0x36]), Some("multi_rex"));
        assert_eq!(quirk(&[0x4d, 0x36, 0x89, 0x34]), Some("rex_misplaced"));
        assert_eq!(quirk(&[0x67, 0x67, 0x89, 0x68]), Some("dup_prefix"));
        assert_eq!(quirk(&[0xf2, 0xf3, 0xa4]), Some("mixed_rep"));
        assert_eq!(quirk(&[0x64, 0x26, 0xa4]), Some("multi_segment"));
        // In 32-bit mode, 0x40 to 0x4f are instructions, not prefixes.
        assert_eq!(prefix_quirk(Bitness::Bits32, &[0x48, 0x48]), None);
    }

    #[test]
    fn reduces_prefixes_to_what_processors_use() {
        let reduce = |bytes: &[u8]| reduce_prefixes(Bitness::Bits64, bytes).map(|(_, b)| b);
        assert_eq!(reduce(&[0x48, 0x89, 0xe5]), None);
        // The last REX prefix wins.
        assert_eq!(
            reduce(&[0x4d, 0x44, 0xb1, 0x36]),
            Some(vec![0x44, 0xb1, 0x36])
        );
        // A REX prefix before a legacy prefix is ignored.
        assert_eq!(
            reduce(&[0x4d, 0x36, 0x89, 0x34]),
            Some(vec![0x36, 0x89, 0x34])
        );
        // Repeated prefixes count once.
        assert_eq!(
            reduce(&[0x67, 0x67, 0x89, 0x68]),
            Some(vec![0x67, 0x89, 0x68])
        );
        // The last repeat prefix and the last segment override win.
        assert_eq!(reduce(&[0xf2, 0xf3, 0xa4]), Some(vec![0xf3, 0xa4]));
        assert_eq!(reduce(&[0x64, 0x26, 0xa4]), Some(vec![0x26, 0xa4]));
        // LOCK and a repeat prefix both stay.
        assert_eq!(
            reduce(&[0xf0, 0xf2, 0xf3, 0x01]),
            Some(vec![0xf0, 0xf3, 0x01])
        );
        // 66 next to a mandatory F2 is dropped.
        assert_eq!(
            reduce(&[0x66, 0xf2, 0x0f, 0x5f, 0x18]),
            Some(vec![0xf2, 0x0f, 0x5f, 0x18])
        );
    }

    #[test]
    fn names_encoding_families() {
        let family = |bitness, bytes: &[u8]| encoding_family(bitness, bytes);
        assert_eq!(family(Bitness::Bits64, &[0xc5, 0xf8, 0x77]), Some("vex"));
        assert_eq!(
            family(Bitness::Bits64, &[0x62, 0xf1, 0x7c, 0x48]),
            Some("evex")
        );
        assert_eq!(
            family(Bitness::Bits64, &[0x8f, 0xe8, 0x78, 0xc2]),
            Some("xop")
        );
        assert_eq!(
            family(Bitness::Bits32, &[0x0f, 0x0f, 0xc1, 0x9e]),
            Some("3dnow")
        );
        assert_eq!(family(Bitness::Bits64, &[0x66, 0x0f, 0x38, 0x00]), None);
        // POP r/m in 8F /0 isn't XOP, and LES in 32-bit mode isn't VEX.
        assert_eq!(family(Bitness::Bits32, &[0x8f, 0x00]), None);
        assert_eq!(family(Bitness::Bits32, &[0xc4, 0x00]), None);
    }

    #[test]
    fn branch_targets_can_be_negative() {
        assert!(shows_target("0x1015", 0x1015, Bitness::Bits64));
        assert!(shows_target("-0x10693f7d", 0xef96_c083, Bitness::Bits32));
        assert!(shows_target("-0x1", u64::MAX, Bitness::Bits64));
        assert!(shows_target("0x10000068, bn", 0x1000_0068, Bitness::Bits32));
        assert!(!shows_target("0x10000068", 0x68, Bitness::Bits32));
    }

    #[test]
    fn sleigh_suffixes_are_dropped() {
        assert_eq!(sleigh_mnemonic("MOVSB.REP"), "movsb");
        assert_eq!(sleigh_mnemonic("NOP/reserved"), "nop");
        assert_eq!(sleigh_mnemonic("ADD"), "add");
    }

    #[test]
    fn operand_tokens_split_on_punctuation() {
        assert_eq!(
            operand_tokens("qword ptr [RBX + 0x8],RAX"),
            ["qword", "ptr", "rbx", "0x8", "rax"]
        );
    }
}
