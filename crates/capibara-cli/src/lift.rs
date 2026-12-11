//! The `lift` command.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};

use anyhow::{Context, Result};
use capibara_ir::{Instruction, LiftError, LiftErrorKind, Lifter, Stop};
use capibara_loader::{Arch, Format, Image};
use capibara_sleigh::{Language, Sleigh};
use serde::Serialize;

use crate::{LiftArgs, RawArch};

pub(crate) fn run(args: &LiftArgs) -> Result<()> {
    let data =
        std::fs::read(&args.file).with_context(|| format!("can't read {}", args.file.display()))?;
    let image = match args.raw {
        Some(RawArch::X86) => capibara_loader::load_raw(&data, Arch::X86, args.base),
        Some(RawArch::X86_64) => capibara_loader::load_raw(&data, Arch::X86_64, args.base),
        None => capibara_loader::load(&data)
            .with_context(|| format!("can't load {}", args.file.display()))?,
    };
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;

    let mut printer = Printer {
        out: BufWriter::new(io::stdout().lock()),
        json: args.json,
        pcode: !args.no_pcode,
        quiet: args.summary,
        summary: Summary::default(),
    };
    printer.file(&args.file.display().to_string(), &image)?;

    if args.all {
        for section in &image.code_sections {
            printer.summary.sections += 1;
            let bytes = image.code_bytes(section);
            sweep(
                &mut sleigh,
                section.address,
                bytes,
                usize::MAX,
                &mut printer,
            )?;
        }
    } else {
        let start = args
            .address
            .or(image.entry)
            .context("the file has no entry point; give --address")?;
        let bytes = image
            .bytes_from(start)
            .with_context(|| format!("address {start:#x} isn't mapped"))?;
        printer.summary.sections = 1;
        sweep(&mut sleigh, start, bytes, args.count, &mut printer)?;
    }
    printer.finish()
}

/// Lifts up to `limit` instructions from `bytes` in a linear sweep. After an
/// instruction that can't be lifted, moves on by one byte.
fn sweep(
    sleigh: &mut Sleigh,
    start: u64,
    bytes: &[u8],
    limit: usize,
    printer: &mut Printer<impl Write>,
) -> Result<()> {
    let mut offset = 0usize;
    let mut remaining = limit;
    while offset < bytes.len() && remaining > 0 {
        let Some(address) = start.checked_add(offset as u64) else {
            break;
        };
        let lifted = sleigh.lift(address, &bytes[offset..], remaining);
        for instruction in &lifted.instructions {
            let length = usize::from(instruction.length);
            printer.instruction(sleigh, instruction, &bytes[offset..offset + length])?;
            offset += length;
            remaining -= 1;
        }
        if let Stop::Error(error) = lifted.stop {
            printer.error(&error)?;
            match error.kind {
                // The rest of the bytes can't hold an instruction.
                LiftErrorKind::Truncated | LiftErrorKind::AddressOutOfRange => break,
                _ => offset += 1,
            }
        }
    }
    Ok(())
}

/// Counts what the command lifted.
#[derive(Default, Serialize)]
struct Summary {
    sections: usize,
    instructions: usize,
    unimplemented: usize,
    pcode_ops: usize,
    errors: BTreeMap<String, usize>,
}

struct Printer<W: Write> {
    out: W,
    json: bool,
    pcode: bool,
    quiet: bool,
    summary: Summary,
}

#[derive(Serialize)]
struct FileRecord<'a> {
    r#type: &'static str,
    path: &'a str,
    format: Format,
    arch: Arch,
    language: &'static str,
    entry: Option<String>,
    code_sections: Vec<SectionRecord<'a>>,
}

#[derive(Serialize)]
struct SectionRecord<'a> {
    name: &'a str,
    address: String,
    size: u64,
}

#[derive(Serialize)]
struct InstructionRecord<'a> {
    r#type: &'static str,
    address: String,
    length: u8,
    bytes: String,
    mnemonic: &'a str,
    operands: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    unimplemented: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pcode: Option<Vec<String>>,
}

#[derive(Serialize)]
struct ErrorRecord<'a> {
    r#type: &'static str,
    address: String,
    kind: LiftErrorKind,
    message: &'a str,
}

#[derive(Serialize)]
struct SummaryRecord<'a> {
    r#type: &'static str,
    #[serde(flatten)]
    summary: &'a Summary,
}

fn hex(address: u64) -> String {
    format!("{address:#x}")
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

impl<W: Write> Printer<W> {
    fn json_line(&mut self, record: &impl Serialize) -> Result<()> {
        serde_json::to_writer(&mut self.out, record)?;
        writeln!(self.out)?;
        Ok(())
    }

    fn file(&mut self, path: &str, image: &Image) -> Result<()> {
        let language = image.arch.sleigh_language();
        if self.json {
            let record = FileRecord {
                r#type: "file",
                path,
                format: image.format,
                arch: image.arch,
                language,
                entry: image.entry.map(hex),
                code_sections: image
                    .code_sections
                    .iter()
                    .map(|section| SectionRecord {
                        name: &section.name,
                        address: hex(section.address),
                        size: section.size,
                    })
                    .collect(),
            };
            return self.json_line(&record);
        }
        writeln!(self.out, "file: {path}")?;
        writeln!(
            self.out,
            "format: {}, architecture: {}, language: {language}",
            image.format, image.arch
        )?;
        if let Some(entry) = image.entry {
            writeln!(self.out, "entry: {entry:#x}")?;
        }
        for section in &image.code_sections {
            writeln!(
                self.out,
                "code section: {} at {:#x}, {} bytes",
                section.name, section.address, section.size
            )?;
        }
        writeln!(self.out)?;
        Ok(())
    }

    fn instruction(
        &mut self,
        sleigh: &mut Sleigh,
        instruction: &Instruction,
        bytes: &[u8],
    ) -> Result<()> {
        self.summary.instructions += 1;
        self.summary.pcode_ops += instruction.ops.len();
        if instruction.unimplemented {
            self.summary.unimplemented += 1;
        }
        if self.quiet {
            return Ok(());
        }
        let (mnemonic, operands) = match sleigh.disassemble(instruction.address, bytes) {
            Ok(asm) => (asm.mnemonic, asm.operands),
            Err(_) => ("?".to_string(), String::new()),
        };
        let pcode: Option<Vec<String>> = self.pcode.then(|| {
            instruction
                .ops
                .iter()
                .map(|op| op.display(sleigh.language()).to_string())
                .collect()
        });
        if self.json {
            let record = InstructionRecord {
                r#type: "instruction",
                address: hex(instruction.address),
                length: instruction.length,
                bytes: hex_bytes(bytes),
                mnemonic: &mnemonic,
                operands: &operands,
                unimplemented: instruction.unimplemented,
                pcode,
            };
            return self.json_line(&record);
        }
        writeln!(
            self.out,
            "{:#010x}  {:<24} {} {}",
            instruction.address,
            hex_bytes(bytes),
            mnemonic,
            operands
        )?;
        if instruction.unimplemented {
            writeln!(self.out, "            (no p-code in the specification)")?;
        }
        for line in pcode.iter().flatten() {
            writeln!(self.out, "            {line}")?;
        }
        Ok(())
    }

    fn error(&mut self, error: &LiftError) -> Result<()> {
        let kind = serde_json::to_value(error.kind)?
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        *self.summary.errors.entry(kind).or_default() += 1;
        if self.quiet {
            return Ok(());
        }
        if self.json {
            let record = ErrorRecord {
                r#type: "error",
                address: hex(error.address),
                kind: error.kind,
                message: &error.message,
            };
            return self.json_line(&record);
        }
        writeln!(
            self.out,
            "{:#010x}  error: {:?}: {}",
            error.address, error.kind, error.message
        )?;
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        if self.json {
            let summary = std::mem::take(&mut self.summary);
            let record = SummaryRecord {
                r#type: "summary",
                summary: &summary,
            };
            self.json_line(&record)?;
        } else {
            let s = &self.summary;
            if !self.quiet {
                writeln!(self.out)?;
            }
            writeln!(
                self.out,
                "sections: {}, instructions: {}, p-code operations: {}, unimplemented: {}",
                s.sections, s.instructions, s.pcode_ops, s.unimplemented
            )?;
            for (kind, count) in &s.errors {
                writeln!(self.out, "errors: {kind}: {count}")?;
            }
        }
        self.out.flush()?;
        Ok(())
    }
}
