//! Normalization: recovering what obfuscation hides from pattern matching.
//!
//! Normalization emulates the functions where hidden calls and strings are
//! likely, in a model of the process, and turns what the emulations find
//! into facts:
//!
//! - Runtime imports: functions that the program looks up by name, through
//!   `GetProcAddress`, `dlsym`, and similar functions.
//! - API hashing: functions that the program finds by walking the export
//!   tables of loaded modules.
//! - Stack strings: strings that the program builds on the stack.
//! - String decryption: strings that the program decodes at run time.
//!
//! A function found at run time becomes an import of the file: its slot is
//! the global variable that the program stores its address in, or a slot
//! outside the image for a call that goes straight to the address. The
//! recovered code then changes so that every call through such a slot is
//! a call to the function, with its prototype: in place, from the targets
//! that recovery found calls to load, or, when a function that never
//! returns was found, by running code recovery again, since the control
//! flow changes. Normalization repeats until it finds nothing new.
//!
//! The facts from before normalization stay. Facts that appear only after
//! it have the source of the pass that explains them, and other new facts
//! of the repeated recovery have the source `recovery`.

mod branches;
mod expressions;
mod roots;

pub use branches::{CONSTANT_BRANCHES, add_branch_facts};
pub use expressions::{EXPRESSION_SIMPLIFICATION, add_expression_facts};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use capibara_disasm::{CallSite, CallTarget, Program, recover};
use capibara_facts::{Facts, Signatures, Term, extract_with_signatures, schema};
use capibara_interp::{EmulationLimits, Emulator, FoundBy, StringKind};
use capibara_ir::Lifter;
use capibara_loader::{Image, Import, ImportName};
use capibara_platform::is_noreturn;

/// The first synthetic address: addresses from here name things that
/// normalization recovered and that have no address in the image.
pub const SYNTHETIC: u64 = 0xfff0_0000_0000_0000;
/// Synthetic slots of functions found at run time, which calls reach
/// without a slot in memory.
const SYNTHETIC_SLOTS: u64 = SYNTHETIC;
/// Synthetic addresses of strings recovered outside the image.
const SYNTHETIC_STRINGS: u64 = SYNTHETIC + 0x0100_0000_0000;

/// Limits on normalization.
#[derive(Clone, Debug)]
pub struct Options {
    /// The limits of each emulation.
    pub emulation: EmulationLimits,
    /// The most functions to emulate, over all rounds.
    pub max_roots: usize,
    /// The most instructions to emulate over all rounds.
    pub max_steps: usize,
    /// The most rounds of emulation and recovery.
    pub max_rounds: usize,
    /// The options of the repeated code recovery.
    pub recovery: capibara_disasm::Options,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            emulation: EmulationLimits::default(),
            max_roots: 256,
            max_steps: 10_000_000,
            max_rounds: 3,
            recovery: capibara_disasm::Options::default(),
        }
    }
}

/// A function that normalization found the program to reach at run time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuntimeImport {
    /// The pass that found it.
    pub pass: &'static str,
    /// The library, in lowercase.
    pub library: String,
    /// The function.
    pub name: String,
    /// The slot that holds its address: a global variable, or a synthetic
    /// address for calls without one.
    pub slot: u64,
}

/// A string that normalization recovered.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HiddenString {
    /// The pass that found it.
    pub pass: &'static str,
    /// The instruction that the string belongs to.
    pub site: u64,
    /// Its address in the image, or a synthetic address.
    pub address: u64,
    /// The text.
    pub text: String,
    /// `ascii` or `utf16`.
    pub encoding: &'static str,
}

/// What normalization did.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// The rounds of emulation and recovery.
    pub rounds: usize,
    /// The functions emulated.
    pub emulated: usize,
    /// The instructions emulated.
    pub steps: usize,
    /// True if normalization stopped at a limit before it was done.
    pub partial: bool,
    /// The functions found at run time.
    pub imports: Vec<RuntimeImport>,
    /// Calls to functions found at run time, by site, that recovery can't
    /// treat as calls to one import because they reach several functions.
    pub calls: Vec<(u64, RuntimeImport)>,
    /// The strings recovered.
    pub strings: Vec<HiddenString>,
}

/// A file after normalization.
pub struct Normalized {
    /// The image, with the functions found at run time as imports.
    pub image: Image,
    /// The code recovered with them.
    pub program: Program,
    /// The facts from before and after normalization, with their sources.
    pub facts: Facts,
    /// What normalization did.
    pub summary: Summary,
}

/// Returns the pass that explains how the program found a function.
fn pass_of(found_by: FoundBy) -> &'static str {
    match found_by {
        FoundBy::Name => "runtime_imports",
        FoundBy::ExportTable => "api_hashing",
        // A copy of an imported function's address, which recovery didn't
        // follow.
        FoundBy::Import => "recovery",
    }
}

/// What the emulations found, before it becomes imports and facts.
#[derive(Default)]
struct Findings {
    /// Functions whose addresses stores wrote to the file's memory, by
    /// slot.
    slots: BTreeMap<u64, BTreeSet<(String, String, &'static str)>>,
    /// Functions that calls reached, by call site.
    sites: BTreeMap<u64, BTreeSet<(String, String, &'static str)>>,
    /// Strings, by site, text, encoding, and pass, with the address of the
    /// first one found and whether it is in the image.
    strings: BTreeMap<(u64, String, &'static str, &'static str), (u64, bool)>,
}

/// Normalizes a file whose code and facts extraction already found.
/// `lifter` lifts code for emulation and recovery, and `signatures`
/// identify library functions in the facts of the repeated extraction.
pub fn normalize(
    data: &[u8],
    image: Image,
    program: Program,
    facts: Facts,
    lifter: &mut dyn Lifter,
    signatures: &Signatures,
    options: &Options,
) -> Normalized {
    let language = lifter.language().clone();
    let mut summary = Summary::default();
    let mut image = image;
    let mut program = program;
    let mut all = facts;
    let mut recovery = options.recovery.clone();
    let mut findings = Findings::default();
    let mut emulated: HashSet<u64> = HashSet::new();
    // The functions found at run time, by library and name and pass, with
    // their slots.
    let mut applied: BTreeMap<(String, String, &'static str), u64> = BTreeMap::new();
    let mut applied_slots: BTreeSet<u64> = BTreeSet::new();
    let mut next_synthetic = SYNTHETIC_SLOTS;

    for _ in 0..options.max_rounds {
        // Later rounds emulate the functions that the repeated recovery
        // made candidates, within what is left of the limit.
        let left = options.max_roots.saturating_sub(emulated.len());
        let roots: Vec<u64> = roots::roots(&image, &all, options.max_roots)
            .into_iter()
            .filter(|root| !emulated.contains(root))
            .take(left)
            .collect();
        if roots.is_empty() {
            break;
        }
        summary.rounds += 1;
        let mut known_strings: HashSet<String> = all
            .relation("string")
            .chain(all.relation("file_string"))
            .filter_map(|terms| {
                terms
                    .iter()
                    .find_map(|term| term.as_str().filter(|text| !text.is_empty()))
                    .map(str::to_string)
            })
            .collect();
        known_strings.extend(printable_runs(data));
        {
            let mut emulator = Emulator::new(&image, &program, &language, lifter, known_strings);
            for root in roots {
                if summary.steps >= options.max_steps {
                    summary.partial = true;
                    break;
                }
                emulated.insert(root);
                summary.emulated += 1;
                let mut limits = options.emulation;
                limits.steps = limits.steps.min(options.max_steps - summary.steps);
                let emulation = emulator.run(root, &limits);
                summary.steps += emulation.steps;
                for call in emulation.calls {
                    findings.sites.entry(call.site).or_default().insert((
                        call.library,
                        call.name,
                        pass_of(call.found_by),
                    ));
                }
                for write in emulation.slots {
                    findings.slots.entry(write.slot).or_default().insert((
                        write.library,
                        write.name,
                        pass_of(write.found_by),
                    ));
                }
                for string in emulation.strings {
                    let pass = match string.kind {
                        StringKind::Stack => "stack_strings",
                        StringKind::Decoded => "string_decryption",
                    };
                    findings
                        .strings
                        .entry((string.site, string.text, string.encoding, pass))
                        .or_insert((string.address, string.in_image));
                }
            }
        }

        // Turn what the emulations found into imports and hints.
        let targets = call_targets(&program);
        let loads: HashMap<u64, u64> = program
            .functions
            .values()
            .flat_map(|function| function.loads.iter().copied())
            .collect();
        let mut changed = false;
        for (&slot, functions) in &findings.slots {
            if functions.len() != 1
                || applied_slots.contains(&slot)
                || image.import_at(slot).is_some()
            {
                continue;
            }
            let (library, name, pass) = functions.iter().next().unwrap().clone();
            image.imports.push(import(&library, &name, slot, pass));
            applied_slots.insert(slot);
            summary.imports.push(RuntimeImport {
                pass,
                library,
                name,
                slot,
            });
            changed = true;
        }
        for (&site, functions) in &findings.sites {
            let Some(target) = targets.get(&site) else {
                continue;
            };
            // Calls that recovery already resolves need nothing.
            if let CallTarget::Import(slot) = target
                && let Some(import) = image.import_at(*slot)
                && functions
                    .iter()
                    .all(|(_, name, _)| import.name.to_string() == *name)
            {
                continue;
            }
            // Calls through a slot that is now an import need no hint.
            if matches!(target, CallTarget::Function(_))
                || recovery.call_hints.contains_key(&site)
                || loads
                    .get(&site)
                    .is_some_and(|slot| applied_slots.contains(slot))
            {
                continue;
            }
            if functions.len() != 1 {
                continue;
            }
            let (library, name, pass) = functions.iter().next().unwrap().clone();
            let key = (library.clone(), name.clone(), pass);
            let slot = match applied.get(&key) {
                Some(&slot) => slot,
                None => {
                    let slot = next_synthetic;
                    next_synthetic += u64::from(image.arch.pointer_size());
                    image.imports.push(import(&library, &name, slot, pass));
                    applied.insert(key, slot);
                    summary.imports.push(RuntimeImport {
                        pass,
                        library,
                        name,
                        slot,
                    });
                    slot
                }
            };
            recovery.call_hints.insert(site, slot);
            changed = true;
        }
        if !changed {
            continue;
        }

        // Update the recovered code with the new imports, and keep the
        // facts that appear.
        let never_return = summary
            .imports
            .iter()
            .any(|import| is_noreturn(image.format, &import.name));
        if never_return {
            program = recover(&image, lifter, &recovery);
        } else {
            patch(&mut program, &recovery.call_hints, &applied_slots);
        }
        let extracted = extract_with_signatures(data, &image, &program, &language, signatures);
        tag_new_facts(&mut all, &extracted, &image, &program);
    }

    // Calls that reach several functions at run time get call_api facts of
    // their own, since recovery can only give a call one target.
    for (&site, functions) in &findings.sites {
        if functions.len() < 2 {
            continue;
        }
        for (library, name, pass) in functions {
            if *pass == "recovery" {
                continue;
            }
            let _ = all.insert_from(
                pass,
                "call_api",
                vec![site.into(), library.as_str().into(), name.as_str().into()],
            );
            summary.calls.push((
                site,
                RuntimeImport {
                    pass,
                    library: library.clone(),
                    name: name.clone(),
                    slot: 0,
                },
            ));
        }
    }

    // Strings get facts of their own: the string, at its address in the
    // image or at a synthetic address, and a reference from its site.
    let mut synthetic_strings: BTreeMap<(String, &'static str), u64> = BTreeMap::new();
    let mut next_string = SYNTHETIC_STRINGS;
    for ((site, text, encoding, pass), (address, in_image)) in &findings.strings {
        let address = if *in_image {
            *address
        } else {
            *synthetic_strings
                .entry((text.clone(), encoding))
                .or_insert_with(|| {
                    let address = next_string;
                    next_string += (text.len() as u64 + 1).next_multiple_of(16);
                    address
                })
        };
        let _ = all.insert_from(
            pass,
            "string",
            vec![address.into(), text.as_str().into(), (*encoding).into()],
        );
        let _ = all.insert_from(pass, "reference", vec![(*site).into(), address.into()]);
        // Rules of file scope look for strings anywhere in the file, which
        // recovered strings are part of, as long as file strings are.
        if text.chars().count() >= 6 {
            let _ = all.insert_from(
                pass,
                "file_string",
                vec![text.as_str().into(), (*encoding).into()],
            );
        }
        summary.strings.push(HiddenString {
            pass,
            site: *site,
            address,
            text: text.clone(),
            encoding,
        });
    }
    summary.strings.sort();
    summary.strings.dedup();

    Normalized {
        image,
        program,
        facts: all,
        summary,
    }
}

/// The shortest run of printable characters in the file that counts as a
/// string the file contains, the shortest string that the emulator reports.
const SHORTEST_RUN: usize = 5;

/// Returns the runs of printable ASCII characters, and of UTF-16 units of
/// them, in the file's bytes, so that copies of the file's own strings,
/// such as identifiers that a program copies into a table, aren't taken
/// for hidden strings. File strings start at six characters, so they miss
/// short ones.
fn printable_runs(data: &[u8]) -> Vec<String> {
    let printable = |byte: u8| (0x20..0x7f).contains(&byte) || byte == b'\t';
    let mut runs = Vec::new();
    let mut start = 0;
    for (index, &byte) in data.iter().chain([&0]).enumerate() {
        if !printable(byte) {
            if index - start >= SHORTEST_RUN {
                runs.push(String::from_utf8_lossy(&data[start..index]).into_owned());
            }
            start = index + 1;
        }
    }
    for parity in 0..2 {
        let mut text = String::new();
        let units = (parity..data.len().saturating_sub(1))
            .step_by(2)
            .map(|index| (data[index], data[index + 1]))
            .chain([(0, 0)]);
        for (low, high) in units {
            if printable(low) && high == 0 {
                text.push(char::from(low));
            } else {
                if text.len() >= SHORTEST_RUN {
                    runs.push(std::mem::take(&mut text));
                }
                text.clear();
            }
        }
    }
    runs
}

/// Points the calls and jumps that recovery couldn't resolve at the
/// imports that normalization found: those at the sites of `hints`, and
/// those that load their target from a slot in `slots`. Jumps become tail
/// calls.
fn patch(program: &mut Program, hints: &BTreeMap<u64, u64>, slots: &BTreeSet<u64>) {
    for function in program.functions.values_mut() {
        let loads: HashMap<u64, u64> = function.loads.iter().copied().collect();
        let slot_of = |site: u64| {
            hints.get(&site).copied().or_else(|| {
                loads
                    .get(&site)
                    .copied()
                    .filter(|slot| slots.contains(slot))
            })
        };
        for call in &mut function.calls {
            if call.target == CallTarget::Unknown
                && let Some(slot) = slot_of(call.address)
            {
                call.target = CallTarget::Import(slot);
            }
        }
        let mut resolved = Vec::new();
        function
            .unresolved_jumps
            .retain(|&jump| match slot_of(jump) {
                Some(slot) => {
                    resolved.push(CallSite {
                        address: jump,
                        target: CallTarget::Import(slot),
                        tail: true,
                        indirect: true,
                    });
                    false
                }
                None => true,
            });
        if !resolved.is_empty() {
            function.calls.extend(resolved);
            function.calls.sort_by_key(|call| (call.address, call.tail));
        }
        function.loads.retain(|(site, _)| slot_of(*site).is_none());
    }
}

fn import(library: &str, name: &str, slot: u64, pass: &'static str) -> Import {
    Import {
        library: library.to_string(),
        name: ImportName::Name(name.to_string()),
        address: slot,
        delayed: false,
        resolved_by: Some(pass.to_string()),
    }
}

/// Returns the target of every call and tail call, and of every indirect
/// jump that recovery couldn't resolve, by site.
fn call_targets(program: &Program) -> HashMap<u64, CallTarget> {
    let mut targets = HashMap::new();
    for function in program.functions.values() {
        for call in &function.calls {
            targets.insert(call.address, call.target);
        }
        for &jump in &function.unresolved_jumps {
            targets.entry(jump).or_insert(CallTarget::Unknown);
        }
    }
    targets
}

/// Adds the facts of a repeated extraction that `all` doesn't have, with
/// the source of the pass that explains them: facts about an import that a
/// pass found, or about a call that reaches one, come from that pass, and
/// other new facts come from recovery.
fn tag_new_facts(all: &mut Facts, extracted: &Facts, image: &Image, program: &Program) {
    let mut pass_of_import: HashMap<(String, String), &str> = HashMap::new();
    let mut pass_of_slot: HashMap<u64, &str> = HashMap::new();
    for import in &image.imports {
        if let Some(pass) = &import.resolved_by {
            pass_of_import.insert(
                (import.library.clone(), import.name.to_string()),
                pass.as_str(),
            );
            pass_of_slot.insert(import.address, pass.as_str());
        }
    }
    let mut pass_of_site: HashMap<u64, &str> = HashMap::new();
    for function in program.functions.values() {
        for call in &function.calls {
            if let CallTarget::Import(slot) = call.target
                && let Some(&pass) = pass_of_slot.get(&slot)
            {
                pass_of_site.insert(call.address, pass);
            }
        }
    }
    let source_names: Vec<&str> = schema()
        .sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    for predicate in extracted.predicates() {
        for terms in extracted.relation(predicate) {
            if all.contains(predicate, terms) {
                continue;
            }
            let pass = if predicate == "import" {
                match (&terms[0], &terms[1]) {
                    (Term::Str(library), Term::Str(name)) => pass_of_import
                        .get(&(library.to_string(), name.to_string()))
                        .copied(),
                    _ => None,
                }
            } else {
                terms
                    .iter()
                    .find_map(|term| term.as_int().and_then(|value| pass_of_site.get(&value)))
                    .copied()
            };
            let source = pass
                .filter(|pass| source_names.contains(pass))
                .unwrap_or("recovery");
            let _ = all.insert_from(source, predicate, terms.to_vec());
        }
    }
}
