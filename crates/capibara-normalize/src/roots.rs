//! Choosing the functions to emulate.
//!
//! Emulating every function of a large file would take too long, so
//! normalization emulates the functions where hidden calls and strings
//! are likely, in this order:
//!
//! 1. Functions that look functions up by name, with `GetProcAddress`,
//!    `dlsym`, and similar functions.
//! 2. Functions that read the thread or process environment block, which
//!    code that walks the module list starts with, and the functions that
//!    call them, up to three calls away, since those pass the hashes.
//! 3. Functions with blocks that build strings on the stack.
//! 4. Functions that call a function with an exclusive or inside a loop,
//!    which is how most string decoding works, and those functions too.

use std::collections::{BTreeSet, HashMap, HashSet};

use capibara_facts::{Facts, Term};
use capibara_loader::{Format, Image};

/// Functions that look up other functions or libraries by name.
pub(crate) const LOOKUPS: &[&str] = &[
    "GetProcAddress",
    "LdrGetProcedureAddress",
    "LdrGetProcedureAddressEx",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "LdrLoadDll",
    "LdrGetDllHandle",
    "dlopen",
    "dlsym",
    "dlvsym",
];

/// How many calls away from a function that reads the environment block a
/// caller can be and still be emulated.
const CALLER_DEPTH: usize = 3;

fn int(term: &Term) -> Option<u64> {
    term.as_int()
}

fn text(term: &Term) -> Option<&str> {
    term.as_str()
}

/// Returns the functions to emulate, most promising first, at most `limit`.
pub(crate) fn roots(image: &Image, facts: &Facts, limit: usize) -> Vec<u64> {
    let mut functions_of: HashMap<u64, Vec<u64>> = HashMap::new();
    for terms in facts.relation("in_function") {
        if let (Some(site), Some(function)) = (int(&terms[0]), int(&terms[1])) {
            functions_of.entry(site).or_default().push(function);
        }
    }
    let of = |site: u64| functions_of.get(&site).cloned().unwrap_or_default();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for terms in facts.relation("calls") {
        if let (Some(caller), Some(callee)) = (int(&terms[0]), int(&terms[1])) {
            callers.entry(callee).or_default().push(caller);
        }
    }

    let mut groups: [BTreeSet<u64>; 4] = Default::default();

    for terms in facts.relation("call_api") {
        if let (Some(site), Some(name)) = (int(&terms[0]), text(&terms[2]))
            && LOOKUPS.contains(&name)
        {
            groups[0].extend(of(site));
        }
    }

    if image.format == Format::Pe {
        let mut level: BTreeSet<u64> = BTreeSet::new();
        for terms in facts.relation("insn_characteristic") {
            if let (Some(site), Some(name)) = (int(&terms[0]), text(&terms[1]))
                && matches!(name, "peb_access" | "fs_access" | "gs_access")
            {
                level.extend(of(site));
            }
        }
        let mut seen: HashSet<u64> = level.iter().copied().collect();
        groups[1].extend(level.iter().copied());
        for _ in 0..CALLER_DEPTH {
            let mut next = BTreeSet::new();
            for function in &level {
                for &caller in callers.get(function).into_iter().flatten() {
                    if seen.insert(caller) {
                        next.insert(caller);
                    }
                }
            }
            groups[1].extend(next.iter().copied());
            level = next;
        }
    }

    let mut blocks_of: HashMap<u64, Vec<u64>> = HashMap::new();
    for terms in facts.relation("in_block") {
        if let (Some(site), Some(block)) = (int(&terms[0]), int(&terms[1])) {
            blocks_of.entry(block).or_default().push(site);
        }
    }
    for terms in facts.relation("block_characteristic") {
        if let (Some(block), Some("stack_string")) = (int(&terms[0]), text(&terms[1])) {
            for &site in blocks_of.get(&block).into_iter().flatten().take(1) {
                groups[2].extend(of(site));
            }
        }
    }

    let looping: HashSet<u64> = facts
        .relation("in_loop")
        .filter_map(|terms| int(&terms[0]))
        .collect();
    let mut block_of: HashMap<u64, u64> = HashMap::new();
    for (&block, sites) in &blocks_of {
        for &site in sites {
            block_of.insert(site, block);
        }
    }
    let mut decoders = BTreeSet::new();
    for terms in facts.relation("insn_characteristic") {
        if let (Some(site), Some("nzxor")) = (int(&terms[0]), text(&terms[1]))
            && block_of
                .get(&site)
                .is_some_and(|block| looping.contains(block))
        {
            decoders.extend(of(site));
        }
    }
    for decoder in &decoders {
        groups[3].extend(callers.get(decoder).into_iter().flatten().copied());
    }
    groups[3].extend(decoders.iter().copied());

    let mut roots = Vec::new();
    let mut taken = HashSet::new();
    for group in &groups {
        for &function in group {
            if roots.len() >= limit {
                return roots;
            }
            if taken.insert(function) {
                roots.push(function);
            }
        }
    }
    roots
}
