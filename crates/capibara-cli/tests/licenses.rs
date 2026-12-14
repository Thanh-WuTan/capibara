//! Checks that every Rust dependency has a license on the allowlist.
//!
//! Capibara is licensed under the Apache License 2.0, and accepts only
//! permissive licenses that are compatible with it in its dependencies.
//! This test reads the license expression of every package that `cargo
//! metadata` reports and fails if a package could be used only under a
//! license that isn't listed here. See docs/dependencies.md.

use std::process::Command;

/// SPDX identifiers that dependencies may use.
const ALLOWED: &[&str] = &[
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
];

/// Returns true if a license expression allows use under licenses on the
/// allowlist. `OR` needs one side to be allowed, `AND` needs both. The old
/// `MIT/Apache-2.0` form means `OR`.
fn allowed(expression: &str) -> bool {
    let tokens: Vec<String> = expression
        .replace('(', " ( ")
        .replace(')', " ) ")
        .replace('/', " OR ")
        .split_whitespace()
        .map(String::from)
        .collect();
    let mut position = 0;
    let result = parse_or(&tokens, &mut position);
    result && position == tokens.len()
}

fn parse_or(tokens: &[String], position: &mut usize) -> bool {
    let mut result = parse_and(tokens, position);
    while tokens.get(*position).is_some_and(|token| token == "OR") {
        *position += 1;
        let right = parse_and(tokens, position);
        result = result || right;
    }
    result
}

fn parse_and(tokens: &[String], position: &mut usize) -> bool {
    let mut result = parse_term(tokens, position);
    while tokens.get(*position).is_some_and(|token| token == "AND") {
        *position += 1;
        let right = parse_term(tokens, position);
        result = result && right;
    }
    result
}

fn parse_term(tokens: &[String], position: &mut usize) -> bool {
    match tokens.get(*position).map(String::as_str) {
        Some("(") => {
            *position += 1;
            let result = parse_or(tokens, position);
            if tokens.get(*position).is_some_and(|token| token == ")") {
                *position += 1;
                result
            } else {
                false
            }
        }
        Some(id) => {
            *position += 1;
            let mut license = id.to_string();
            if tokens.get(*position).is_some_and(|token| token == "WITH") {
                license = format!("{license} WITH {}", tokens[*position + 1]);
                *position += 2;
            }
            ALLOWED.contains(&license.as_str())
        }
        None => false,
    }
}

#[test]
fn expressions_follow_spdx_rules() {
    assert!(allowed("MIT"));
    assert!(allowed("MIT OR Apache-2.0"));
    assert!(allowed("MIT/Apache-2.0"));
    assert!(allowed("(MIT OR Apache-2.0) AND Unicode-3.0"));
    assert!(allowed("Apache-2.0 WITH LLVM-exception"));
    assert!(allowed("GPL-3.0 OR MIT"));
    assert!(!allowed("GPL-3.0"));
    assert!(!allowed("MIT AND GPL-2.0"));
    assert!(!allowed("LGPL-3.0-or-later OR GPL-2.0-or-later"));
    assert!(!allowed("(MIT"));
    assert!(!allowed(""));
}

#[test]
fn every_dependency_has_an_allowed_license() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let members: Vec<&str> = metadata["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|member| member.as_str())
        .collect();
    let mut problems = Vec::new();
    for package in metadata["packages"].as_array().unwrap() {
        if members.contains(&package["id"].as_str().unwrap()) {
            continue;
        }
        let name = format!("{} {}", package["name"], package["version"]);
        match package["license"].as_str() {
            Some(license) if allowed(license) => {}
            Some(license) => problems.push(format!("{name}: {license}")),
            None => problems.push(format!("{name}: no SPDX license expression")),
        }
    }
    assert!(
        problems.is_empty(),
        "dependencies with disallowed licenses: {problems:#?}"
    );
}
