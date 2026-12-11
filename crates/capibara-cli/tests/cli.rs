//! End-to-end tests of the capibara command.

use std::path::PathBuf;
use std::process::{Command, Output};

fn corpus(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name)
}

fn capibara(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_capibara"))
        .args(args)
        .output()
        .expect("run capibara")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8 output")
}

const CORPUS: &[&str] = &[
    "features-elf-i386",
    "features-elf-x86_64",
    "features-elf-x86_64-O0",
    "features-elf-x86_64-nosections",
    "features-pe-i386.exe",
    "features-pe-x86_64.exe",
    "hello-elf-x86_64",
];

#[test]
fn lifts_from_the_entry_point() {
    let file = corpus("features-pe-x86_64.exe");
    let output = capibara(&["lift", "--count", "3", file.to_str().unwrap()]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("format: PE, architecture: x86-64"), "{text}");
    assert!(text.contains("0x140001700  4156"), "{text}");
    assert!(text.contains("RSP = INT_SUB RSP, 0x8:8"), "{text}");
    assert!(text.contains("instructions: 3,"), "{text}");
}

#[test]
fn lifts_every_corpus_file_without_errors() {
    for name in CORPUS {
        let file = corpus(name);
        let output = capibara(&["lift", "--all", "--json", file.to_str().unwrap()]);
        assert!(output.status.success(), "{name}");
        let text = stdout(&output);
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON line"))
            .collect();
        assert_eq!(records.first().unwrap()["type"], "file", "{name}");
        let summary = records.last().unwrap();
        assert_eq!(summary["type"], "summary", "{name}");
        assert!(summary["instructions"].as_u64().unwrap() > 100, "{name}");
        assert_eq!(summary["errors"], serde_json::json!({}), "{name}");
        let instructions = records
            .iter()
            .filter(|record| record["type"] == "instruction")
            .count() as u64;
        assert_eq!(instructions, summary["instructions"].as_u64().unwrap());
    }
}

#[test]
fn json_instructions_have_text_and_pcode() {
    let file = corpus("features-elf-i386");
    let output = capibara(&["lift", "--json", "--count", "1", file.to_str().unwrap()]);
    let text = stdout(&output);
    let instruction: serde_json::Value =
        serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    assert_eq!(instruction["type"], "instruction");
    assert_eq!(instruction["address"], "0x80496c0");
    assert_eq!(instruction["bytes"], "55");
    assert_eq!(instruction["mnemonic"], "PUSH");
    assert_eq!(instruction["pcode"][1], "ESP = INT_SUB ESP, 0x4:4");
}

#[test]
fn lifts_raw_code_and_skips_invalid_bytes() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let file = dir.join("raw.bin");
    // nop; push es, which is invalid in 64-bit mode; ret
    std::fs::write(&file, [0x90, 0x06, 0xc3]).unwrap();
    let output = capibara(&[
        "lift",
        "--raw",
        "x86_64",
        "--base",
        "0x1000",
        "--all",
        "--no-pcode",
        file.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("0x00001000  90"), "{text}");
    assert!(
        text.contains("0x00001001  error: InvalidInstruction"),
        "{text}"
    );
    assert!(text.contains("0x00001002  c3"), "{text}");
    assert!(!text.contains("COPY"), "{text}");
    assert!(text.contains("errors: invalid_instruction: 1"), "{text}");
}

#[test]
fn reports_failures() {
    let missing = capibara(&["lift", "/no/such/file"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("can't read"));

    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let unsupported = capibara(&["lift", source.to_str().unwrap()]);
    assert!(!unsupported.status.success());
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("unsupported file format"));

    let file = corpus("features-elf-x86_64");
    let unmapped = capibara(&["lift", "--address", "0x10", file.to_str().unwrap()]);
    assert!(!unmapped.status.success());
    assert!(String::from_utf8_lossy(&unmapped.stderr).contains("isn't mapped"));
}
