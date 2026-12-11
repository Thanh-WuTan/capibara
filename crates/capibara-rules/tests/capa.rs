//! Tests of the import of capa rules, with rules written in capa's format
//! and run against snapshots of the test programs.

use std::collections::BTreeSet;
use std::io::BufReader;
use std::path::PathBuf;

use capibara_facts::{Facts, read_snapshot};
use capibara_rules::{CapaFile, DEFAULT_BUDGET, PackSource, compile, import_capa, run};

fn snapshot(name: &str) -> Facts {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/packs/starter/tests/snapshots")
        .join(name);
    let file = std::fs::File::open(&path).unwrap();
    read_snapshot(&mut BufReader::new(file)).unwrap().0
}

fn file(path: &str, text: &str) -> CapaFile {
    CapaFile {
        path: PathBuf::from(path),
        text: text.to_string(),
    }
}

const RULES: &[(&str, &str)] = &[
    (
        "host-interaction/process/allocate-rwx-memory.yml",
        r#"
rule:
  meta:
    name: allocate RWX memory
    namespace: host-interaction/process/inject
    authors:
      - someone@example.com
    scopes:
      static: function
      dynamic: call
    att&ck:
      - Defense Evasion::Process Injection [T1055]
    mbc:
      - Memory::Allocate Memory [C0007]
    examples:
      - 0123456789abcdef0123456789abcdef:0x401000
  features:
    - and:
      - description: allocates memory that is executable
      - or:
        - api: kernel32.VirtualAlloc
        - api: VirtualAllocEx
      - number: 0x40 = PAGE_EXECUTE_READWRITE
"#,
    ),
    (
        "linking/runtime-linking/link-at-runtime.yml",
        r#"
rule:
  meta:
    name: link function at runtime on Windows
    namespace: linking/runtime-linking
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - os: windows
      - api: kernel32.LoadLibrary
      - api: GetProcAddress
      - optional:
        - api: kernel32.FreeLibrary
"#,
    ),
    (
        "data-manipulation/hashing/fnv/hash-data-using-fnv.yml",
        r#"
rule:
  meta:
    name: hash data using FNV
    namespace: data-manipulation/hashing/fnv
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - number: 0x811C9DC5 = offset basis
      - instruction:
        - mnemonic: imul
        - number: 0x1000193
"#,
    ),
    (
        "anti-analysis/anti-vm/vm-detection/execute-cpuid.yml",
        r#"
rule:
  meta:
    name: execute anti-VM instructions
    namespace: anti-analysis/anti-vm/vm-detection
    scopes:
      static: instruction
      dynamic: unsupported
  features:
    - or:
      - mnemonic: cpuid
      - mnemonic: vpcext
"#,
    ),
    (
        "anti-analysis/timing/check-timing.yml",
        r#"
rule:
  meta:
    name: check for time delay with RDTSC
    namespace: anti-analysis/timing
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - mnemonic: rdtsc
      - not:
        - api: Sleep
"#,
    ),
    (
        "data-manipulation/encoding/xor/encode-using-xor.yml",
        r#"
rule:
  meta:
    name: encode data using XOR
    namespace: data-manipulation/encoding/xor
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - characteristic: loop
      - basic block:
        - and:
          - characteristic: nzxor
      - count(basic blocks): 2 or more
"#,
    ),
    (
        "nursery/many-xors.yml",
        r#"
rule:
  meta:
    name: contain many XORs
    namespace: nursery
    scopes:
      static: function
      dynamic: unsupported
  features:
    - count(characteristic(nzxor)): 100 or more
"#,
    ),
    (
        "lib/contain-loop.yml",
        r#"
rule:
  meta:
    name: contain loop
    lib: true
    scopes:
      static: function
      dynamic: unsupported
  features:
    - characteristic: loop
"#,
    ),
    (
        "collection/uses-lib.yml",
        r#"
rule:
  meta:
    name: hash in a loop
    namespace: collection
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - match: contain loop
      - match: data-manipulation/hashing
"#,
    ),
    (
        "executable/pe/kernel32-imports.yml",
        r#"
rule:
  meta:
    name: import from kernel32 and contain a GetTickCount string
    namespace: executable/pe
    scopes:
      static: file
      dynamic: file
  features:
    - and:
      - format: pe
      - import: kernel32.GetTickCount
      - section: .rdata
      - string: /gettickcount/i
      - 2 or more:
        - export: nothing
        - substring: "Library"
        - string: kernel32.dll
"#,
    ),
    (
        "dotnet/uses-dotnet.yml",
        r#"
rule:
  meta:
    name: use .NET reflection
    namespace: load-code/dotnet
    scopes:
      static: function
      dynamic: unsupported
  features:
    - and:
      - namespace: System.Reflection
      - api: System.Reflection.Assembly::Load
"#,
    ),
    (
        "dynamic/only-dynamic.yml",
        r#"
rule:
  meta:
    name: only dynamic
    scopes:
      static: unsupported
      dynamic: call
  features:
    - api: CreateFileW
"#,
    ),
    ("broken/not-yaml.yml", "rule: [unclosed\n"),
];

fn imported() -> capibara_rules::Imported {
    let files: Vec<CapaFile> = RULES.iter().map(|(path, text)| file(path, text)).collect();
    import_capa(&files, "capa")
}

fn matched(facts: &Facts) -> BTreeSet<String> {
    let imported = imported();
    let source = PackSource {
        name: "capa".into(),
        files: imported
            .files
            .iter()
            .map(|(path, text)| (path.display().to_string(), text.clone()))
            .collect(),
    };
    let (compiled, diagnostics) = compile(&[source]);
    let compiled = compiled.unwrap_or_else(|| panic!("{diagnostics:?}"));
    let result = run(&compiled, facts, DEFAULT_BUDGET).unwrap();
    result
        .matches
        .iter()
        .map(|found| compiled.rules[found.rule].name.clone())
        .collect()
}

#[test]
fn translates_supported_rules_and_skips_the_rest() {
    let imported = imported();
    let skipped: Vec<String> = imported
        .skipped
        .iter()
        .map(|(path, reason)| format!("{}: {reason}", path.display()))
        .collect();
    assert_eq!(skipped.len(), 3, "{skipped:#?}");
    assert!(
        skipped[0].starts_with("broken/not-yaml.yml: "),
        "{skipped:#?}"
    );
    assert!(
        skipped[1].contains("namespace is a .NET feature"),
        "{skipped:#?}"
    );
    assert!(
        skipped[2].contains("only in dynamic analysis"),
        "{skipped:#?}"
    );
    assert_eq!(imported.files.len(), RULES.len() - 3);
    let (path, text) = imported
        .files
        .iter()
        .find(|(path, _)| path.ends_with("allocate-rwx-memory.rule"))
        .unwrap();
    assert_eq!(
        path,
        &PathBuf::from("host-interaction/process/allocate-rwx-memory.rule")
    );
    assert!(
        text.contains("rule host_interaction.process.inject.allocate_rwx_memory {"),
        "{text}"
    );
    assert!(text.contains("attack = [\"T1055\"]"), "{text}");
    assert!(text.contains("mbc = [\"C0007\"]"), "{text}");
    assert!(
        text.contains("call_api(V1, \"kernel32.dll\", \"VirtualAllocW\")"),
        "{text}"
    );
    let lib = imported
        .files
        .iter()
        .find(|(path, _)| path.ends_with("contain-loop.rule"))
        .unwrap();
    assert!(lib.1.contains("lib = true"), "{}", lib.1);
}

#[test]
fn imported_rules_match_like_capa() {
    let pe = matched(&snapshot("features-pe-x86_64.cfacts"));
    for rule in [
        "capa.host_interaction.process.inject.allocate_rwx_memory",
        "capa.linking.runtime_linking.link_function_at_runtime_on_windows",
        "capa.data_manipulation.hashing.fnv.hash_data_using_fnv",
        "capa.anti_analysis.anti_vm.vm_detection.execute_anti_vm_instructions",
        "capa.anti_analysis.timing.check_for_time_delay_with_rdtsc",
        "capa.data_manipulation.encoding.xor.encode_data_using_xor",
        "capa.contain_loop",
        "capa.collection.hash_in_a_loop",
        "capa.executable.pe.import_from_kernel32_and_contain_a_gettickcount_string",
    ] {
        assert!(pe.contains(rule), "{rule} didn't match: {pe:#?}");
    }
    assert!(!pe.contains("capa.nursery.contain_many_xors"), "{pe:#?}");

    let elf = matched(&snapshot("features-elf-x86_64.cfacts"));
    for rule in [
        "capa.host_interaction.process.inject.allocate_rwx_memory",
        "capa.linking.runtime_linking.link_function_at_runtime_on_windows",
        "capa.executable.pe.import_from_kernel32_and_contain_a_gettickcount_string",
    ] {
        assert!(!elf.contains(rule), "{rule} matched: {elf:#?}");
    }
    assert!(
        elf.contains("capa.data_manipulation.hashing.fnv.hash_data_using_fnv"),
        "{elf:#?}"
    );
}

#[test]
fn rules_that_need_impossible_rules_are_skipped() {
    let files = vec![
        file(
            "a.yml",
            "rule:\n  meta:\n    name: dotnet only\n    scopes:\n      static: function\n  features:\n    - class: System.Object\n",
        ),
        file(
            "b.yml",
            "rule:\n  meta:\n    name: needs a\n    scopes:\n      static: function\n  features:\n    - and:\n      - match: dotnet only\n      - mnemonic: xor\n",
        ),
        file(
            "c.yml",
            "rule:\n  meta:\n    name: bad regex\n    scopes:\n      static: function\n  features:\n    - string: /(?<=a)b/\n",
        ),
    ];
    let imported = import_capa(&files, "capa");
    assert!(imported.files.is_empty(), "{:#?}", imported.files);
    let reasons: Vec<&str> = imported
        .skipped
        .iter()
        .map(|(_, reason)| reason.as_str())
        .collect();
    assert_eq!(reasons.len(), 3, "{reasons:#?}");
    assert!(
        reasons[1].contains("match of dotnet only, which can't match"),
        "{reasons:#?}"
    );
    assert!(reasons[2].contains("regular expression"), "{reasons:#?}");
}
