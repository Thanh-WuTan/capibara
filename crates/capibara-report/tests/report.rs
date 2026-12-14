//! Tests of the report forms.

use capibara_metrics::{
    Bias, BiasMethod, BranchMetrics, Decider, FileMetrics, Outcome, ProofSize, SectionEntropy,
};
use capibara_report::{
    Analysis, BranchSummary, Capability, EvidenceFact, HiddenCount, HiddenFeatures, Location,
    Metrics, NormalizationReport, PackInfo, PackingSign, RecoveredImport, RecoveredString, Report,
    SCHEMA_VERSION, Sample, VerdictCounts,
};

fn report() -> Report {
    Report {
        schema_version: SCHEMA_VERSION.into(),
        tool_version: "0.1.0".into(),
        sample: Sample {
            sha256: "ab".repeat(32),
            size: 4096,
            format: "pe".into(),
            arch: "x86_64".into(),
            base_address: "0x140000000".into(),
            os: "windows".into(),
            packing_signs: vec![PackingSign {
                kind: "high_entropy".into(),
                detail: "UPX1".into(),
            }],
            dotnet: None,
        },
        analysis: Analysis {
            fact_schema: "0.3.0".into(),
            functions: 3,
            instructions: 40,
            decoded: 41,
            recovery_rounds: 2,
            recovery_partial: false,
            facts: 200,
            packs: vec![PackInfo {
                name: "core".into(),
                version: "1.2.0".into(),
            }],
            rules: 1,
            rule_steps: 50,
            rule_budget: 1000,
            rules_partial: false,
            profile: "default".into(),
            verdicts: VerdictCounts {
                confirmed: 1,
                possible: 4,
                unreachable: 0,
            },
            normalization: Some(NormalizationReport {
                rounds: 1,
                functions_emulated: 2,
                instructions_emulated: 900,
                partial: false,
                imports: vec![RecoveredImport {
                    pass: "api_hashing".into(),
                    library: "kernel32.dll".into(),
                    name: "CreateProcessA".into(),
                    slot: None,
                }],
                strings: vec![RecoveredString {
                    pass: "stack_strings".into(),
                    text: "cmd.exe".into(),
                    encoding: "ascii".into(),
                    site: "0x1010".into(),
                }],
                strings_total: 1,
            }),
        },
        capabilities: vec![Capability {
            rule: "core.host.process.create".into(),
            name: "create a process".into(),
            pack: "core".into(),
            scope: "function".into(),
            verdict: "confirmed".into(),
            attack: vec!["T1106".into()],
            mbc: vec![],
            locations: (0..5)
                .map(|index| Location {
                    address: format!("{:#x}", 0x1000 + index * 0x10),
                    function: Some(format!("{:#x}", 0x1000 + index * 0x10)),
                    function_name: None,
                    library: None,
                    verdict: if index == 0 { "confirmed" } else { "possible" }.into(),
                    reason: None,
                    witness: None,
                    hidden_by: (index == 1).then(|| "api_hashing".into()),
                })
                .collect(),
            evidence: vec![EvidenceFact {
                depth: 0,
                fact: "rule:core.host.process.create(0x1000)".into(),
                clause: Some("core.host.process.create clause 1".into()),
                source: None,
            }],
        }],
        metrics: Metrics {
            file: FileMetrics {
                sections: vec![SectionEntropy {
                    name: "UPX1".into(),
                    executable: false,
                    entropy: 7.9,
                }],
                functions: 3,
                instructions: 40,
                calls: 4,
                indirect_call_share: 0.25,
                unresolved_jump_share: 0.0,
                imports: 2,
                imports_per_kib: 1.5,
                overlapping_instructions: 0,
                decoder_disagreements: 0,
                max_cyclomatic_complexity: 4,
                max_flattening: 0.0,
            },
            functions: vec![],
            hidden_features: Some(HiddenFeatures {
                api_references: HiddenCount::new(4, ["api_hashing"]),
                strings: HiddenCount::new(2, ["stack_strings"]),
                rule_matches: HiddenCount::new(5, ["api_hashing"]),
                constants: HiddenCount::new(3, ["expression_simplification"]),
            }),
            branches: Some(BranchSummary::new(&branches(), "CaDiCaL 3.0.1", |entry| {
                (entry == 0x1000).then(|| "main".to_string())
            })),
            expressions: None,
        },
        warnings: vec!["a warning".into()],
    }
}

/// Four branches: one that constants decide, one that only the solver
/// decides, one with an even bias, and one with an extreme bias.
fn branches() -> Vec<BranchMetrics> {
    let branch =
        |address: u64, decided_by: Vec<Decider>, outcome: Outcome, taken: f64| BranchMetrics {
            address,
            function: 0x1000,
            decided_by,
            outcome,
            input_bits: Some(32),
            bias: Some(Bias {
                taken,
                method: BiasMethod::Exact,
            }),
            proof: None,
        };
    let mut solved = branch(0x1020, vec![Decider::Smt], Outcome::Taken, 1.0);
    solved.proof = Some(ProofSize {
        conflicts: 7,
        clauses: 30,
        literals: 90,
        variables: 100,
        formula_clauses: 400,
        complete: true,
    });
    vec![
        branch(
            0x1010,
            vec![Decider::Constants, Decider::Smt],
            Outcome::NotTaken,
            0.0,
        ),
        solved,
        branch(0x1030, vec![], Outcome::Unknown, 0.5),
        branch(0x1040, vec![], Outcome::Unknown, 2f64.powi(-32)),
    ]
}

#[test]
fn branches_are_summarized() {
    let summary = BranchSummary::new(&branches(), "CaDiCaL 3.0.1", |_| None);
    assert_eq!(summary.branches, 4);
    assert_eq!(
        (
            summary.depth.constants,
            summary.depth.smt,
            summary.depth.undecided
        ),
        (1, 1, 2)
    );
    assert_eq!((summary.bias.balanced, summary.bias.extreme), (1, 1));
    assert_eq!((summary.proofs.proofs, summary.proofs.clauses), (1, 30));
    // The decided branches and the extreme one are listed.
    let listed: Vec<&str> = summary
        .listed
        .iter()
        .map(|branch| branch.address.as_str())
        .collect();
    assert_eq!(listed, ["0x1010", "0x1020", "0x1040"]);
    assert_eq!(summary.functions[0].deepest.as_deref(), Some("smt"));
    assert_eq!(summary.functions[0].decided, 2);
}

#[test]
fn json_round_trips() {
    let report = report();
    let text = report.to_json();
    assert!(text.ends_with("}\n"));
    let back: Report = serde_json::from_str(&text).unwrap();
    assert_eq!(back, report);
}

#[test]
fn text_summarizes_the_report() {
    let text = report().to_text();
    assert!(text.contains("(pe, x86_64, windows, 4096 bytes)"), "{text}");
    assert!(text.contains("packing       high_entropy (UPX1)"), "{text}");
    assert!(text.contains("from core 1.2.0"), "{text}");
    assert!(
        text.contains("verdicts      1 confirmed, 4 possible, 0 unreachable (default profile)"),
        "{text}"
    );
    assert!(
        text.contains(
            "normalized    2 functions emulated, 1 found at run time, 1 strings recovered"
        ),
        "{text}"
    );
    assert!(text.contains("0x1010 (hidden by api_hashing)"), "{text}");
    assert!(
        text.contains("hidden API references  1 of 4 (25.0%): 1 api_hashing"),
        "{text}"
    );
    assert!(
        text.contains(
            "  create a process [confirmed]\n    core.host.process.create [function] T1106\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("at 0x1000 (confirmed), 0x1010 (hidden by api_hashing), 0x1020 and 2 more"),
        "{text}"
    );
    assert!(text.contains("UPX1 7.90"), "{text}");
    assert!(text.contains("25.0% of calls indirect"), "{text}");
    assert!(
        text.contains(
            "abstraction depth      2 of 4 branches decided: 1 by constants, 1 by the solver"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "branch bias            of 2 undecided, 1 balanced, 0 skewed, 0 rare, 1 extreme"
        ),
        "{text}"
    );
    assert!(
        text.contains("proof size             1 proofs, 7 conflicts, 30 derived clauses, largest 30 (CaDiCaL 3.0.1)"),
        "{text}"
    );
    assert!(text.ends_with("warnings\n  a warning\n"), "{text}");
}
