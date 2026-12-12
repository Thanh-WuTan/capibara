//! Tests of the report forms.

use capibara_metrics::{FileMetrics, SectionEntropy};
use capibara_report::{
    Analysis, Capability, Location, Metrics, PackInfo, PackingSign, Report, SCHEMA_VERSION, Sample,
    VerdictCounts,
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
            fact_schema: "0.2.0".into(),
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
                })
                .collect(),
            evidence: vec!["rule:core.host.process.create(0x1000)".into()],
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
        },
        warnings: vec!["a warning".into()],
    }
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
            "  create a process [confirmed]\n    core.host.process.create [function] T1106\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("at 0x1000 (confirmed), 0x1010, 0x1020 and 2 more"),
        "{text}"
    );
    assert!(text.contains("UPX1 7.90"), "{text}");
    assert!(text.contains("25.0% of calls indirect"), "{text}");
    assert!(text.ends_with("warnings\n  a warning\n"), "{text}");
}
