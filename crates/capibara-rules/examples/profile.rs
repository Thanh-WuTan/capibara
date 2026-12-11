//! Prints the rules that cost the most join steps on a snapshot. For
//! development: profile <pack directory> <snapshot>.
use std::io::BufReader;

fn main() {
    let mut args = std::env::args().skip(1);
    let pack = capibara_rules::load_pack(std::path::Path::new(&args.next().unwrap())).unwrap();
    let snapshot = std::fs::File::open(args.next().unwrap()).unwrap();
    let (facts, _) = capibara_facts::read_snapshot(&mut BufReader::new(snapshot)).unwrap();
    let (compiled, _) = capibara_rules::compile(&[pack.source()]);
    let compiled = compiled.unwrap();
    let start = std::time::Instant::now();
    let run = capibara_rules::run(&compiled, &facts, capibara_rules::DEFAULT_BUDGET).unwrap();
    println!(
        "{} steps, partial {}, {:.2?}",
        run.outcome.steps,
        run.outcome.partial,
        start.elapsed()
    );
    let mut costs: Vec<(u64, &str)> = run
        .outcome
        .rule_steps
        .iter()
        .zip(&compiled.program.rules)
        .map(|(steps, rule)| (*steps, rule.label.as_str()))
        .collect();
    costs.sort_unstable_by(|a, b| b.cmp(a));
    for (steps, label) in costs.iter().take(25) {
        println!("{steps:>12} {label}");
    }
}
