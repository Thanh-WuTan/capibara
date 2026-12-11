//! Prints the number of facts of each predicate in files. For development.
use capibara_disasm::{Options, recover};
use capibara_ir::Lifter;
use capibara_sleigh::{Language, Sleigh};

fn main() {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).unwrap();
        let image = capibara_loader::load(&data).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let start = std::time::Instant::now();
        let program = recover(&image, &mut sleigh, &Options::default());
        let recovered = start.elapsed();
        let start = std::time::Instant::now();
        let facts = capibara_facts::extract(&data, &image, &program, sleigh.language());
        println!(
            "{path}: {} facts, recovery {recovered:.2?}, extraction {:.2?}",
            facts.len(),
            start.elapsed()
        );
        for predicate in facts.predicates() {
            print!(" {predicate}={}", facts.relation(predicate).count());
        }
        println!();
    }
}
