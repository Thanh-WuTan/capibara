//! Prints the mixed expressions of a function before and after
//! simplification. For development.

use capibara_disasm::{Options, recover};
use capibara_interp::{Slice, SliceLimits};
use capibara_ir::{Lifter, Operand};
use capibara_metrics::{SimplifyLimits, is_mixed, to_expression};
use capibara_sleigh::{Language, Sleigh};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let path = arguments.next().unwrap();
    let name = arguments.next().unwrap();
    let data = std::fs::read(&path).unwrap();
    let image = capibara_loader::load(&data).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let function = program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name.as_str()))
        .unwrap();
    let model = program.call_model(&image, sleigh.language());
    let ssa = program.ssa(function, sleigh.language(), &model);
    let limits = SimplifyLimits::default();
    for record in &ssa.returns {
        let Some(id) = record.value else { continue };
        let slice =
            Slice::build(&ssa, &image, Operand::Value { id }, &SliceLimits::default()).unwrap();
        let expression = to_expression(&slice).unwrap();
        println!("mixed {}", is_mixed(&expression));
        println!("before {expression}");
        let simplified = capibara_metrics::simplify(&expression, &limits);
        let best = &simplified.expression;
        println!("sizes {} -> {}", simplified.before, simplified.after);
        println!("after  {best}");
    }
}
