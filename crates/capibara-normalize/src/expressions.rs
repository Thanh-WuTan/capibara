//! The expression simplification pass, and the facts of simplified
//! expressions.
//!
//! An obfuscator can hide a constant behind arithmetic that always gives
//! it, such as `(x ^ 0x40) + 2 * (x & 0x40) - x`, which is 0x40 for every
//! x. A rule that looks for the constant as a call argument misses it.
//! When simplification shows that an argument is a constant, the pass adds
//! the `const` fact that extraction would have added for a plain constant,
//! with the source `expression_simplification`.

use capibara_facts::{Facts, ORIGINAL, Term};
use capibara_metrics::{ExpressionMetrics, Sink};

/// The source of the facts of this pass.
pub const EXPRESSION_SIMPLIFICATION: &str = "expression_simplification";

/// Adds a `mixed_expression` fact for each simplified expression, and a
/// `const` fact for each call argument that simplifies to a constant and
/// has no constant yet. Returns the number of constants added.
pub fn add_expression_facts(facts: &mut Facts, expressions: &[ExpressionMetrics]) -> usize {
    let mut added = 0;
    for expression in expressions {
        facts
            .insert_from(
                ORIGINAL,
                "mixed_expression",
                vec![
                    Term::Int(expression.site),
                    Term::Int(expression.before as u64),
                    Term::Int(expression.after as u64),
                ],
            )
            .expect("expression facts fit the schema");
        let (Sink::Argument(index), Some(constant)) = (expression.sink, expression.constant) else {
            continue;
        };
        // The data flow value of the argument, from extraction.
        let values: Vec<u64> = facts
            .relation("arg")
            .filter(|terms| {
                terms[0].as_int() == Some(expression.site)
                    && terms[1].as_int() == Some(index as u64)
            })
            .filter_map(|terms| terms[2].as_int())
            .collect();
        for value in values {
            let known = facts
                .relation("const")
                .any(|terms| terms[0].as_int() == Some(value));
            if known {
                continue;
            }
            facts
                .insert_from(
                    EXPRESSION_SIMPLIFICATION,
                    "const",
                    vec![Term::Int(value), Term::Int(constant)],
                )
                .expect("constant facts fit the schema");
            added += 1;
        }
    }
    added
}
