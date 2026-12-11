//! The rule language: parsing, checking, compiling, and running rules, and
//! the rule packs that hold them.

mod compile;
mod run;
mod syntax;

pub use compile::{Compiled, CompiledRule, Diagnostic, PackSource, Scope, Severity, compile};
pub use run::{DEFAULT_BUDGET, Match, Run, explain, run};
pub use syntax::{
    Atom, Clause, Comparison, Literal, MetaValue, Position, RuleDef, RuleFile, SyntaxError, Term,
    parse,
};
