//! Evaluates Datalog rules over facts.
//!
//! The rule language compiles to the [`Program`] of this crate: relations,
//! and rules whose bodies join relations, negate them, compare values, test
//! strings, and count. [`evaluate`] runs a program over a [`Database`] of
//! input facts and returns the database with every derived fact.
//!
//! Evaluation is bottom-up and semi-naive: in each round, rules only join
//! against the facts that the previous round added, so no fact is derived
//! twice from the same inputs. Relations are grouped into strata so that a
//! rule only negates or counts relations that earlier strata finished.
//!
//! For the relations that a program asks it to track, the engine records the
//! first derivation of each fact: the rule and the facts that matched its
//! body. That is the evidence that explains a match.
//!
//! Relations such as `within` hold far more facts than rules ask about.
//! [`magic_sets`] rewrites a program so that evaluation computes only the
//! facts that its rules ask for.
//!
//! Every join step counts against a budget. When the budget runs out, the
//! engine stops and marks the result as partial, so that hostile inputs or
//! expensive rules can't make evaluation run forever.

mod database;
mod evaluate;
mod magic;
mod program;

pub use database::{Database, Relation, Value};
pub use evaluate::{Derivation, EvalError, Outcome, evaluate};
pub use magic::magic_sets;
pub use program::{
    Builtin, Compare, Literal, Program, RelationId, RelationInfo, Rule, Term, strata,
};
