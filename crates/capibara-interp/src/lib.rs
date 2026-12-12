//! Interprets p-code with concrete and symbolic values, finds execution
//! witnesses, and decides the verdicts on matches.
//!
//! The interpreter is generic over the kind of value it computes, so the
//! symbolic search for a witness and its concrete replay share one
//! definition of every p-code operation.

mod machine;
mod replay;
mod search;
mod value;
mod verdict;

pub use machine::{Driver, Exit, Machine, Stop};
pub use replay::{Replay, replay};
pub use search::{
    ChainStep, Context, FreeValue, Limits, Search, Target, Witness, block_paths, find_witness,
};
pub use value::{Concrete, Domain, MAX_CONCRETE, Numbers, Terms};
pub use verdict::{Reachability, Verdict, decide};
