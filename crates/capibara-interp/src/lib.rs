//! Interprets p-code with concrete and symbolic values, finds execution
//! witnesses, decides the verdicts on matches, and emulates functions in a
//! model of the process for normalization.
//!
//! The interpreter is generic over the kind of value it computes, so the
//! symbolic search for a witness and its concrete replay share one
//! definition of every p-code operation.

mod emulate;
mod machine;
mod replay;
mod search;
mod simd;
mod system;
mod value;
mod verdict;

pub use emulate::{
    ApiCall, Emulation, EmulationLimits, Emulator, End, RecoveredString, SlotWrite, StringKind,
};
pub use machine::{Driver, Exit, Machine, Stop};
pub use replay::{Replay, replay};
pub use search::{
    ChainStep, Context, FreeValue, Limits, Search, Target, Witness, block_paths, find_witness,
};
pub use system::{FoundBy, Module, System, library_key, model_format};
pub use value::{Concrete, Domain, MAX_CONCRETE, Numbers, Terms};
pub use verdict::{Reachability, Verdict, decide};
