//! Data about operating systems and compilers that Capibara's analyses
//! need: calling conventions, function prototypes, functions that never
//! return, names of functions imported by ordinal, and system call numbers.
//!
//! The data is embedded in the executable. Most of it comes from files that
//! Ghidra ships, vendored under `third_party/ghidra`, and the rest from
//! Capibara's own files under `data/platform`.

mod convention;
mod noreturn;
mod ordinals;
mod prototypes;
mod syscalls;

pub use convention::{CompilerSpec, Convention, Location, ParamEntry, ValueClass, compiler_spec};
pub use noreturn::{is_noreturn, normalize};
pub use ordinals::ordinal_name;
pub use prototypes::{
    CallingConvention, Parameter, Prototype, Type, exported_names, import_stack_change,
    is_c_runtime, prototype,
};
pub use syscalls::linux_syscall_name;
