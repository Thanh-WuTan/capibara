//! Facts about a program, which rules match against.
//!
//! The fact schema in `schema/facts.toml` defines the predicates. This
//! crate extracts facts from a loaded file and its recovered code, keeps
//! them in a [`Facts`] set, and saves and reads them as snapshots.

mod db;
mod extract;
mod snapshot;

pub use db::{
    Argument, FactError, Facts, PredicateDef, Schema, SchemaError, Term, Type, check,
    is_identifier, parse_schema, schema,
};
pub use extract::extract;
pub use snapshot::{
    Metadata, SnapshotError, parse_fact, parse_term, read_snapshot, write_snapshot,
};
