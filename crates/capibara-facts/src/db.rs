//! The fact database and the fact schema.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::Deserialize;
use thiserror::Error;

/// A value in a fact.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Term {
    /// An unsigned 64-bit integer, such as an address.
    Int(u64),
    /// Text.
    Str(Arc<str>),
}

impl Term {
    /// Creates a string term.
    pub fn str(text: &str) -> Term {
        Term::Str(Arc::from(text))
    }

    /// Returns the type of the term.
    pub fn kind(&self) -> Type {
        match self {
            Term::Int(_) => Type::Int,
            Term::Str(_) => Type::String,
        }
    }

    /// Returns the integer, if the term is one.
    pub fn as_int(&self) -> Option<u64> {
        match self {
            Term::Int(value) => Some(*value),
            Term::Str(_) => None,
        }
    }

    /// Returns the text, if the term is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Term::Str(text) => Some(text),
            Term::Int(_) => None,
        }
    }
}

impl From<u64> for Term {
    fn from(value: u64) -> Term {
        Term::Int(value)
    }
}

impl From<&str> for Term {
    fn from(text: &str) -> Term {
        Term::str(text)
    }
}

impl From<String> for Term {
    fn from(text: String) -> Term {
        Term::Str(Arc::from(text))
    }
}

impl fmt::Display for Term {
    /// Writes the term as the rule language and snapshots write it:
    /// integers below 4096 in decimal and others in hexadecimal, and strings
    /// in double quotes with escapes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Term::Int(value) if *value < 4096 => write!(f, "{value}"),
            Term::Int(value) => write!(f, "{value:#x}"),
            Term::Str(text) => {
                f.write_str("\"")?;
                for character in text.chars() {
                    match character {
                        '"' => f.write_str("\\\"")?,
                        '\\' => f.write_str("\\\\")?,
                        '\n' => f.write_str("\\n")?,
                        '\r' => f.write_str("\\r")?,
                        '\t' => f.write_str("\\t")?,
                        c if c.is_control() => write!(f, "\\u{{{:x}}}", c as u32)?,
                        c => write!(f, "{c}")?,
                    }
                }
                f.write_str("\"")
            }
        }
    }
}

/// The type of an argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// An unsigned 64-bit integer.
    Int,
    /// Text.
    String,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Type::Int => "int",
            Type::String => "string",
        })
    }
}

/// An argument of a predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argument {
    /// The name, for documentation and error messages.
    pub name: String,
    /// The type.
    pub kind: Type,
}

/// A predicate of the fact schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredicateDef {
    /// The name.
    pub name: String,
    /// The arguments.
    pub arguments: Vec<Argument>,
    /// What a fact of this predicate means.
    pub description: String,
}

/// The fact schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schema {
    /// The version, such as `0.1.0`.
    pub version: String,
    /// The predicates, in the order of the schema file.
    pub predicates: Vec<PredicateDef>,
}

impl Schema {
    /// Returns the predicate with the given name.
    pub fn predicate(&self, name: &str) -> Option<&PredicateDef> {
        self.predicates
            .iter()
            .find(|predicate| predicate.name == name)
    }
}

/// An error in a schema file.
#[derive(Debug, Error)]
#[error("invalid fact schema: {0}")]
pub struct SchemaError(String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaFile {
    version: String,
    predicate: Vec<PredicateFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PredicateFile {
    name: String,
    arguments: Vec<String>,
    description: String,
}

/// Parses a schema file.
pub fn parse_schema(text: &str) -> Result<Schema, SchemaError> {
    let file: SchemaFile = toml::from_str(text).map_err(|error| SchemaError(error.to_string()))?;
    let mut predicates = Vec::new();
    let mut names = BTreeSet::new();
    for predicate in file.predicate {
        if !names.insert(predicate.name.clone()) {
            return Err(SchemaError(format!(
                "predicate {} appears twice",
                predicate.name
            )));
        }
        if !is_identifier(&predicate.name) {
            return Err(SchemaError(format!(
                "bad predicate name {:?}",
                predicate.name
            )));
        }
        let mut arguments = Vec::new();
        for argument in predicate.arguments {
            let (name, kind) = argument
                .split_once(':')
                .ok_or_else(|| SchemaError(format!("argument {argument:?} has no type")))?;
            let kind = match kind.trim() {
                "int" => Type::Int,
                "string" => Type::String,
                other => return Err(SchemaError(format!("unknown type {other:?}"))),
            };
            arguments.push(Argument {
                name: name.trim().to_string(),
                kind,
            });
        }
        predicates.push(PredicateDef {
            name: predicate.name,
            arguments,
            description: predicate.description,
        });
    }
    Ok(Schema {
        version: file.version,
        predicates,
    })
}

/// Returns true if `text` is a predicate or variable name: a lowercase
/// letter, then lowercase letters, digits, and underscores.
pub fn is_identifier(text: &str) -> bool {
    let mut characters = text.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Returns the fact schema that this version of Capibara extracts.
pub fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        parse_schema(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schema/facts.toml"
        )))
        .expect("embedded fact schema")
    })
}

/// An error from adding a fact that doesn't fit the schema.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FactError {
    /// The predicate isn't in the schema.
    #[error("unknown predicate {0}")]
    UnknownPredicate(String),
    /// The fact has the wrong number of arguments.
    #[error("{predicate} takes {expected} arguments, not {found}")]
    Arity {
        /// The predicate.
        predicate: String,
        /// The number that the schema gives.
        expected: usize,
        /// The number that the fact has.
        found: usize,
    },
    /// An argument has the wrong type.
    #[error("argument {index} of {predicate} must be {expected}")]
    Type {
        /// The predicate.
        predicate: String,
        /// The argument index.
        index: usize,
        /// The type that the schema gives.
        expected: Type,
    },
}

/// A set of facts, by predicate. Each relation is sorted and has no
/// duplicates, so that output that iterates over facts is deterministic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    relations: BTreeMap<String, BTreeSet<Vec<Term>>>,
}

impl Facts {
    /// Creates an empty set.
    pub fn new() -> Facts {
        Facts::default()
    }

    /// Adds a fact, after checking it against the schema.
    pub fn insert(&mut self, predicate: &str, terms: Vec<Term>) -> Result<(), FactError> {
        check(schema(), predicate, &terms)?;
        self.relations
            .entry(predicate.to_string())
            .or_default()
            .insert(terms);
        Ok(())
    }

    /// Adds a fact that the caller knows fits the schema. Extraction uses
    /// this; a mismatch is a bug, which tests catch.
    pub(crate) fn add(&mut self, predicate: &str, terms: Vec<Term>) {
        debug_assert_eq!(check(schema(), predicate, &terms), Ok(()));
        self.relations
            .entry(predicate.to_string())
            .or_default()
            .insert(terms);
    }

    /// Returns the facts of a predicate.
    pub fn relation(&self, predicate: &str) -> impl Iterator<Item = &[Term]> {
        self.relations
            .get(predicate)
            .into_iter()
            .flat_map(|facts| facts.iter().map(Vec::as_slice))
    }

    /// Returns the predicates that have facts, in order.
    pub fn predicates(&self) -> impl Iterator<Item = &str> {
        self.relations.keys().map(String::as_str)
    }

    /// Returns true if the set contains the fact.
    pub fn contains(&self, predicate: &str, terms: &[Term]) -> bool {
        self.relations
            .get(predicate)
            .is_some_and(|facts| facts.contains(terms))
    }

    /// Returns the number of facts.
    pub fn len(&self) -> usize {
        self.relations.values().map(BTreeSet::len).sum()
    }

    /// Returns true if there are no facts.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Checks a fact against a schema.
pub fn check(schema: &Schema, predicate: &str, terms: &[Term]) -> Result<(), FactError> {
    let definition = schema
        .predicate(predicate)
        .ok_or_else(|| FactError::UnknownPredicate(predicate.to_string()))?;
    if definition.arguments.len() != terms.len() {
        return Err(FactError::Arity {
            predicate: predicate.to_string(),
            expected: definition.arguments.len(),
            found: terms.len(),
        });
    }
    for (index, (argument, term)) in definition.arguments.iter().zip(terms).enumerate() {
        if argument.kind != term.kind() {
            return Err(FactError::Type {
                predicate: predicate.to_string(),
                index,
                expected: argument.kind,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_schema_parses() {
        let schema = schema();
        assert!(schema.version.starts_with("0."));
        let import = schema.predicate("import").unwrap();
        assert_eq!(import.arguments.len(), 3);
        assert_eq!(import.arguments[2].kind, Type::Int);
        assert!(schema.predicates.iter().all(|p| !p.description.is_empty()));
    }

    #[test]
    fn rejects_bad_schemas() {
        let twice = r#"
            version = "0.1.0"
            [[predicate]]
            name = "a"
            arguments = []
            description = "x"
            [[predicate]]
            name = "a"
            arguments = []
            description = "x"
        "#;
        assert!(parse_schema(twice).is_err());
        let bad_type = r#"
            version = "0.1.0"
            [[predicate]]
            name = "a"
            arguments = ["x: float"]
            description = "x"
        "#;
        assert!(parse_schema(bad_type).is_err());
        let bad_name = r#"
            version = "0.1.0"
            [[predicate]]
            name = "Bad"
            arguments = []
            description = "x"
        "#;
        assert!(parse_schema(bad_name).is_err());
    }

    #[test]
    fn checks_facts_against_the_schema() {
        let mut facts = Facts::new();
        facts
            .insert(
                "import",
                vec!["kernel32.dll".into(), "Sleep".into(), 0x1000.into()],
            )
            .unwrap();
        // Duplicates are kept once.
        facts
            .insert(
                "import",
                vec!["kernel32.dll".into(), "Sleep".into(), 0x1000.into()],
            )
            .unwrap();
        assert_eq!(facts.len(), 1);
        assert!(matches!(
            facts.insert("nonsense", vec![]),
            Err(FactError::UnknownPredicate(_))
        ));
        assert!(matches!(
            facts.insert("function", vec![]),
            Err(FactError::Arity { .. })
        ));
        assert!(matches!(
            facts.insert("function", vec!["main".into()]),
            Err(FactError::Type { .. })
        ));
    }

    #[test]
    fn writes_terms() {
        assert_eq!(Term::Int(16).to_string(), "16");
        assert_eq!(Term::Int(0x401000).to_string(), "0x401000");
        assert_eq!(Term::str("a\"b\\c\n").to_string(), r#""a\"b\\c\n""#);
        assert_eq!(Term::str("\u{1}").to_string(), r#""\u{1}""#);
        assert_eq!(Term::str("résumé").to_string(), "\"résumé\"");
    }
}
