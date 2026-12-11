//! Relations of facts, with interned strings and indexes.

use std::collections::HashMap;
use std::sync::Arc;

/// A value in a fact. Strings are interned: `Sym` holds the index of the
/// string in the database's symbol table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Value {
    /// An unsigned 64-bit integer.
    Int(u64),
    /// An interned string.
    Sym(u32),
}

/// The facts of one relation. Facts are only ever added, so the facts
/// that a round of evaluation added are a contiguous range of rows.
#[derive(Clone, Debug, Default)]
pub struct Relation {
    arity: usize,
    rows: Vec<Box<[Value]>>,
    present: HashMap<Box<[Value]>, u32>,
    /// Indexes by the columns they key on: from the values of those columns
    /// to the rows that have them.
    indexes: HashMap<Vec<usize>, HashMap<Vec<Value>, Vec<u32>>>,
}

impl Relation {
    /// Creates an empty relation with `arity` columns.
    pub fn new(arity: usize) -> Relation {
        Relation {
            arity,
            ..Relation::default()
        }
    }

    /// Returns the number of columns.
    pub fn arity(&self) -> usize {
        self.arity
    }

    /// Returns the number of facts.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns true if there are no facts.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Returns a fact by row.
    pub fn row(&self, row: u32) -> &[Value] {
        &self.rows[row as usize]
    }

    /// Returns every fact, in the order added.
    pub fn rows(&self) -> impl Iterator<Item = &[Value]> {
        self.rows.iter().map(|row| &row[..])
    }

    /// Returns the row of a fact, if the relation has it.
    pub fn find(&self, values: &[Value]) -> Option<u32> {
        self.present.get(values).copied()
    }

    /// Adds a fact. Returns its row, and true if it is new.
    pub fn insert(&mut self, values: &[Value]) -> (u32, bool) {
        debug_assert_eq!(values.len(), self.arity);
        if let Some(&row) = self.present.get(values) {
            return (row, false);
        }
        let row = self.rows.len() as u32;
        let boxed: Box<[Value]> = values.into();
        for (columns, index) in &mut self.indexes {
            let key: Vec<Value> = columns.iter().map(|&column| values[column]).collect();
            index.entry(key).or_default().push(row);
        }
        self.present.insert(boxed.clone(), row);
        self.rows.push(boxed);
        (row, true)
    }

    /// Returns the rows whose values in `columns` equal `key`, if the
    /// relation has an index on those columns.
    pub fn indexed_rows(&self, columns: &[usize], key: &[Value]) -> Option<&[u32]> {
        let index = self.indexes.get(columns)?;
        Some(index.get(key).map(Vec::as_slice).unwrap_or(&[]))
    }

    /// Returns the rows whose values in `columns` equal `key`, building an
    /// index on those columns the first time.
    pub fn lookup(&mut self, columns: &[usize], key: &[Value]) -> &[u32] {
        if !self.indexes.contains_key(columns) {
            let mut index: HashMap<Vec<Value>, Vec<u32>> = HashMap::new();
            for (row, values) in self.rows.iter().enumerate() {
                let key: Vec<Value> = columns.iter().map(|&column| values[column]).collect();
                index.entry(key).or_default().push(row as u32);
            }
            self.indexes.insert(columns.to_vec(), index);
        }
        self.indexes[columns]
            .get(key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Facts, by relation, and the table of interned strings.
#[derive(Clone, Debug, Default)]
pub struct Database {
    relations: Vec<Relation>,
    symbols: Vec<Arc<str>>,
    symbol_index: HashMap<Arc<str>, u32>,
}

impl Database {
    /// Creates a database for relations with the given arities.
    pub fn new(arities: impl IntoIterator<Item = usize>) -> Database {
        Database {
            relations: arities.into_iter().map(Relation::new).collect(),
            ..Database::default()
        }
    }

    /// Interns a string.
    pub fn intern(&mut self, text: &str) -> Value {
        if let Some(&index) = self.symbol_index.get(text) {
            return Value::Sym(index);
        }
        let index = self.symbols.len() as u32;
        let text: Arc<str> = Arc::from(text);
        self.symbols.push(text.clone());
        self.symbol_index.insert(text, index);
        Value::Sym(index)
    }

    /// Returns the value of an interned string, if the database has it.
    pub fn symbol(&self, text: &str) -> Option<Value> {
        self.symbol_index.get(text).map(|&index| Value::Sym(index))
    }

    /// Returns the text of a symbol.
    pub fn text(&self, value: &Value) -> Option<&str> {
        match value {
            Value::Sym(index) => self.symbols.get(*index as usize).map(|text| &**text),
            Value::Int(_) => None,
        }
    }

    /// Returns a relation.
    pub fn relation(&self, index: usize) -> &Relation {
        &self.relations[index]
    }

    /// Returns a relation for changes.
    pub fn relation_mut(&mut self, index: usize) -> &mut Relation {
        &mut self.relations[index]
    }

    /// Returns the number of relations.
    pub fn relation_count(&self) -> usize {
        self.relations.len()
    }

    /// Adds an empty relation with `arity` columns and returns its index.
    pub fn add_relation(&mut self, arity: usize) -> usize {
        self.relations.push(Relation::new(arity));
        self.relations.len() - 1
    }

    /// Adds a fact to a relation. Returns true if it is new.
    pub fn insert(&mut self, relation: usize, values: &[Value]) -> bool {
        self.relations[relation].insert(values).1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relations_deduplicate_and_index() {
        let mut relation = Relation::new(2);
        assert_eq!(relation.insert(&[Value::Int(1), Value::Int(2)]), (0, true));
        assert_eq!(relation.insert(&[Value::Int(1), Value::Int(3)]), (1, true));
        assert_eq!(relation.insert(&[Value::Int(1), Value::Int(2)]), (0, false));
        assert_eq!(relation.lookup(&[0], &[Value::Int(1)]), &[0, 1]);
        // Indexes stay current as facts arrive.
        relation.insert(&[Value::Int(1), Value::Int(4)]);
        assert_eq!(relation.lookup(&[0], &[Value::Int(1)]), &[0, 1, 2]);
        assert_eq!(relation.lookup(&[1], &[Value::Int(3)]), &[1]);
        assert!(
            relation
                .lookup(&[0, 1], &[Value::Int(9), Value::Int(9)])
                .is_empty()
        );
    }

    #[test]
    fn interns_strings() {
        let mut database = Database::new([1]);
        let a = database.intern("CreateFileA");
        let b = database.intern("CreateFileA");
        assert_eq!(a, b);
        assert_eq!(database.text(&a), Some("CreateFileA"));
        assert_eq!(database.symbol("missing"), None);
    }
}
