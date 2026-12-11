//! Compiled rules.

use std::collections::BTreeSet;

use regex::Regex;

use crate::database::{Database, Value};

/// Identifies a relation in a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelationId(pub u32);

/// A relation of a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationInfo {
    /// The name, for messages and results.
    pub name: String,
    /// The number of columns.
    pub arity: usize,
    /// True if the engine records how each fact was derived.
    pub tracked: bool,
}

/// A term in a compiled rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    /// A variable, by index in the rule.
    Var(usize),
    /// A constant.
    Const(Value),
    /// A position that matches anything.
    Any,
}

/// A comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    /// Equal.
    Eq,
    /// Not equal.
    Ne,
    /// Less than.
    Lt,
    /// Less than or equal.
    Le,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Ge,
}

impl Compare {
    /// Applies the comparison. Integers compare by value and strings by
    /// text; an integer and a string are never equal or ordered.
    pub fn apply(self, left: &Value, right: &Value, database: &Database) -> bool {
        let text = |value: &Value| database.text(value);
        use std::cmp::Ordering;
        let ordering = match (left, right) {
            (Value::Int(a), Value::Int(b)) => Some(a.cmp(b)),
            (Value::Sym(a), Value::Sym(b)) if a == b => Some(Ordering::Equal),
            (Value::Sym(_), Value::Sym(_)) => text(left).zip(text(right)).map(|(a, b)| a.cmp(b)),
            _ => None,
        };
        match (self, ordering) {
            (Compare::Ne, None) => true,
            (_, None) => false,
            (Compare::Eq, Some(order)) => order == Ordering::Equal,
            (Compare::Ne, Some(order)) => order != Ordering::Equal,
            (Compare::Lt, Some(order)) => order == Ordering::Less,
            (Compare::Le, Some(order)) => order != Ordering::Greater,
            (Compare::Gt, Some(order)) => order == Ordering::Greater,
            (Compare::Ge, Some(order)) => order != Ordering::Less,
        }
    }
}

/// A test on strings.
#[derive(Clone, Debug)]
pub enum Builtin {
    /// The first string starts with the second.
    Prefix,
    /// The first string ends with the second.
    Suffix,
    /// The first string contains the second.
    Contains,
    /// The two strings are equal, ignoring ASCII case.
    IEqual,
    /// The string matches a regular expression, compiled when the rule is.
    Regex(Regex),
}

impl PartialEq for Builtin {
    fn eq(&self, other: &Builtin) -> bool {
        match (self, other) {
            (Builtin::Regex(a), Builtin::Regex(b)) => a.as_str() == b.as_str(),
            (a, b) => std::mem::discriminant(a) == std::mem::discriminant(b),
        }
    }
}

impl Eq for Builtin {}

/// A literal in the body of a compiled rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Literal {
    /// A fact of a relation exists, or with `negated`, doesn't.
    Atom {
        /// The relation.
        relation: RelationId,
        /// The terms, one per column.
        terms: Vec<Term>,
        /// True for negation.
        negated: bool,
    },
    /// A comparison of two terms.
    Compare {
        /// The left term.
        left: Term,
        /// The operator.
        op: Compare,
        /// The right term.
        right: Term,
    },
    /// A test on strings. The first term is the string to test. For
    /// [`Builtin::Regex`], the second term is unused.
    Builtin {
        /// The test.
        builtin: Builtin,
        /// The terms.
        terms: [Term; 2],
    },
    /// The number of distinct values of `counted` for which `body` holds,
    /// compared with `bound`. Variables that the body shares with the rest
    /// of the rule group the count.
    Count {
        /// The variables whose distinct values are counted.
        counted: Vec<usize>,
        /// The literals that must hold.
        body: Vec<Literal>,
        /// The operator.
        op: Compare,
        /// The number to compare the count with.
        bound: Term,
    },
}

impl Literal {
    /// Adds the relations that the literal reads to `relations`, with true
    /// for relations that it negates or counts, which must be complete
    /// before it runs.
    pub fn dependencies(&self, out: &mut Vec<(RelationId, bool)>) {
        match self {
            Literal::Atom {
                relation, negated, ..
            } => out.push((*relation, *negated)),
            Literal::Count { body, .. } => {
                let mut inner = Vec::new();
                for literal in body {
                    literal.dependencies(&mut inner);
                }
                out.extend(inner.into_iter().map(|(relation, _)| (relation, true)));
            }
            Literal::Compare { .. } | Literal::Builtin { .. } => {}
        }
    }
}

/// A compiled rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The relation that the rule derives facts of.
    pub head: RelationId,
    /// The terms of the derived fact.
    pub head_terms: Vec<Term>,
    /// The body, in the order to join it.
    pub body: Vec<Literal>,
    /// The number of variables.
    pub variables: usize,
    /// A label for messages and derivations, such as the rule's name and
    /// the position of the clause.
    pub label: String,
}

/// A compiled program.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    /// The relations, indexed by [`RelationId`]. Relations that no rule
    /// derives are inputs.
    pub relations: Vec<RelationInfo>,
    /// The rules.
    pub rules: Vec<Rule>,
}

impl Program {
    /// Returns the identifier of the relation with the given name.
    pub fn relation(&self, name: &str) -> Option<RelationId> {
        self.relations
            .iter()
            .position(|relation| relation.name == name)
            .map(|index| RelationId(index as u32))
    }

    /// Returns the information about a relation.
    pub fn info(&self, relation: RelationId) -> &RelationInfo {
        &self.relations[relation.0 as usize]
    }
}

/// Groups the derived relations of a program into strata, in the order to
/// evaluate them: each stratum is a strongly connected component of the
/// dependency graph, and comes after the strata it depends on. Returns an
/// error naming a relation that depends on itself through negation or
/// counting, which has no stratification.
pub fn strata(program: &Program) -> Result<Vec<Vec<RelationId>>, String> {
    let count = program.relations.len();
    let derived: BTreeSet<usize> = program
        .rules
        .iter()
        .map(|rule| rule.head.0 as usize)
        .collect();
    // Edges from a head to the relations its body reads.
    let mut edges: Vec<Vec<(usize, bool)>> = vec![Vec::new(); count];
    for rule in &program.rules {
        let mut dependencies = Vec::new();
        for literal in &rule.body {
            literal.dependencies(&mut dependencies);
        }
        for (relation, strict) in dependencies {
            if derived.contains(&(relation.0 as usize)) {
                edges[rule.head.0 as usize].push((relation.0 as usize, strict));
            }
        }
    }
    // Tarjan's algorithm, iterative, over the derived relations. It
    // produces components in reverse topological order: each after the
    // ones it reaches, which here are its dependencies.
    let mut index = vec![usize::MAX; count];
    let mut low = vec![0; count];
    let mut on_stack = vec![false; count];
    let mut stack = Vec::new();
    let mut components: Vec<Vec<usize>> = Vec::new();
    let mut counter = 0;
    for &root in &derived {
        if index[root] != usize::MAX {
            continue;
        }
        let mut frames = vec![(root, 0usize)];
        index[root] = counter;
        low[root] = counter;
        counter += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (node, ref mut next)) = frames.last_mut() {
            if let Some(&(successor, _)) = edges[node].get(*next) {
                *next += 1;
                if index[successor] == usize::MAX {
                    index[successor] = counter;
                    low[successor] = counter;
                    counter += 1;
                    stack.push(successor);
                    on_stack[successor] = true;
                    frames.push((successor, 0));
                } else if on_stack[successor] {
                    low[node] = low[node].min(index[successor]);
                }
                continue;
            }
            frames.pop();
            if let Some(&(parent, _)) = frames.last() {
                low[parent] = low[parent].min(low[node]);
            }
            if low[node] == index[node] {
                let mut component = Vec::new();
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                component.sort_unstable();
                components.push(component);
            }
        }
    }
    for component in &components {
        for &relation in component {
            for &(dependency, strict) in &edges[relation] {
                if strict && component.contains(&dependency) {
                    return Err(program.relations[relation].name.clone());
                }
            }
        }
    }
    Ok(components
        .into_iter()
        .map(|component| {
            component
                .into_iter()
                .map(|relation| RelationId(relation as u32))
                .collect()
        })
        .collect())
}
