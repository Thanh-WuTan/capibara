//! Simplification of linear mixed boolean-arithmetic expressions by their
//! signatures, following the SiMBA method of Reichenwallner and Meerwein
//! (2022).
//!
//! A linear MBA expression is a sum of bitwise expressions of some atoms,
//! each with a constant coefficient, such as `(x ^ y) + 2 * (x & y)`.
//! Bitwise expressions work on each bit alone, so such an expression is
//! determined by its values on the 2^t inputs where each of its t atoms is 0
//! or 1. From those values, the signature, the method computes the
//! expression's coefficients on the basis of conjunctions of atoms, and
//! looks for a smaller equivalent: a constant, one bitwise expression with a
//! coefficient, or the sum of conjunctions. Rewriting needs the encoding to
//! keep its exact shape; the signature doesn't care how a compiler
//! rearranged it.
//!
//! An atom is anything that isn't linear MBA itself: an input, an opaque
//! operation, a product of two non-constant values, or arithmetic inside a
//! bitwise operation. Constants other than 0 and all ones inside bitwise
//! operations are atoms too, since their bits differ. An identity that
//! holds for all values of an atom holds for its actual value.

use std::collections::{BTreeSet, HashMap};

use egg::{Id, Language, RecExpr};

use crate::expressions::{BitVector, mask};

/// The most atoms of an expression that the method simplifies: the
/// signature has 2^t entries.
const MAX_ATOMS: usize = 4;
/// Random inputs that check each simplification.
const CHECKS: usize = 24;

/// What a node of an expression is, for the method.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// An atom.
    Atom,
    /// A bitwise expression of atoms, at a width, with its atoms.
    Bitwise(u64, BTreeSet<Id>),
    /// A linear combination of bitwise expressions, at a width, with its
    /// atoms.
    Linear(u64, BTreeSet<Id>),
    /// A number.
    Number(u64),
}

impl Kind {
    fn width_and_atoms(&self) -> Option<(u64, &BTreeSet<Id>)> {
        match self {
            Kind::Bitwise(width, atoms) | Kind::Linear(width, atoms) => Some((*width, atoms)),
            _ => None,
        }
    }
}

/// Simplifies the linear MBA parts of an expression and returns an
/// equivalent expression, which is never larger.
pub(crate) fn simplify_linear(expression: &RecExpr<BitVector>) -> RecExpr<BitVector> {
    // Equal nodes must be one node, so that an atom used twice is one atom.
    let expression = &hash_cons(expression);
    let nodes = expression.as_ref();
    let mut kinds: Vec<Kind> = Vec::with_capacity(nodes.len());
    let number = |kinds: &Vec<Kind>, id: Id| match kinds[usize::from(id)] {
        Kind::Number(value) => Some(value),
        _ => None,
    };
    for node in nodes {
        let kind = match node {
            BitVector::Number(value) => Kind::Number(*value),
            BitVector::Input(_) | BitVector::Opaque(..) => Kind::Atom,
            BitVector::And([w, a, b]) | BitVector::Or([w, a, b]) | BitVector::Xor([w, a, b]) => {
                let width = number(&kinds, *w).unwrap_or(0);
                let mut atoms = BTreeSet::new();
                for child in [*a, *b] {
                    match &kinds[usize::from(child)] {
                        Kind::Bitwise(child_width, child_atoms) if *child_width == width => {
                            atoms.extend(child_atoms.iter().copied())
                        }
                        Kind::Number(value) if *value == 0 || *value == mask(width) => {}
                        // Anything else, arithmetic included, is an atom of
                        // this expression.
                        _ => {
                            atoms.insert(child);
                        }
                    }
                }
                Kind::Bitwise(width, atoms)
            }
            BitVector::Not([w, a]) => {
                let width = number(&kinds, *w).unwrap_or(0);
                match &kinds[usize::from(*a)] {
                    Kind::Bitwise(child_width, atoms) if *child_width == width => {
                        Kind::Bitwise(width, atoms.clone())
                    }
                    Kind::Number(_) => Kind::Bitwise(width, BTreeSet::new()),
                    _ => Kind::Bitwise(width, BTreeSet::from([*a])),
                }
            }
            BitVector::Add([w, a, b]) | BitVector::Sub([w, a, b]) => {
                let width = number(&kinds, *w).unwrap_or(0);
                let mut atoms = BTreeSet::new();
                for child in [*a, *b] {
                    match &kinds[usize::from(child)] {
                        Kind::Number(_) => {}
                        kind => match kind.width_and_atoms() {
                            Some((child_width, child_atoms)) if child_width == width => {
                                atoms.extend(child_atoms.iter().copied())
                            }
                            _ => {
                                atoms.insert(child);
                            }
                        },
                    }
                }
                Kind::Linear(width, atoms)
            }
            BitVector::Neg([w, a]) => {
                let width = number(&kinds, *w).unwrap_or(0);
                match kinds[usize::from(*a)].width_and_atoms() {
                    Some((child_width, atoms)) if child_width == width => {
                        Kind::Linear(width, atoms.clone())
                    }
                    _ => Kind::Linear(width, BTreeSet::from([*a])),
                }
            }
            BitVector::Mul([w, a, b]) => {
                let width = number(&kinds, *w).unwrap_or(0);
                // Only a constant times a linear expression is linear.
                let other = match (number(&kinds, *a), number(&kinds, *b)) {
                    (Some(_), _) => Some(*b),
                    (_, Some(_)) => Some(*a),
                    _ => None,
                };
                match other {
                    Some(other) => match kinds[usize::from(other)].width_and_atoms() {
                        Some((child_width, atoms)) if child_width == width => {
                            Kind::Linear(width, atoms.clone())
                        }
                        _ => Kind::Linear(width, BTreeSet::from([other])),
                    },
                    None => Kind::Atom,
                }
            }
            // A shift is a multiplication after conversion; anything else
            // is an atom.
            BitVector::Shl(_) => Kind::Atom,
        };
        kinds.push(kind);
    }
    // Rebuild the expression, replacing each linear node by a smaller
    // equivalent where one exists.
    let mut rebuilt = RecExpr::default();
    let mut mapping: Vec<Id> = Vec::with_capacity(nodes.len());
    let original_size = sizes(nodes);
    for (index, node) in nodes.iter().enumerate() {
        let renamed = node
            .clone()
            .map_children(|child| mapping[usize::from(child)]);
        let mut id = rebuilt.add(renamed);
        if let Some((width, atoms)) = kinds[index].width_and_atoms()
            && original_size[index] >= 2
        {
            let mut candidates = Vec::new();
            if atoms.len() <= MAX_ATOMS
                && let Some(candidate) = signature_form(&mut rebuilt, id, width, atoms, &mapping)
            {
                candidates.push(candidate);
            }
            if let Some(candidate) = lifted_form(&mut rebuilt, id, width, atoms, &kinds, &mapping) {
                candidates.push(candidate);
            }
            for candidate in candidates {
                if size_of(&rebuilt, candidate) < size_of(&rebuilt, id) {
                    id = candidate;
                }
            }
        }
        mapping.push(id);
    }
    let root = *mapping.last().expect("expressions have a root");
    prune(&rebuilt, root)
}

/// Rebuilds an expression with each distinct node once.
fn hash_cons(expression: &RecExpr<BitVector>) -> RecExpr<BitVector> {
    let mut rebuilt = RecExpr::default();
    let mut seen: HashMap<BitVector, Id> = HashMap::new();
    let mut mapping: Vec<Id> = Vec::with_capacity(expression.as_ref().len());
    for node in expression.as_ref() {
        let renamed = node
            .clone()
            .map_children(|child| mapping[usize::from(child)]);
        let id = *seen
            .entry(renamed.clone())
            .or_insert_with(|| rebuilt.add(renamed));
        mapping.push(id);
    }
    let root = *mapping.last().expect("expressions have a root");
    prune(&rebuilt, root)
}

/// The operations of the sub-expression of each node, counting shared
/// nodes once.
fn sizes(nodes: &[BitVector]) -> Vec<usize> {
    let mut expression = RecExpr::default();
    let mut result = Vec::with_capacity(nodes.len());
    for node in nodes {
        let id = expression.add(node.clone());
        result.push(size_of(&expression, id));
    }
    result
}

/// The operations of the sub-expression rooted at a node.
fn size_of(expression: &RecExpr<BitVector>, root: Id) -> usize {
    let nodes = expression.as_ref();
    let mut used = vec![false; nodes.len()];
    let mut stack = vec![root];
    let mut count = 0;
    while let Some(id) = stack.pop() {
        let index = usize::from(id);
        if used[index] {
            continue;
        }
        used[index] = true;
        if !matches!(nodes[index], BitVector::Number(_) | BitVector::Input(_)) {
            count += 1;
            stack.extend(nodes[index].children().iter().copied());
        }
    }
    count
}

/// Evaluates the sub-expression rooted at `root`, with values for some
/// atoms. Returns `None` for a node it can't evaluate, such as an opaque
/// node without a value.
fn evaluate(
    expression: &RecExpr<BitVector>,
    root: Id,
    values: &HashMap<Id, u64>,
    memo: &mut HashMap<Id, u64>,
) -> Option<u64> {
    if let Some(&value) = values.get(&root).or_else(|| memo.get(&root)) {
        return Some(value);
    }
    let node = &expression[root];
    let child = |id: Id, memo: &mut HashMap<Id, u64>| evaluate(expression, id, values, memo);
    let result = match node {
        BitVector::Number(value) => *value,
        BitVector::Input(_) | BitVector::Opaque(..) => return None,
        BitVector::Not([w, a]) => {
            let width = child(*w, memo)?;
            !child(*a, memo)? & mask(width)
        }
        BitVector::Neg([w, a]) => {
            let width = child(*w, memo)?;
            child(*a, memo)?.wrapping_neg() & mask(width)
        }
        BitVector::Add([w, a, b])
        | BitVector::Sub([w, a, b])
        | BitVector::Mul([w, a, b])
        | BitVector::And([w, a, b])
        | BitVector::Or([w, a, b])
        | BitVector::Xor([w, a, b])
        | BitVector::Shl([w, a, b]) => {
            let width = child(*w, memo)?;
            let (x, y) = (child(*a, memo)?, child(*b, memo)?);
            let value = match node {
                BitVector::Add(_) => x.wrapping_add(y),
                BitVector::Sub(_) => x.wrapping_sub(y),
                BitVector::Mul(_) => x.wrapping_mul(y),
                BitVector::And(_) => x & y,
                BitVector::Or(_) => x | y,
                BitVector::Xor(_) => x ^ y,
                _ => {
                    if y >= width {
                        0
                    } else {
                        x << y
                    }
                }
            };
            value & mask(width)
        }
    };
    memo.insert(root, result);
    Some(result)
}

/// Looks for a smaller expression equivalent to the linear expression at
/// `root`, by its signature, and adds it to `expression`. `atoms` are ids
/// of the original expression, which `mapping` translates.
fn signature_form(
    expression: &mut RecExpr<BitVector>,
    root: Id,
    width: u64,
    atoms: &BTreeSet<Id>,
    mapping: &[Id],
) -> Option<Id> {
    let atoms: Vec<Id> = atoms
        .iter()
        .map(|&atom| mapping[usize::from(atom)])
        .collect();
    let count = atoms.len();
    let full = mask(width);
    // E(v) for every v in {0, 1}^t.
    let mut values = Vec::with_capacity(1 << count);
    for assignment in 0..(1usize << count) {
        let inputs: HashMap<Id, u64> = atoms
            .iter()
            .enumerate()
            .map(|(position, &atom)| (atom, ((assignment >> position) & 1) as u64))
            .collect();
        values.push(evaluate(expression, root, &inputs, &mut HashMap::new())?);
    }
    let at_zero = values[0];
    // The signature: s(v) = E(v) - 2 E(0).
    let signature: Vec<u64> = values
        .iter()
        .map(|value| value.wrapping_sub(at_zero.wrapping_mul(2)) & full)
        .collect();
    let candidate = build_candidate(expression, width, &atoms, at_zero, &signature)?;
    // Check the candidate on random values of the atoms.
    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (root_hash(root) << 1);
    for _ in 0..CHECKS {
        let inputs: HashMap<Id, u64> = atoms
            .iter()
            .map(|&atom| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (atom, state & full)
            })
            .collect();
        let original = evaluate(expression, root, &inputs, &mut HashMap::new())?;
        let simplified = evaluate(expression, candidate, &inputs, &mut HashMap::new())?;
        if original != simplified {
            return None;
        }
    }
    Some(candidate)
}

/// The most atoms of a lifted expression, its linear operands and their
/// atoms together.
const MAX_COMBINED_ATOMS: usize = 8;

/// The coefficients of a linear MBA expression on the basis of
/// conjunctions of its atoms, by subset of the atoms, with the expression's
/// value at zero. Evaluates the expression at every 0 or 1 input.
fn coefficients(
    expression: &RecExpr<BitVector>,
    root: Id,
    atoms: &[Id],
    width: u64,
) -> Option<(Vec<u64>, u64)> {
    let full = mask(width);
    let mut values = Vec::with_capacity(1 << atoms.len());
    for assignment in 0..(1usize << atoms.len()) {
        let inputs: HashMap<Id, u64> = atoms
            .iter()
            .enumerate()
            .map(|(position, &atom)| (atom, ((assignment >> position) & 1) as u64))
            .collect();
        values.push(evaluate(expression, root, &inputs, &mut HashMap::new())?);
    }
    let at_zero = values[0];
    // E = E(0) + sum of c_S AND(S), so c_S is the Moebius transform of
    // E(v) - E(0).
    let mut result: Vec<u64> = values
        .iter()
        .map(|value| value.wrapping_sub(at_zero) & full)
        .collect();
    for bit in 0..atoms.len() {
        for subset in 0..result.len() {
            if subset & (1 << bit) != 0 {
                result[subset] = result[subset].wrapping_sub(result[subset ^ (1 << bit)]) & full;
            }
        }
    }
    Some((result, at_zero))
}

/// The inverse of an odd number modulo 2^64, by Newton's iteration.
fn inverse(value: u64) -> u64 {
    let mut inverse = value;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(value.wrapping_mul(inverse)));
    }
    inverse
}

/// Solves `matrix * unknowns = targets` modulo 2^width for a few unknowns.
/// Elimination picks, in each column, the entry with the fewest trailing
/// zero bits, 2^k times an odd number, and scales its row so that the
/// entry is 2^k; back-substitution divides by 2^k exactly. Free unknowns
/// are 0. The caller checks the solution, so a system without one gives a
/// wrong answer, which the check rejects.
fn solve(
    mut matrix: Vec<Vec<u64>>,
    mut targets: Vec<u64>,
    unknowns: usize,
    width: u64,
) -> Option<Vec<u64>> {
    let full = mask(width);
    let rows = matrix.len();
    let mut pivots: Vec<(usize, usize, u32)> = Vec::new();
    let mut row = 0;
    for column in 0..unknowns {
        if row >= rows {
            break;
        }
        let Some(found) = (row..rows)
            .filter(|&candidate| matrix[candidate][column] & full != 0)
            .min_by_key(|&candidate| (matrix[candidate][column] & full).trailing_zeros())
        else {
            continue;
        };
        matrix.swap(row, found);
        targets.swap(row, found);
        let entry = matrix[row][column] & full;
        let shift = entry.trailing_zeros();
        let scale = inverse(entry >> shift);
        for value in matrix[row].iter_mut() {
            *value = value.wrapping_mul(scale) & full;
        }
        targets[row] = targets[row].wrapping_mul(scale) & full;
        // Every entry below has at least as many trailing zeros, so the
        // pivot divides it.
        for other in row + 1..rows {
            let below = matrix[other][column] & full;
            if below == 0 {
                continue;
            }
            let factor = below >> shift;
            let pivot_row = matrix[row].clone();
            for (entry, &pivot) in matrix[other].iter_mut().zip(&pivot_row) {
                *entry = entry.wrapping_sub(factor.wrapping_mul(pivot)) & full;
            }
            targets[other] = targets[other].wrapping_sub(factor.wrapping_mul(targets[row])) & full;
        }
        pivots.push((row, column, shift));
        row += 1;
    }
    let mut solution = vec![0u64; unknowns];
    for &(row, column, shift) in pivots.iter().rev() {
        let mut rest = targets[row];
        for position in column + 1..unknowns {
            rest = rest.wrapping_sub(matrix[row][position].wrapping_mul(solution[position]));
        }
        let rest = rest & full;
        if shift > 0 && rest & ((1u64 << shift) - 1) != 0 {
            return None;
        }
        solution[column] = (rest >> shift) & full;
    }
    Some(solution)
}

/// For a linear expression with bitwise operations on linear operands,
/// such as (p + q + 1) + (~p | ~q), writes the expression's linear part in
/// terms of those operands, which makes it a linear MBA expression of the
/// operands alone, and simplifies that by its signature.
fn lifted_form(
    expression: &mut RecExpr<BitVector>,
    root: Id,
    width: u64,
    atoms: &BTreeSet<Id>,
    kinds: &[Kind],
    mapping: &[Id],
) -> Option<Id> {
    let full = mask(width);
    // The operands: atoms that are linear expressions at the same width.
    let operands: Vec<Id> = atoms
        .iter()
        .copied()
        .filter(|&atom| matches!(&kinds[usize::from(atom)], Kind::Linear(atom_width, _) if *atom_width == width))
        .collect();
    if operands.is_empty() || operands.len() > MAX_ATOMS {
        return None;
    }
    // The base atoms: the other atoms, and the atoms of the operands.
    let mut base: BTreeSet<Id> = atoms
        .iter()
        .copied()
        .filter(|atom| !operands.contains(atom))
        .collect();
    for &operand in &operands {
        let (_, operand_atoms) = kinds[usize::from(operand)].width_and_atoms()?;
        base.extend(operand_atoms.iter().copied());
    }
    let base: Vec<Id> = base
        .into_iter()
        .map(|atom| mapping[usize::from(atom)])
        .collect();
    let operands: Vec<Id> = operands
        .into_iter()
        .map(|atom| mapping[usize::from(atom)])
        .collect();
    if base.len() + operands.len() > MAX_COMBINED_ATOMS {
        return None;
    }
    // The expression over operands and base atoms, as if independent: base
    // atoms may only appear alone, with a coefficient.
    let combined: Vec<Id> = operands.iter().chain(&base).copied().collect();
    let (outer, outer_zero) = coefficients(expression, root, &combined, width)?;
    let operand_bits = operands.len();
    let mut base_terms = vec![0u64; base.len()];
    for (subset, &coefficient) in outer.iter().enumerate().skip(1) {
        if coefficient == 0 {
            continue;
        }
        let base_part = subset >> operand_bits;
        if base_part == 0 {
            continue;
        }
        if base_part.count_ones() != 1 || subset & ((1 << operand_bits) - 1) != 0 {
            return None;
        }
        base_terms[base_part.trailing_zeros() as usize] = coefficient;
    }
    // Each operand must be an affine function of the base atoms.
    let mut operand_terms = Vec::with_capacity(operands.len());
    let mut operand_zeros = Vec::with_capacity(operands.len());
    for &operand in &operands {
        let (terms, zero) = coefficients(expression, operand, &base, width)?;
        let mut affine = vec![0u64; base.len()];
        for (subset, &coefficient) in terms.iter().enumerate().skip(1) {
            if coefficient == 0 {
                continue;
            }
            if subset.count_ones() != 1 {
                return None;
            }
            affine[subset.trailing_zeros() as usize] = coefficient;
        }
        operand_terms.push(affine);
        operand_zeros.push(zero);
    }
    // Solve base_terms = sum of a_i * operand_terms[i].
    let matrix: Vec<Vec<u64>> = (0..base.len())
        .map(|atom| operand_terms.iter().map(|terms| terms[atom]).collect())
        .collect();
    let solution = solve(matrix, base_terms.clone(), operands.len(), width)?;
    for (atom, &target) in base_terms.iter().enumerate() {
        let sum = operand_terms
            .iter()
            .zip(&solution)
            .fold(0u64, |sum, (terms, &a)| {
                sum.wrapping_add(a.wrapping_mul(terms[atom]))
            })
            & full;
        if sum != target {
            return None;
        }
    }
    // The expression over the operands alone: E = K + sum of c_S AND(S)
    // with K = E(0) - sum a_i * operand(0) and c_{i} increased by a_i.
    let mut lifted: Vec<u64> = outer[..1 << operand_bits].to_vec();
    let mut constant = outer_zero;
    for (position, &a) in solution.iter().enumerate() {
        lifted[1 << position] = lifted[1 << position].wrapping_add(a) & full;
        constant = constant.wrapping_sub(a.wrapping_mul(operand_zeros[position])) & full;
    }
    // The signature: s(v) = sum over S in v of c_S, minus E(0).
    let signature: Vec<u64> = (0..lifted.len())
        .map(|v| {
            (0..lifted.len())
                .filter(|&subset| subset & v == subset && subset != 0)
                .fold(0u64, |sum, subset| sum.wrapping_add(lifted[subset]))
                .wrapping_sub(constant)
                & full
        })
        .collect();
    let candidate = build_candidate(expression, width, &operands, constant, &signature)?;
    // Check against the original on random base atoms; the operands are
    // computed from them.
    let mut state = 0x2545_f491_4f6c_dd1du64 ^ root_hash(root);
    for _ in 0..CHECKS {
        let inputs: HashMap<Id, u64> = base
            .iter()
            .map(|&atom| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (atom, state & full)
            })
            .collect();
        let original = evaluate(expression, root, &inputs, &mut HashMap::new())?;
        let simplified = evaluate(expression, candidate, &inputs, &mut HashMap::new())?;
        if original != simplified {
            return None;
        }
    }
    Some(candidate)
}

fn root_hash(id: Id) -> u64 {
    usize::from(id) as u64
}

/// Builds the smallest of the candidate forms for a signature.
fn build_candidate(
    expression: &mut RecExpr<BitVector>,
    width: u64,
    atoms: &[Id],
    at_zero: u64,
    signature: &[u64],
) -> Option<Id> {
    let full = mask(width);
    let w = expression.add(BitVector::Number(width));
    // A constant: every input gives E(0).
    if signature.iter().all(|&value| value == signature[0]) {
        // E = -s(0), whatever the atoms are.
        return Some(expression.add(BitVector::Number(at_zero & full)));
    }
    // One bitwise function with a coefficient: s(v) - s(0) is 0 or beta.
    let base = signature[0];
    let differences: Vec<u64> = signature
        .iter()
        .map(|value| value.wrapping_sub(base) & full)
        .collect();
    let beta = differences.iter().copied().find(|&value| value != 0)?;
    if differences.iter().all(|&value| value == 0 || value == beta) {
        let truth: Vec<bool> = differences.iter().map(|&value| value == beta).collect();
        if let Some(function) = boolean_function(expression, w, atoms, &truth) {
            // E = -s(0) + beta * f.
            let term = if beta == 1 {
                function
            } else if beta == full {
                expression.add(BitVector::Neg([w, function]))
            } else {
                let coefficient = expression.add(BitVector::Number(beta));
                expression.add(BitVector::Mul([w, coefficient, function]))
            };
            let constant = base.wrapping_neg() & full;
            if constant == 0 {
                return Some(term);
            }
            let number = expression.add(BitVector::Number(constant));
            return Some(expression.add(BitVector::Add([w, term, number])));
        }
    }
    // The sum of conjunctions: E = E(0) + sum over nonempty S of c_S * AND(S),
    // with c_S from the Moebius transform of the signature.
    let mut coefficients = signature.to_vec();
    for bit in 0..atoms.len() {
        for subset in 0..coefficients.len() {
            if subset & (1 << bit) != 0 {
                coefficients[subset] =
                    coefficients[subset].wrapping_sub(coefficients[subset ^ (1 << bit)]) & full;
            }
        }
    }
    let mut sum: Option<Id> = None;
    if at_zero & full != 0 {
        sum = Some(expression.add(BitVector::Number(at_zero & full)));
    }
    for (subset, &coefficient) in coefficients.iter().enumerate().skip(1) {
        if coefficient == 0 {
            continue;
        }
        let mut conjunction: Option<Id> = None;
        for (position, &atom) in atoms.iter().enumerate() {
            if subset & (1 << position) != 0 {
                conjunction = Some(match conjunction {
                    None => atom,
                    Some(previous) => expression.add(BitVector::And([w, previous, atom])),
                });
            }
        }
        let conjunction = conjunction?;
        let term = if coefficient == 1 {
            conjunction
        } else if coefficient == full {
            expression.add(BitVector::Neg([w, conjunction]))
        } else {
            let number = expression.add(BitVector::Number(coefficient));
            expression.add(BitVector::Mul([w, number, conjunction]))
        };
        sum = Some(match sum {
            None => term,
            Some(previous) => expression.add(BitVector::Add([w, previous, term])),
        });
    }
    sum
}

/// Builds a small expression for a boolean function of up to two atoms
/// given by its truth table, or a sum of products for more.
fn boolean_function(
    expression: &mut RecExpr<BitVector>,
    w: Id,
    atoms: &[Id],
    truth: &[bool],
) -> Option<Id> {
    let not = |expression: &mut RecExpr<BitVector>, a: Id| expression.add(BitVector::Not([w, a]));
    match atoms {
        [x] => match truth {
            [false, true] => Some(*x),
            [true, false] => Some(not(expression, *x)),
            _ => None,
        },
        [x, y] => {
            // Index bits: x is bit 0, y is bit 1.
            let table: u8 = truth
                .iter()
                .enumerate()
                .map(|(index, &value)| u8::from(value) << index)
                .sum();
            let (x, y) = (*x, *y);
            let binary = |expression: &mut RecExpr<BitVector>,
                          node: fn([Id; 3]) -> BitVector,
                          a: Id,
                          b: Id| { expression.add(node([w, a, b])) };
            Some(match table {
                0b1000 => binary(expression, BitVector::And, x, y),
                0b1110 => binary(expression, BitVector::Or, x, y),
                0b0110 => binary(expression, BitVector::Xor, x, y),
                0b1010 => x,
                0b1100 => y,
                0b0101 => not(expression, x),
                0b0011 => not(expression, y),
                0b0010 => {
                    let not_y = not(expression, y);
                    binary(expression, BitVector::And, x, not_y)
                }
                0b0100 => {
                    let not_x = not(expression, x);
                    binary(expression, BitVector::And, not_x, y)
                }
                0b1001 => {
                    let xor = binary(expression, BitVector::Xor, x, y);
                    not(expression, xor)
                }
                0b0111 => {
                    let and = binary(expression, BitVector::And, x, y);
                    not(expression, and)
                }
                0b0001 => {
                    let or = binary(expression, BitVector::Or, x, y);
                    not(expression, or)
                }
                0b1011 => {
                    let not_y = not(expression, y);
                    binary(expression, BitVector::Or, x, not_y)
                }
                0b1101 => {
                    let not_x = not(expression, x);
                    binary(expression, BitVector::Or, not_x, y)
                }
                _ => return None,
            })
        }
        _ => {
            // A sum of products: the OR of the conjunctions of literals of
            // the inputs where the function is true.
            let mut disjunction: Option<Id> = None;
            for (index, &value) in truth.iter().enumerate() {
                if !value {
                    continue;
                }
                let mut conjunction: Option<Id> = None;
                for (position, &atom) in atoms.iter().enumerate() {
                    let literal = if index & (1 << position) != 0 {
                        atom
                    } else {
                        not(expression, atom)
                    };
                    conjunction = Some(match conjunction {
                        None => literal,
                        Some(previous) => expression.add(BitVector::And([w, previous, literal])),
                    });
                }
                let conjunction = conjunction?;
                disjunction = Some(match disjunction {
                    None => conjunction,
                    Some(previous) => expression.add(BitVector::Or([w, previous, conjunction])),
                });
            }
            disjunction
        }
    }
}

/// Returns the part of an expression that `root` uses, with `root` last.
fn prune(expression: &RecExpr<BitVector>, root: Id) -> RecExpr<BitVector> {
    let nodes = expression.as_ref();
    let mut used = vec![false; nodes.len()];
    used[usize::from(root)] = true;
    for index in (0..nodes.len()).rev() {
        if used[index] {
            for &child in nodes[index].children() {
                used[usize::from(child)] = true;
            }
        }
    }
    let mut mapping: Vec<Option<Id>> = vec![None; nodes.len()];
    let mut pruned = RecExpr::default();
    for (index, node) in nodes.iter().enumerate() {
        if !used[index] {
            continue;
        }
        let renamed = node
            .clone()
            .map_children(|child| mapping[usize::from(child)].expect("children come first"));
        mapping[index] = Some(pruned.add(renamed));
    }
    pruned
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simplified(text: &str) -> String {
        let expression: RecExpr<BitVector> = text.parse().unwrap();
        simplify_linear(&expression).to_string()
    }

    #[test]
    fn finds_the_plain_form_of_linear_encodings() {
        assert_eq!(
            simplified("(+ 32 (^ 32 x y) (* 32 2 (& 32 x y)))"),
            "(+ 32 x y)"
        );
        // (x - ~y) - 1, which obfuscators write for x + y.
        assert_eq!(simplified("(- 32 (- 32 x (~ 32 y)) 1)"), "(+ 32 x y)");
        // A constant stays in the sum: (x - 2) - ~y is x + y - 1.
        assert_eq!(
            simplified("(- 32 (+ 32 x 4294967294) (~ 32 y))"),
            "(+ 32 (+ 32 4294967295 x) y)"
        );
        assert_eq!(simplified("(- 32 (| 32 x y) (& 32 x y))"), "(^ 32 x y)");
        // x + y - (x | y) is x & y, with three atoms elsewhere unchanged.
        assert_eq!(simplified("(- 32 (+ 32 x y) (| 32 x y))"), "(& 32 x y)");
        // A constant whatever the inputs.
        assert_eq!(
            simplified("(+ 32 (- 32 (^ 32 x y) (| 32 x y)) (& 32 x y))"),
            "0"
        );
    }

    #[test]
    fn lifts_bitwise_operations_on_linear_operands() {
        // With p = x + y and q = x - y, (p + q + 1) + (~p | ~q) is p | q.
        let simplified_text = simplified(
            "(+ 32 (+ 32 (+ 32 (+ 32 x y) (- 32 x y)) 1) (| 32 (~ 32 (+ 32 x y)) (~ 32 (- 32 x y))))",
        );
        assert_eq!(simplified_text, "(| 32 (+ 32 x y) (- 32 x y))");
    }

    #[test]
    fn treats_products_and_wide_constants_as_atoms() {
        // x * y isn't linear, so it stays, and so does x & 0xff.
        assert_eq!(simplified("(* 32 x y)"), "(* 32 x y)");
        assert_eq!(simplified("(& 32 x 255)"), "(& 32 x 255)");
        // But the linear encoding around a product still simplifies.
        assert_eq!(
            simplified("(+ 32 (^ 32 (* 32 x y) z) (* 32 2 (& 32 (* 32 x y) z)))"),
            "(+ 32 (* 32 x y) z)"
        );
    }
}
