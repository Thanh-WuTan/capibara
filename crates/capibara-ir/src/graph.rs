//! Control-flow graphs: dominators, dominance frontiers, and loops.
//!
//! The algorithms work on blocks numbered from zero. Block 0 is the entry.
//! Blocks that the entry can't reach have no dominator and belong to no
//! loop.

use std::collections::BTreeSet;

/// A directed graph of basic blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Graph {
    successors: Vec<Vec<usize>>,
    predecessors: Vec<Vec<usize>>,
}

impl Graph {
    /// Builds a graph with `size` blocks and the given edges. Duplicate
    /// edges are kept once, and edges to blocks out of range are ignored.
    pub fn new(size: usize, edges: impl IntoIterator<Item = (usize, usize)>) -> Graph {
        let mut successors = vec![Vec::new(); size];
        let mut predecessors = vec![Vec::new(); size];
        for (from, to) in edges {
            if from >= size || to >= size || successors[from].contains(&to) {
                continue;
            }
            successors[from].push(to);
            predecessors[to].push(from);
        }
        Graph {
            successors,
            predecessors,
        }
    }

    /// Returns the number of blocks.
    pub fn len(&self) -> usize {
        self.successors.len()
    }

    /// Returns true if the graph has no blocks.
    pub fn is_empty(&self) -> bool {
        self.successors.is_empty()
    }

    /// Returns the successors of a block.
    pub fn successors(&self, block: usize) -> &[usize] {
        &self.successors[block]
    }

    /// Returns the predecessors of a block.
    pub fn predecessors(&self, block: usize) -> &[usize] {
        &self.predecessors[block]
    }

    /// Returns the number of edges.
    pub fn edge_count(&self) -> usize {
        self.successors.iter().map(Vec::len).sum()
    }

    /// Returns the blocks that the entry reaches, in reverse postorder: each
    /// block comes before its successors, except along back edges.
    pub fn reverse_postorder(&self) -> Vec<usize> {
        if self.is_empty() {
            return Vec::new();
        }
        let mut visited = vec![false; self.len()];
        let mut postorder = Vec::with_capacity(self.len());
        // Iterative depth-first search: each frame is a block and the index
        // of its next successor.
        let mut stack = vec![(0usize, 0usize)];
        visited[0] = true;
        while let Some(&mut (block, ref mut next)) = stack.last_mut() {
            if let Some(&successor) = self.successors[block].get(*next) {
                *next += 1;
                if !visited[successor] {
                    visited[successor] = true;
                    stack.push((successor, 0));
                }
            } else {
                postorder.push(block);
                stack.pop();
            }
        }
        postorder.reverse();
        postorder
    }

    /// Returns the strongly connected components of the reachable blocks,
    /// each sorted, in an order where a component comes after every
    /// component it reaches.
    pub fn strongly_connected_components(&self) -> Vec<Vec<usize>> {
        // Tarjan's algorithm, iterative.
        let size = self.len();
        let mut index = vec![usize::MAX; size];
        let mut low = vec![0; size];
        let mut on_stack = vec![false; size];
        let mut stack = Vec::new();
        let mut components = Vec::new();
        let mut counter = 0;
        let reachable = self.reverse_postorder();
        for &root in &reachable {
            if index[root] != usize::MAX {
                continue;
            }
            let mut frames = vec![(root, 0usize)];
            index[root] = counter;
            low[root] = counter;
            counter += 1;
            stack.push(root);
            on_stack[root] = true;
            while let Some(&mut (block, ref mut next)) = frames.last_mut() {
                if let Some(&successor) = self.successors[block].get(*next) {
                    *next += 1;
                    if index[successor] == usize::MAX {
                        index[successor] = counter;
                        low[successor] = counter;
                        counter += 1;
                        stack.push(successor);
                        on_stack[successor] = true;
                        frames.push((successor, 0));
                    } else if on_stack[successor] {
                        low[block] = low[block].min(index[successor]);
                    }
                    continue;
                }
                frames.pop();
                if let Some(&(parent, _)) = frames.last() {
                    low[parent] = low[parent].min(low[block]);
                }
                if low[block] == index[block] {
                    let mut component = Vec::new();
                    while let Some(member) = stack.pop() {
                        on_stack[member] = false;
                        component.push(member);
                        if member == block {
                            break;
                        }
                    }
                    component.sort_unstable();
                    components.push(component);
                }
            }
        }
        components
    }
}

/// The dominator tree of a graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dominators {
    /// The immediate dominator of each block. The entry and unreachable
    /// blocks have none.
    idom: Vec<Option<usize>>,
    /// The position of each reachable block in reverse postorder.
    order: Vec<usize>,
}

impl Dominators {
    /// Computes dominators with the algorithm of Cooper, Harvey, and
    /// Kennedy, "A Simple, Fast Dominance Algorithm".
    pub fn new(graph: &Graph) -> Dominators {
        let rpo = graph.reverse_postorder();
        let mut order = vec![usize::MAX; graph.len()];
        for (position, &block) in rpo.iter().enumerate() {
            order[block] = position;
        }
        let mut idom: Vec<Option<usize>> = vec![None; graph.len()];
        if rpo.is_empty() {
            return Dominators { idom, order };
        }
        idom[0] = Some(0);
        let intersect = |idom: &[Option<usize>], mut a: usize, mut b: usize| {
            while a != b {
                while order[a] > order[b] {
                    a = idom[a].expect("processed");
                }
                while order[b] > order[a] {
                    b = idom[b].expect("processed");
                }
            }
            a
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &block in rpo.iter().skip(1) {
                let mut new = None;
                for &predecessor in graph.predecessors(block) {
                    if idom[predecessor].is_none() {
                        continue;
                    }
                    new = Some(match new {
                        None => predecessor,
                        Some(current) => intersect(&idom, predecessor, current),
                    });
                }
                if new.is_some() && idom[block] != new {
                    idom[block] = new;
                    changed = true;
                }
            }
        }
        idom[0] = None;
        Dominators { idom, order }
    }

    /// Returns the immediate dominator of a block.
    pub fn immediate(&self, block: usize) -> Option<usize> {
        self.idom[block]
    }

    /// Returns true if the entry reaches the block.
    pub fn is_reachable(&self, block: usize) -> bool {
        self.order[block] != usize::MAX
    }

    /// Returns true if `a` dominates `b`. Every reachable block dominates
    /// itself.
    pub fn dominates(&self, a: usize, b: usize) -> bool {
        if !self.is_reachable(a) || !self.is_reachable(b) {
            return false;
        }
        let mut current = b;
        loop {
            if current == a {
                return true;
            }
            match self.idom[current] {
                Some(parent) => current = parent,
                None => return false,
            }
        }
    }

    /// Returns the children of each block in the dominator tree.
    pub fn children(&self) -> Vec<Vec<usize>> {
        let mut children = vec![Vec::new(); self.idom.len()];
        for (block, parent) in self.idom.iter().enumerate() {
            if let Some(parent) = parent {
                children[*parent].push(block);
            }
        }
        children
    }

    /// Returns the dominance frontier of each block: the blocks where its
    /// dominance ends, which is where SSA form places phi functions.
    pub fn frontiers(&self, graph: &Graph) -> Vec<BTreeSet<usize>> {
        let mut frontiers = vec![BTreeSet::new(); graph.len()];
        for block in 0..graph.len() {
            let predecessors = graph.predecessors(block);
            if predecessors.len() < 2 || !self.is_reachable(block) {
                continue;
            }
            for &predecessor in predecessors {
                if !self.is_reachable(predecessor) {
                    continue;
                }
                let mut runner = predecessor;
                while Some(runner) != self.idom[block] {
                    frontiers[runner].insert(block);
                    match self.idom[runner] {
                        Some(parent) => runner = parent,
                        None => break,
                    }
                }
            }
        }
        frontiers
    }
}

/// A loop in a control-flow graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loop {
    /// The block where the loop starts. For an irreducible loop, which can
    /// be entered at several blocks, the entry block that comes first in
    /// reverse postorder.
    pub header: usize,
    /// The blocks of the loop, sorted.
    pub blocks: Vec<usize>,
    /// False if the loop can be entered at more than one block, which
    /// structured code never produces.
    pub reducible: bool,
    /// The index of the innermost loop that contains this one.
    pub parent: Option<usize>,
}

/// Finds the loops of a graph: natural loops, which back edges define, and
/// irreducible loops, which are cycles with several entries. Loops are
/// sorted by header and then by size, so outer loops come before the loops
/// they contain when headers are equal.
pub fn find_loops(graph: &Graph, dominators: &Dominators) -> Vec<Loop> {
    let mut loops: Vec<Loop> = Vec::new();
    // Natural loops: one per header, with the bodies of all its back edges.
    let mut bodies: std::collections::BTreeMap<usize, BTreeSet<usize>> = Default::default();
    for source in 0..graph.len() {
        for &target in graph.successors(source) {
            if !dominators.dominates(target, source) {
                continue;
            }
            let body = bodies
                .entry(target)
                .or_insert_with(|| BTreeSet::from([target]));
            let mut work = vec![source];
            while let Some(block) = work.pop() {
                if body.insert(block) {
                    work.extend(graph.predecessors(block).iter().copied());
                }
            }
        }
    }
    let mut natural = BTreeSet::new();
    for (header, body) in bodies {
        natural.extend(body.iter().copied());
        loops.push(Loop {
            header,
            blocks: body.into_iter().collect(),
            reducible: true,
            parent: None,
        });
    }
    // Irreducible loops: cycles that natural loops don't cover.
    let order: Vec<usize> = {
        let rpo = graph.reverse_postorder();
        let mut order = vec![usize::MAX; graph.len()];
        for (position, block) in rpo.into_iter().enumerate() {
            order[block] = position;
        }
        order
    };
    for component in graph.strongly_connected_components() {
        let cyclic = component.len() > 1 || graph.successors(component[0]).contains(&component[0]);
        if !cyclic || component.iter().all(|block| natural.contains(block)) {
            continue;
        }
        let entries: Vec<usize> = component
            .iter()
            .copied()
            .filter(|&block| {
                block == 0
                    || graph
                        .predecessors(block)
                        .iter()
                        .any(|predecessor| component.binary_search(predecessor).is_err())
            })
            .collect();
        let header = entries
            .iter()
            .copied()
            .min_by_key(|&block| order[block])
            .unwrap_or(component[0]);
        loops.push(Loop {
            header,
            blocks: component,
            reducible: false,
            parent: None,
        });
    }
    loops.sort_by(|a, b| {
        (a.header, std::cmp::Reverse(a.blocks.len()))
            .cmp(&(b.header, std::cmp::Reverse(b.blocks.len())))
    });
    // The parent of a loop is the smallest other loop that contains all of
    // its blocks.
    for index in 0..loops.len() {
        let parent = (0..loops.len())
            .filter(|&other| other != index)
            .filter(|&other| {
                let outer = &loops[other].blocks;
                loops[index].blocks.len() <= outer.len()
                    && (loops[index].blocks.len() < outer.len() || other < index)
                    && loops[index]
                        .blocks
                        .iter()
                        .all(|block| outer.binary_search(block).is_ok())
            })
            .min_by_key(|&other| loops[other].blocks.len());
        loops[index].parent = parent;
    }
    loops
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A diamond with a loop around it:
    ///
    /// 0 -> 1 -> 2 -> 4 -> 1, 1 -> 3 -> 4, 4 -> 5
    fn looped_diamond() -> Graph {
        Graph::new(6, [(0, 1), (1, 2), (1, 3), (2, 4), (3, 4), (4, 1), (4, 5)])
    }

    #[test]
    fn orders_blocks_in_reverse_postorder() {
        let graph = looped_diamond();
        let rpo = graph.reverse_postorder();
        assert_eq!(rpo[0], 0);
        assert_eq!(rpo.len(), 6);
        let position = |block| rpo.iter().position(|&b| b == block).unwrap();
        assert!(position(1) < position(2) && position(1) < position(3));
        assert!(position(2) < position(4) && position(3) < position(4));
    }

    #[test]
    fn computes_dominators_and_frontiers() {
        let graph = looped_diamond();
        let dominators = Dominators::new(&graph);
        assert_eq!(dominators.immediate(0), None);
        assert_eq!(dominators.immediate(1), Some(0));
        assert_eq!(dominators.immediate(2), Some(1));
        assert_eq!(dominators.immediate(3), Some(1));
        assert_eq!(dominators.immediate(4), Some(1));
        assert_eq!(dominators.immediate(5), Some(4));
        assert!(dominators.dominates(1, 5));
        assert!(!dominators.dominates(2, 4));
        let frontiers = dominators.frontiers(&graph);
        assert_eq!(frontiers[2], BTreeSet::from([4]));
        assert_eq!(frontiers[3], BTreeSet::from([4]));
        assert_eq!(frontiers[4], BTreeSet::from([1]));
        assert_eq!(frontiers[1], BTreeSet::from([1]));
        assert!(frontiers[0].is_empty());
        assert_eq!(dominators.children()[1], [2, 3, 4]);
    }

    #[test]
    fn unreachable_blocks_have_no_dominator() {
        let graph = Graph::new(3, [(0, 1), (2, 1)]);
        let dominators = Dominators::new(&graph);
        assert!(!dominators.is_reachable(2));
        assert_eq!(dominators.immediate(1), Some(0));
        assert!(!dominators.dominates(2, 1));
    }

    #[test]
    fn finds_natural_loops_and_nesting() {
        // 0 -> 1 -> 2 -> 2 (self loop), 2 -> 3 -> 1, 3 -> 4
        let graph = Graph::new(5, [(0, 1), (1, 2), (2, 2), (2, 3), (3, 1), (3, 4)]);
        let dominators = Dominators::new(&graph);
        let loops = find_loops(&graph, &dominators);
        assert_eq!(loops.len(), 2);
        assert_eq!(loops[0].header, 1);
        assert_eq!(loops[0].blocks, [1, 2, 3]);
        assert_eq!(loops[0].parent, None);
        assert_eq!(loops[1].header, 2);
        assert_eq!(loops[1].blocks, [2]);
        assert_eq!(loops[1].parent, Some(0));
        assert!(loops.iter().all(|found| found.reducible));
    }

    #[test]
    fn finds_irreducible_loops() {
        // Two blocks that jump to each other, both entered from the entry.
        let graph = Graph::new(4, [(0, 1), (0, 2), (1, 2), (2, 1), (2, 3)]);
        let dominators = Dominators::new(&graph);
        let loops = find_loops(&graph, &dominators);
        assert_eq!(loops.len(), 1);
        assert!(!loops[0].reducible);
        assert_eq!(loops[0].blocks, [1, 2]);
    }

    #[test]
    fn finds_strongly_connected_components() {
        let graph = looped_diamond();
        let mut components = graph.strongly_connected_components();
        components.sort();
        assert_eq!(components, [vec![0], vec![1, 2, 3, 4], vec![5]]);
    }

    #[test]
    fn handles_long_chains_without_recursion() {
        let size = 200_000;
        let graph = Graph::new(size, (0..size - 1).map(|block| (block, block + 1)));
        assert_eq!(graph.reverse_postorder().len(), size);
        let dominators = Dominators::new(&graph);
        assert_eq!(dominators.immediate(size - 1), Some(size - 2));
        assert_eq!(graph.strongly_connected_components().len(), size);
    }
}
