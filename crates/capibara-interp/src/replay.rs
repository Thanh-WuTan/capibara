//! Replaying witnesses with numbers.
//!
//! A witness from the symbolic search only counts once the concrete
//! interpreter, given the witness's inputs, runs from the entry point of
//! the chain to the target. The replay makes every branch decision from
//! the numbers it computes, not from the path that the search chose, so a
//! wrong model, or a difference between the symbolic and concrete
//! semantics, makes it fail instead of confirming a match.

use crate::machine::{Driver, Exit, Machine};
use crate::search::{Context, Target, Witness, stub_call};
use crate::value::{Concrete, Domain, Numbers};

/// The result of a replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replay {
    /// Execution reached the target after this many instructions.
    Reached(usize),
    /// Execution didn't reach the target, with the reason.
    Failed(String),
}

/// Supplies the witness's inputs to a concrete run.
struct ReplayDriver<'a> {
    witness: &'a Witness,
    next_free: usize,
    failure: Option<String>,
}

fn bytes_value(bytes: &[u8], size: u32) -> Concrete {
    let mut bytes = bytes.to_vec();
    bytes.resize(size as usize, 0);
    Concrete::from_bytes(&bytes)
}

impl Driver<Numbers> for ReplayDriver<'_> {
    fn initial_register(&mut self, _: &mut Numbers, name: &str, size: u32) -> Concrete {
        bytes_value(
            self.witness
                .registers
                .get(name)
                .map_or(&[][..], Vec::as_slice),
            size,
        )
    }

    fn free_memory(&mut self, _: &mut Numbers, address: u64, epoch: u32) -> Concrete {
        let byte = self.witness.memory.get(&(epoch, address)).copied();
        bytes_value(&[byte.unwrap_or(0)], 1)
    }

    fn unknown(&mut self, _: &mut Numbers, address: u64, size: u32) -> Option<Concrete> {
        let Some(free) = self.witness.free_values.get(self.next_free) else {
            self.failure = Some(format!(
                "the witness has no value for the instruction at {address:#x}"
            ));
            return None;
        };
        if free.site != address || free.bytes.len() != size as usize {
            self.failure = Some(format!(
                "execution met the instruction at {address:#x} where the witness expected {:#x}",
                free.site
            ));
            return None;
        }
        self.next_free += 1;
        Some(bytes_value(&free.bytes, size))
    }

    fn decide(&mut self, domain: &mut Numbers, condition: &Concrete) -> Option<bool> {
        domain.known(condition).map(|value| value & 1 == 1)
    }

    fn address(&mut self, domain: &mut Numbers, address: &Concrete) -> Option<u64> {
        domain.known(address).map(|value| value as u64)
    }
}

/// Runs a witness with numbers and checks that execution reaches the
/// target within `max_steps` instructions.
pub fn replay(context: &Context, target: Target, witness: &Witness, max_steps: usize) -> Replay {
    let Some(first) = witness.chain.first() else {
        return Replay::Failed("the witness has no chain".into());
    };
    let mut domain = Numbers;
    let mut machine: Machine<Numbers> = Machine::new(context.language, context.image);
    if let Some(register) = context.calls.return_register {
        machine.set_system_call_result(register);
    }
    let size = u32::from(context.image.arch.pointer_size());
    let stack = domain.constant(u128::from(witness.stack_pointer), size);
    machine.set_register(&mut domain, context.stack_register(), stack);
    let mut driver = ReplayDriver {
        witness,
        next_free: 0,
        failure: None,
    };
    let mut level = 0;
    let mut pc = first.function;
    for step in 0..max_steps {
        let last_level = level + 1 == witness.chain.len();
        if last_level && pc == target.site {
            return Replay::Reached(step);
        }
        let Some(insn) = context.program.instructions.get(&pc) else {
            return Replay::Failed(format!("execution left the recovered code at {pc:#x}"));
        };
        let instruction = &insn.instruction;
        let exit = match machine.execute(&mut domain, &mut driver, instruction) {
            Ok(exit) => exit,
            Err(stop) => {
                return Replay::Failed(
                    driver
                        .failure
                        .take()
                        .unwrap_or_else(|| format!("execution stopped at {pc:#x}: {stop:?}")),
                );
            }
        };
        let next = instruction.next_address();
        let leaves = witness.chain[level].leaves_at == Some(pc);
        let entering = |target: u64| {
            leaves && witness.chain.get(level + 1).map(|step| step.function) == Some(target)
        };
        let known =
            |domain: &mut Numbers, value: &Concrete| domain.known(value).map(|value| value as u64);
        pc =
            match exit {
                Exit::Next => next,
                Exit::Jump(target) => {
                    if entering(target) {
                        level += 1;
                    }
                    target
                }
                Exit::Conditional { condition, target } => {
                    if known(&mut domain, &condition).is_some_and(|value| value & 1 == 1) {
                        target
                    } else {
                        next
                    }
                }
                Exit::Indirect(value) => {
                    let Some(target) = known(&mut domain, &value) else {
                        return Replay::Failed(format!("a jump at {pc:#x} has no address"));
                    };
                    if entering(target) {
                        level += 1;
                    }
                    target
                }
                Exit::Call(target) if entering(target) => {
                    level += 1;
                    target
                }
                Exit::CallIndirect(value) if known(&mut domain, &value).is_some_and(entering) => {
                    level += 1;
                    known(&mut domain, &value).unwrap_or_default()
                }
                Exit::Call(_) | Exit::CallIndirect(_) => {
                    if !stub_call(context, pc, &mut driver, &mut domain, &mut machine) {
                        return Replay::Failed(driver.failure.take().unwrap_or_else(|| {
                            format!("the call at {pc:#x} couldn't be skipped")
                        }));
                    }
                    next
                }
                Exit::Return(_) => {
                    return Replay::Failed(format!(
                        "execution returned at {pc:#x} before reaching the target"
                    ));
                }
            };
    }
    Replay::Failed(format!(
        "execution didn't reach the target in {max_steps} instructions"
    ))
}
