//! Tests of the machine that runs p-code.

use std::cell::RefCell;
use std::rc::Rc;

use capibara_interp::{Domain, Machine};
use capibara_ir::{Lifter, Opcode};
use capibara_loader::{Arch, load_raw};
use capibara_sleigh::{Language, Sleigh};

/// A byte of memory that adds its address to a log when it is dropped.
#[derive(Debug)]
struct Logged {
    address: u64,
    log: Rc<RefCell<Vec<u64>>>,
}

impl Clone for Logged {
    fn clone(&self) -> Logged {
        Logged {
            address: self.address,
            log: Rc::clone(&self.log),
        }
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        self.log.borrow_mut().push(self.address);
    }
}

/// A domain of logged bytes, enough for stores.
struct Logging {
    log: Rc<RefCell<Vec<u64>>>,
}

impl Domain for Logging {
    type Value = Logged;

    fn constant(&mut self, value: u128, _: u32) -> Logged {
        Logged {
            address: value as u64,
            log: Rc::clone(&self.log),
        }
    }

    fn size(&self, _: &Logged) -> u32 {
        1
    }

    fn known(&self, _: &Logged) -> Option<u128> {
        None
    }

    fn operate(&mut self, _: Opcode, _: &[Logged], _: u32) -> Option<Logged> {
        None
    }

    fn extract(&mut self, value: &Logged, _: u32, _: u32) -> Logged {
        value.clone()
    }

    fn concat(&mut self, high: &Logged, _: &Logged) -> Logged {
        high.clone()
    }
}

/// Stores 64 bytes at scattered addresses and returns the order in which
/// the machine frees them.
fn order_of_freed_bytes() -> Vec<u64> {
    let image = load_raw(&[0xc3], Arch::X86_64, 0x1000);
    let sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut domain = Logging {
        log: Rc::clone(&log),
    };
    let mut machine: Machine<Logging> = Machine::new(sleigh.language(), &image);
    for address in (0..64).map(|index| 0x5000 + (index * 37) % 64) {
        let byte = domain.constant(u128::from(address), 1);
        machine.store(&mut domain, address, &byte);
    }
    log.borrow_mut().clear();
    drop(machine);
    log.take()
}

#[test]
fn frees_memory_in_the_same_order_every_time() {
    // Z3 reuses the identifiers of the terms that it frees, and the
    // identifiers steer its search, so the order in which a symbolic run
    // frees its values must be the same in every run, or a check with a
    // resource limit can answer differently. Which order it is doesn't
    // matter: the standard library doesn't say in what order a map frees
    // its values, and versions of it differ.
    let first = order_of_freed_bytes();
    assert_eq!(first.len(), 64);
    for _ in 0..4 {
        assert_eq!(order_of_freed_bytes(), first);
    }
}
