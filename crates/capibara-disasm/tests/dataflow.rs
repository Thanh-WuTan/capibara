//! Tests of the data flow graph on the test programs, whose sources are in
//! testdata/src.

use std::path::PathBuf;

use capibara_disasm::{CallTarget, DataFlow, Options, Program, ValueKind, data_flow, recover};
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
use capibara_sleigh::{Language, Sleigh};

struct Analyzed {
    image: Image,
    program: Program,
    flow: DataFlow,
}

fn analyze(name: &str) -> Analyzed {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let flow = data_flow(&image, &program, sleigh.language());
    Analyzed {
        image,
        program,
        flow,
    }
}

impl Analyzed {
    /// Returns the address of the only call to an import.
    fn call_to(&self, name: &str) -> u64 {
        let calls: Vec<u64> = self
            .program
            .functions
            .values()
            .flat_map(|function| &function.calls)
            .filter(|call| {
                let mut target = call.target;
                if let CallTarget::Function(entry) = target
                    && let Some(next) = self.program.functions[&entry].thunk
                {
                    target = next;
                }
                matches!(target, CallTarget::Import(slot)
                    if self.image.import_at(slot).is_some_and(|import| import.name.to_string() == name))
            })
            .map(|call| call.address)
            .collect();
        assert_eq!(calls.len(), 1, "calls to {name}: {calls:x?}");
        calls[0]
    }

    /// Returns the address of the function with a symbol name.
    fn function(&self, name: &str) -> u64 {
        self.program
            .functions
            .values()
            .find(|function| function.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no function {name}"))
            .entry
    }

    fn argument(&self, call: u64, index: usize) -> usize {
        self.flow
            .arguments
            .iter()
            .find(|(site, at, _)| *site == call && *at == index)
            .unwrap_or_else(|| panic!("no argument {index} at {call:#x}"))
            .2
    }

    fn constant(&self, value: usize) -> Option<u64> {
        self.flow
            .constants
            .iter()
            .find(|(id, _)| *id == value)
            .map(|(_, constant)| *constant)
    }

    fn flows_to(&self, value: usize) -> Vec<usize> {
        self.flow
            .flows
            .iter()
            .filter(|(_, to)| *to == value)
            .map(|(from, _)| *from)
            .collect()
    }
}

#[test]
fn results_and_constants_reach_api_arguments() {
    capibara_testdata::require!();
    for name in ["features-pe-i386.exe", "features-pe-x86_64.exe"] {
        let analyzed = analyze(name);
        let load = analyzed.call_to("LoadLibraryA");
        let find = analyzed.call_to("GetProcAddress");
        // GetProcAddress receives the module that LoadLibraryA returned.
        let module = analyzed.argument(find, 0);
        assert_eq!(
            analyzed.flow.values[module].kind,
            ValueKind::Result(load),
            "{name}"
        );
        // The names are constant addresses of strings.
        let library = analyzed.constant(analyzed.argument(load, 0)).unwrap();
        let mut text = Vec::new();
        let mut address = library;
        while let Some(byte) = analyzed.image.read_u8(address).filter(|&byte| byte != 0) {
            text.push(byte);
            address += 1;
        }
        assert_eq!(text, b"kernel32.dll", "{name}");
        // VirtualAlloc(0, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        // with the size that allocate_executable received.
        let alloc = analyzed.call_to("VirtualAlloc");
        assert_eq!(analyzed.constant(analyzed.argument(alloc, 0)), Some(0));
        assert_eq!(analyzed.constant(analyzed.argument(alloc, 2)), Some(0x3000));
        assert_eq!(analyzed.constant(analyzed.argument(alloc, 3)), Some(0x40));
        let size = analyzed.argument(alloc, 1);
        assert!(
            matches!(analyzed.flow.values[size].kind, ValueKind::Parameter(0)),
            "{name}: {:?}",
            analyzed.flow.values[size]
        );
    }
}

#[test]
fn arguments_flow_to_parameters_and_returns_to_results() {
    capibara_testdata::require!();
    // The PE files have no symbols to find the function by.
    for name in [
        "features-elf-x86_64",
        "features-elf-x86_64-O0",
        "features-elf-i386",
    ] {
        let analyzed = analyze(name);
        // minimum(int a, int b) uses both parameters and returns one of
        // them.
        let minimum = analyzed.function("minimum");
        let parameters: Vec<usize> = analyzed
            .flow
            .parameters
            .iter()
            .filter(|(function, _, _)| *function == minimum)
            .map(|(_, index, _)| *index)
            .collect();
        assert_eq!(parameters, [0, 1], "{name}");
        let returned = analyzed
            .flow
            .returns
            .iter()
            .find(|(function, _)| *function == minimum)
            .map(|(_, value)| *value)
            .unwrap_or_else(|| panic!("{name}: minimum returns nothing"));
        let sources: Vec<ValueKind> = analyzed
            .flows_to(returned)
            .into_iter()
            .map(|value| analyzed.flow.values[value].kind)
            .collect();
        assert!(
            sources.contains(&ValueKind::Parameter(0))
                && sources.contains(&ValueKind::Parameter(1)),
            "{name}: {sources:?}"
        );
        // Every call to minimum passes its arguments to the parameters, and
        // its return value to the result.
        let calls: Vec<u64> = analyzed
            .program
            .functions
            .values()
            .flat_map(|function| &function.calls)
            .filter(|call| call.target == CallTarget::Function(minimum) && !call.tail)
            .map(|call| call.address)
            .collect();
        assert!(!calls.is_empty(), "{name}");
        for call in calls {
            let passed = analyzed
                .flow
                .call_flows
                .iter()
                .filter(|(site, _, _)| *site == call)
                .count();
            assert_eq!(passed, 2, "{name}: call at {call:#x}");
            assert!(
                analyzed
                    .flow
                    .return_flows
                    .iter()
                    .any(|(site, from, _)| *site == call && *from == returned),
                "{name}: call at {call:#x}"
            );
        }
    }
}

#[test]
fn the_graph_is_the_same_every_time() {
    capibara_testdata::require!();
    let first = analyze("features-pe-i386.exe").flow;
    let second = analyze("features-pe-i386.exe").flow;
    assert_eq!(first, second);
}
