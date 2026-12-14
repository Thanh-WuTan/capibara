// The C++ side of the bridge to CaDiCaL. See src/ffi.rs.
//
// CaDiCaL reports misuse through its own checks rather than exceptions, and
// the Rust side only calls it in valid states, so no exception crosses the
// bridge.

#include "shim.hh"

namespace capibara::sat {

Solver::Solver() {
  // The proof tracer must be connected before any clause is added.
  solver.connect_proof_tracer(&counter, false);
}

Solver::~Solver() { solver.disconnect_proof_tracer(&counter); }

std::unique_ptr<Solver> new_solver() { return std::make_unique<Solver>(); }

void add_clause(Solver& solver, rust::Slice<const int32_t> literals) {
  for (int32_t literal : literals) {
    solver.solver.add(literal);
  }
  solver.solver.add(0);
}

void assume(Solver& solver, int32_t literal) { solver.solver.assume(literal); }

int32_t solve(Solver& solver, int32_t conflict_limit) {
  if (conflict_limit >= 0) {
    solver.solver.limit("conflicts", conflict_limit);
  }
  return solver.solver.solve();
}

int32_t value(const Solver& solver, int32_t variable) {
  return const_cast<CaDiCaL::Solver&>(solver.solver).val(variable);
}

int64_t conflicts(const Solver& solver) {
  return solver.solver.get_statistic_value("conflicts");
}

uint64_t derived_clauses(const Solver& solver) { return solver.counter.derived(); }

uint64_t derived_literals(const Solver& solver) { return solver.counter.literals(); }

}  // namespace capibara::sat
