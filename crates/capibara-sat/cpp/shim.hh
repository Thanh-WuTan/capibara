// The C++ side of the bridge to CaDiCaL. See src/ffi.rs.

#pragma once

#include <cstdint>
#include <memory>
#include <vector>

#include "rust/cxx.h"

#include "cadical.hpp"
#include "tracer.hpp"

namespace capibara::sat {

// Counts the clauses that a proof derives, without storing the proof.
class ProofCounter : public CaDiCaL::Tracer {
 public:
  void add_derived_clause(int64_t, bool, int, const std::vector<int>& clause,
                          const std::vector<int64_t>&) override {
    derived_ += 1;
    literals_ += clause.size();
  }

  uint64_t derived() const { return derived_; }
  uint64_t literals() const { return literals_; }

 private:
  uint64_t derived_ = 0;
  uint64_t literals_ = 0;
};

// A CaDiCaL solver with a proof counter.
class Solver {
 public:
  Solver();
  ~Solver();
  Solver(const Solver&) = delete;
  Solver& operator=(const Solver&) = delete;

  CaDiCaL::Solver solver;
  ProofCounter counter;
};

std::unique_ptr<Solver> new_solver();
void add_clause(Solver& solver, rust::Slice<const int32_t> literals);
void assume(Solver& solver, int32_t literal);
int32_t solve(Solver& solver, int32_t conflict_limit);
int32_t value(const Solver& solver, int32_t variable);
int64_t conflicts(const Solver& solver);
uint64_t derived_clauses(const Solver& solver);
uint64_t derived_literals(const Solver& solver);

}  // namespace capibara::sat
