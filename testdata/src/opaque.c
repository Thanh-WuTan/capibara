// A program whose branches have known answers, for testing the analyses
// behind the abstraction depth and branch bias metrics.
//
// Each depth_* function has one branch that always goes the same way and
// that a known analysis is the first to decide: constant propagation, known
// bits, intervals, congruences, or only an SMT solver. Loops add branches
// that no analysis decides. The bias_* functions have branches that go
// either way, with a known share of inputs on each side. The program is
// built without optimization, because a compiler would fold most of these
// branches, and it doesn't use the C library.

#define NOINLINE __attribute__((noinline))

volatile unsigned sink;
unsigned global_zero;
unsigned global_entropy;

NOINLINE void taken(void) { sink = 1; }
NOINLINE void not_taken(void) { sink = 2; }

// Constant propagation: 5 * 3 is 15.
NOINLINE void depth_constants(unsigned x) {
  unsigned k = 5;
  unsigned m = k * 3;
  if (m == 15) {
    taken();
  } else {
    not_taken();
  }
  sink = x;
}

// Known bits: the low bit of x | 1 is set, so it isn't zero.
NOINLINE void depth_known_bits_or(unsigned x) {
  if ((x | 1) == 0) {
    taken();
  } else {
    not_taken();
  }
}

// Known bits: x << 3 has three low zero bits. Intervals don't decide it,
// because the shift may wrap.
NOINLINE void depth_known_bits_shift(unsigned x) {
  if (((x << 3) & 7) != 0) {
    taken();
  } else {
    not_taken();
  }
}

// Intervals: a remainder by 10 is at most 9. Known bits only show that it
// is at most 15.
NOINLINE void depth_intervals_remainder(unsigned x) {
  if (x % 10 > 9) {
    taken();
  } else {
    not_taken();
  }
}

// Intervals with the loop condition: i stays below 100. Known bits show
// only that it is below 128.
NOINLINE void depth_intervals_loop(unsigned n) {
  for (unsigned i = 0; i < 100; i++) {
    if (i > 120) {
      taken();
    }
    sink = n;
  }
}

// Congruences: i is always a multiple of 3, which neither its bounds nor
// its bits show.
NOINLINE void depth_congruences_stride(unsigned n) {
  for (unsigned i = 0; i < 300; i += 3) {
    if (i % 3 == 1) {
      taken();
    }
    sink = n;
  }
}

// Only a solver: the product of two consecutive numbers is even.
NOINLINE void depth_smt_product(unsigned x) {
  if ((x * (x + 1)) & 1) {
    taken();
  } else {
    not_taken();
  }
}

// Only a solver: 7 y^2 - 1 is never a square modulo 8, and so never a
// square modulo 2^32.
NOINLINE void depth_smt_squares(unsigned x, unsigned y) {
  if (7 * y * y - 1 == x * x) {
    taken();
  } else {
    not_taken();
  }
}

// The inner branch is unreachable, because the outer one is never taken.
NOINLINE void depth_known_bits_dead(unsigned x) {
  if ((x | 1) == 0) {
    if (x > 5) {
      taken();
    }
  }
  not_taken();
}

// No analysis decides these.
NOINLINE void bias_half(unsigned x) {
  if (x & 1) {
    taken();
  } else {
    not_taken();
  }
}

NOINLINE void bias_rare(unsigned x) {
  if (x == 0x1234abcdu) {
    taken();
  } else {
    not_taken();
  }
}

NOINLINE void bias_byte(unsigned x) {
  if ((x & 0xff) < 3) {
    taken();
  } else {
    not_taken();
  }
}

// The opaque predicates of an obfuscator that rest on a global variable
// that is always zero, which only the whole program shows. Locally the
// branch is false only when the product is all ones, a share of about
// 2^-33 of the inputs.
NOINLINE void bias_global_zero(void) {
  unsigned z = global_zero;
  unsigned e = global_entropy;
  unsigned product = (z & e) * (z | e) + (z & ~e) * (~z & e);
  if ((product | 1) + (product | 1) - (product ^ 1) != 0) {
    taken();
  } else {
    not_taken();
  }
}

void _start(void) {
  unsigned x = sink;
  depth_constants(x);
  depth_known_bits_or(x);
  depth_known_bits_shift(x);
  depth_intervals_remainder(x);
  depth_intervals_loop(x);
  depth_congruences_stride(x);
  depth_smt_product(x);
  depth_smt_squares(x, x + 1);
  depth_known_bits_dead(x);
  bias_half(x);
  bias_rare(x);
  bias_byte(x);
  bias_global_zero();
  for (;;) {
  }
}
