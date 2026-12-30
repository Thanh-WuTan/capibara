//! What each metric measures and how to read it, for the help command.
//! The report takes the names of its rows from here, so that every name in
//! the report is a topic of the help.

use crate::style::{Line, Page, Role};

/// Metrics that measure the same side of obfuscation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    /// The title, as the report writes it.
    pub(crate) title: &'static str,
    /// The question that the metrics of the group answer.
    pub(crate) question: &'static str,
}

/// How much only normalization shows.
pub(crate) const HIDDEN: Group = Group {
    title: "Hidden features",
    question: "What does a tool miss that only reads the file as it is?",
};

/// Conditional branches.
pub(crate) const BRANCHES: Group = Group {
    title: "Branches",
    question: "How hard is it to see which way branches go?",
};

/// Encoded arithmetic.
pub(crate) const EXPRESSIONS: Group = Group {
    title: "Expressions",
    question: "How much arithmetic is written in a longer way than it needs?",
};

/// Metrics that need no analysis of what the code computes.
pub(crate) const STRUCTURE: Group = Group {
    title: "File and code structure",
    question: "What stands out before looking at what the code computes?",
};

/// The groups, in the order of the report.
pub(crate) const GROUPS: &[Group] = &[HIDDEN, BRANCHES, EXPRESSIONS, STRUCTURE];

/// A metric, and how to read it. Pairs of backquotes mark what to type.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Metric {
    /// The name, as the report writes it. In lowercase and with hyphens, it
    /// is the topic of the help.
    pub(crate) title: &'static str,
    /// The group.
    pub(crate) group: Group,
    /// What it measures, in a sentence.
    pub(crate) measures: &'static str,
    /// The words that the report uses for its values.
    pub(crate) values: &'static [(&'static str, &'static str)],
    /// What high and low values mean.
    pub(crate) reading: &'static str,
    /// How Capibara computes it.
    pub(crate) method: &'static str,
    /// The fields of the JSON report that hold it.
    pub(crate) fields: &'static [&'static str],
    /// A query for the facts behind it.
    pub(crate) query: Option<&'static str>,
}

const HIDDEN_READING: &str = "0% means that a tool that only reads the file as it is, such as a \
     pattern matcher, sees everything that Capibara sees. The higher the share, the more such a \
     tool misses. The names after the share are the techniques that hid the features; `capibara \
     help normalization` describes them.";

pub(crate) const API_REFERENCES: Metric = Metric {
    title: "API references",
    group: HIDDEN,
    measures: "The share of the program's calls to API functions that the file doesn't show and \
               that only normalization finds.",
    values: &[],
    reading: HIDDEN_READING,
    method: "Capibara emulates the code that looks functions up at run time, by name or by hashes \
             of names, and adds the calls that it finds. The metric compares the calls from \
             before and after that.",
    fields: &["metrics.hidden_features.api_references"],
    query: Some("call_api(Site, Library, Name) from [api_hashing, runtime_imports]"),
};

pub(crate) const STRINGS: Metric = Metric {
    title: "Strings",
    group: HIDDEN,
    measures: "The share of the program's strings that the file doesn't show and that only \
               normalization finds.",
    values: &[],
    reading: HIDDEN_READING,
    method: "Capibara emulates the code that builds strings on the stack or decrypts them, and \
             adds the strings that it finds. The metric compares the strings from before and \
             after that.",
    fields: &["metrics.hidden_features.strings"],
    query: Some("string(Address, Text, _) from [stack_strings, string_decryption]"),
};

pub(crate) const CONSTANTS: Metric = Metric {
    title: "Constants",
    group: HIDDEN,
    measures: "The share of the numbers that the program uses, such as the arguments of calls, \
               that only normalization finds.",
    values: &[],
    reading: HIDDEN_READING,
    method: "Capibara simplifies the arithmetic that computes each value, and a value that always \
             comes out as the same number is a constant. Finding a hidden call also shows the \
             constants that the call receives, which count under `recovery`.",
    fields: &["metrics.hidden_features.constants"],
    query: Some("const(Value, Number) from [expression_simplification, recovery]"),
};

pub(crate) const RULE_MATCHES: Metric = Metric {
    title: "Rule matches",
    group: HIDDEN,
    measures: "The share of the places where rules match that rules find only after normalization.",
    values: &[],
    reading: HIDDEN_READING,
    method: "Capibara runs the rules on the facts from before normalization too. A match is \
             hidden if the rule doesn't match at the same place on those facts.",
    fields: &["metrics.hidden_features.rule_matches"],
    query: None,
};

pub(crate) const ABSTRACTION_DEPTH: Metric = Metric {
    title: "Abstraction depth",
    group: BRANCHES,
    measures: "How many conditional branches always go the same way, and the simplest analysis \
               that proves it for each of them.",
    values: &[
        ("constants", "follows numbers that never change"),
        (
            "known bits",
            "follows which bits of a value are always 0 or 1",
        ),
        ("intervals", "follows the smallest and the largest value"),
        ("congruences", "follows remainders, such as multiples of 4"),
        (
            "the solver",
            "asks an SMT solver, the most expensive analysis",
        ),
    ],
    reading: "Obfuscators add branches that always go the same way but look as if they could go \
              both ways, called opaque predicates, so that code that never runs looks real. The \
              further down the list the analysis is, the harder it is for other tools to see \
              through the branch. A few such branches are normal, for example in the startup \
              code that compilers add.",
    method: "Capibara runs the analyses on each function in the order of the list. The first one \
             that proves that a branch always goes the same way is the branch's abstraction \
             depth.",
    fields: &["metrics.branches.depth", "metrics.branches.listed"],
    query: Some("abstraction_depth(Branch, Analysis)"),
};

pub(crate) const BRANCH_BIAS: Metric = Metric {
    title: "Branch bias",
    group: BRANCHES,
    measures: "For the branches that can go both ways, how few inputs take the rarer side.",
    values: &[
        ("balanced", "at least 1 input in 4 takes the rarer side"),
        ("skewed", "at least 1 in 100"),
        ("rare", "at least 1 in 4,096"),
        ("extreme", "fewer than 1 in 4,096"),
        (
            "not computed",
            "the condition is too complex, or the solver gave up",
        ),
    ],
    reading: "An extreme branch can guard code that runs only for one particular input, such as \
              a magic number, and testing a program with random inputs never gets past it. \
              Opaque predicates that rest on data elsewhere in the program look like this too. \
              But ordinary code has many extreme branches, because comparing a 32-bit value \
              with a constant holds for only one value in 4 billion, so compare the count with \
              similar programs.",
    method: "Capibara treats every input of the condition, such as the function's arguments, the \
             memory it reads, and the results of calls, as equally likely. It tries every input \
             when there are few, samples them when there are many, and counts the rarest ones \
             with a SAT solver.",
    fields: &["metrics.branches.bias", "metrics.branches.listed"],
    query: Some("branch_bias(Branch, Millionths), Millionths > 0, Millionths < 244"),
};

pub(crate) const PROOF_SIZE: Metric = Metric {
    title: "Proof size",
    group: BRANCHES,
    measures: "How much work a SAT solver needs to prove that branches always go the same way.",
    values: &[
        ("proofs", "the branches that the solver decides"),
        ("conflicts", "the dead ends that its search ran into"),
        ("derived clauses", "the steps of the proofs"),
        ("largest", "the steps of the longest proof"),
    ],
    reading: "Tools that explore a program with a solver, such as symbolic execution, pay this \
              price for each branch. A proof of one step costs nothing, and one of thousands of \
              steps takes a solver noticeable time. The report leaves the metric out when no \
              branch needed a proof.",
    method: "For each branch that the solver decides, Capibara turns the condition into logic \
             gates and has CaDiCaL prove that the side that is never taken is impossible. The \
             numbers depend on the solver's version, which the report names.",
    fields: &["metrics.branches.proofs", "metrics.branches.sat_solver"],
    query: Some("proof_size(Branch, Clauses, Conflicts)"),
};

pub(crate) const SIMPLIFICATION_RATIO: Metric = Metric {
    title: "Simplification ratio",
    group: EXPRESSIONS,
    measures: "How much shorter expressions get when Capibara simplifies them, for expressions \
               that mix arithmetic with bitwise operations.",
    values: &[
        (
            "ratio",
            "operations before simplification, divided by operations after",
        ),
        (
            "mixed expressions",
            "the expressions that mix both kinds of operations",
        ),
        (
            "highest",
            "the ratio of the expression that shrank the most",
        ),
        ("at least 2", "the expressions that shrank to half or less"),
        (
            "constants",
            "call arguments that turned out to be plain numbers",
        ),
    ],
    reading: "Obfuscators write simple arithmetic in long ways, called mixed boolean-arithmetic \
              or MBA, such as (x ^ y) + 2 * (x & y) for x + y. A ratio near 1 means that there \
              was little to simplify, or that the encoding is too deep for Capibara to undo: in \
              that case, many operations are left. A ratio well above 1 means that the code was \
              encoded and that Capibara undid at least part of it.",
    method: "Capibara takes the values that branches test, that calls receive, that code stores, \
             and that functions return. It simplifies the expressions that compute them, if they \
             mix both kinds of operations and have at least six, with the method of SiMBA and \
             with rewrite rules, and counts the operations before and after.",
    fields: &[
        "metrics.expressions.ratio",
        "metrics.expressions.max_ratio",
        "metrics.expressions.listed",
    ],
    query: Some("mixed_expression(Site, Before, After), Before > After"),
};

pub(crate) const ENTROPY: Metric = Metric {
    title: "Entropy",
    group: STRUCTURE,
    measures: "How random the bytes of each section of the file are, from 0 to 8.",
    values: &[],
    reading: "Compiled code is usually between 5 and 6.8. Compressed or encrypted data is close \
              to 8, so a section of code above 7.2 is a sign that the file is packed: its real \
              code appears only when it runs, and the report covers only the code that unpacks \
              it.",
    method: "This is the Shannon entropy of the section's bytes in the file, in bits per byte.",
    fields: &["metrics.file.sections"],
    query: Some("section(Name, Start, End, Permissions, Millibits)"),
};

pub(crate) const COMPLEXITY: Metric = Metric {
    title: "Complexity",
    group: STRUCTURE,
    measures: "The highest cyclomatic complexity of a function: the number of its decisions, \
               plus one.",
    values: &[],
    reading: "Fake branches and control-flow flattening raise it. So does ordinary code that \
              handles many cases, such as a parser, so a high value is a reason to look at the \
              function and not a proof of obfuscation. `capibara analyze -v` lists the functions \
              with the highest values.",
    method: "Capibara counts the decisions in the blocks that the function's entry reaches.",
    fields: &[
        "metrics.file.max_cyclomatic_complexity",
        "metrics.functions",
    ],
    query: None,
};

pub(crate) const FLATTENING: Metric = Metric {
    title: "Flattening",
    group: STRUCTURE,
    measures: "How much the most suspicious function looks as if its control flow had been \
               flattened, from 0 to 1.",
    values: &[],
    reading: "Control-flow flattening cuts a function into pieces and puts them into one loop \
              that picks the next piece to run, so the order of the pieces is no longer visible. \
              Then almost every block jumps back to the start of the loop, and the score is \
              close to 1. In ordinary loops only a few blocks do. Programs that interpret \
              commands in a loop score high too.",
    method: "For each loop, Capibara computes the share of the function's other blocks that jump \
             back to the start of the loop. The score of a function is its highest share, and \
             only functions with at least eight blocks count.",
    fields: &["metrics.file.max_flattening", "metrics.functions"],
    query: None,
};

pub(crate) const INDIRECTION: Metric = Metric {
    title: "Indirection",
    group: STRUCTURE,
    measures: "The share of calls whose target the program computes, and the share of computed \
               jumps whose targets Capibara couldn't find.",
    values: &[],
    reading: "Computed calls hide which function runs next. C++ methods and callbacks are \
              computed calls too, so some are normal. Jumps whose targets weren't found mean \
              that code behind them can be missing from the report.",
    method: "Capibara counts the calls and jumps of all functions. Calls to imported functions \
             aren't computed calls, though they go through a pointer.",
    fields: &[
        "metrics.file.indirect_call_share",
        "metrics.file.unresolved_jump_share",
    ],
    query: Some("call_indirect(Site)"),
};

pub(crate) const IMPORTS: Metric = Metric {
    title: "Imports",
    group: STRUCTURE,
    measures: "How many functions the file imports from libraries, in all and for each KiB of \
               code.",
    values: &[],
    reading: "Very few imports for much code are a sign that the program finds functions at run \
              time or that the file is packed. Programs that contain their libraries, such as \
              statically linked ones, import little too.",
    method: "Capibara counts the import table of the file and divides by the size of the \
             sections with code.",
    fields: &["metrics.file.imports", "metrics.file.imports_per_kib"],
    query: Some("import(Library, Name, _)"),
};

pub(crate) const ANTI_DISASSEMBLY: Metric = Metric {
    title: "Anti-disassembly",
    group: STRUCTURE,
    measures: "Code that makes disassemblers show the wrong instructions.",
    values: &[
        (
            "overlapping",
            "instructions that start in the middle of another one",
        ),
        (
            "decoder disagreements",
            "instructions that Ghidra's decoder and iced-x86 read differently",
        ),
    ],
    reading: "Compilers rarely emit either, so more than a few are a strong sign that someone \
              wrote the code to confuse tools.",
    method: "Capibara counts the overlapping instructions among the code that it recovered, and \
             decodes each instruction a second time with iced-x86.",
    fields: &[
        "metrics.file.overlapping_instructions",
        "metrics.file.decoder_disagreements",
    ],
    query: None,
};

/// The metrics, in the order of the report.
pub(crate) const METRICS: &[Metric] = &[
    API_REFERENCES,
    STRINGS,
    CONSTANTS,
    RULE_MATCHES,
    ABSTRACTION_DEPTH,
    BRANCH_BIAS,
    PROOF_SIZE,
    SIMPLIFICATION_RATIO,
    ENTROPY,
    COMPLEXITY,
    FLATTENING,
    INDIRECTION,
    IMPORTS,
    ANTI_DISASSEMBLY,
];

impl Metric {
    /// Returns the topic of the help.
    pub(crate) fn topic(&self) -> String {
        self.title.to_lowercase().replace(' ', "-")
    }

    /// Writes the page of the help about the metric.
    pub(crate) fn write(&self, page: &mut Page) {
        page.title(
            self.title,
            &Line::of(
                Role::Faint,
                format!("({})", self.group.title.to_lowercase()),
            ),
        );
        page.line(2, &Line::prose(self.measures));
        if !self.values.is_empty() {
            page.title("Its values", &Line::new());
            for (name, meaning) in self.values {
                page.row(2, 26, &Line::of(Role::Strong, name), &Line::prose(meaning));
            }
        }
        page.title("How to read it", &Line::new());
        page.line(2, &Line::prose(self.reading));
        page.title("How it is computed", &Line::new());
        page.line(2, &Line::prose(self.method));
        page.title("Where to find the data", &Line::new());
        for (index, field) in self.fields.iter().enumerate() {
            let label = if index == 0 { "JSON report" } else { "" };
            page.row(
                2,
                16,
                &Line::new().plain(label),
                &Line::of(Role::Code, field),
            );
        }
        if let Some(query) = self.query {
            page.line(2, &Line::new().plain("Query"));
            page.unbroken(
                4,
                &Line::of(Role::Code, format!("capibara query FILE '{query}'")),
            );
        }
    }
}

/// Writes the page of the help about all metrics.
pub(crate) fn write_overview(page: &mut Page) {
    page.title("Metrics", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Obfuscated code is hard for some tools and easy for others, so Capibara doesn't \
             give one score. Each group of metrics answers a different question, and each value \
             comes from an analysis that Capibara ran on the file.",
        ),
    );
    page.blank();
    page.line(
        2,
        &Line::prose(
            "No value proves on its own that a file is obfuscated, and there are no levels such \
             as low or high. Compare a file with similar programs, and look at several metrics \
             together. `--profile fast` computes only the last group.",
        ),
    );
    for group in GROUPS {
        page.title(group.title, &Line::of(Role::Faint, group.question));
        for metric in METRICS.iter().filter(|metric| metric.group == *group) {
            page.row(
                2,
                26,
                &Line::of(Role::Code, metric.topic()),
                &Line::prose(metric.measures),
            );
        }
    }
    page.blank();
    page.line(
        0,
        &Line::prose(
            "Run `capibara help METRIC`, such as `capibara help branch-bias`, for what the \
             values mean and how they are computed.",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Finds a property of the report's JSON Schema by its path.
    fn property<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
        fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
            if let Some(reference) = schema["$ref"].as_str() {
                let pointer = reference.trim_start_matches('#');
                return resolve(root, root.pointer(pointer).expect("a definition"));
            }
            // Optional parts of the report are the schema or null.
            for choices in [&schema["anyOf"], &schema["oneOf"]] {
                for choice in choices.as_array().into_iter().flatten() {
                    if choice["type"] != "null" {
                        return resolve(root, choice);
                    }
                }
            }
            schema
        }
        let mut schema = resolve(root, root);
        for name in path.split('.') {
            schema = resolve(root, schema["properties"].get(name)?);
        }
        Some(schema)
    }

    #[test]
    fn metrics_name_fields_of_the_report() {
        let schema: Value = serde_json::from_str(capibara::report_json_schema()).unwrap();
        assert!(property(&schema, "metrics.no_such_field").is_none());
        for metric in METRICS {
            assert!(!metric.fields.is_empty());
            for field in metric.fields {
                assert!(property(&schema, field).is_some(), "{field}");
            }
        }
    }

    #[test]
    fn every_group_has_metrics() {
        for group in GROUPS {
            assert!(METRICS.iter().any(|metric| metric.group == *group));
        }
        for metric in METRICS {
            assert!(GROUPS.contains(&metric.group), "{}", metric.title);
        }
    }
}
