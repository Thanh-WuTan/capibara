//! The help command: the overview of the commands, and topics that explain
//! how to use Capibara and how to read what it writes.

use anyhow::{Result, bail};
use clap::{Command, CommandFactory};

use crate::metrics::{self, METRICS};
use crate::style::{ColorWhen, HELP_STYLES, Line, Page, Role};
use crate::{Cli, HelpArgs};

/// The commands, in groups by what people use them for.
const GROUPS: &[(&str, &[&str])] = &[
    ("Analyze files", &["analyze", "explain", "query"]),
    ("Get rules", &["pack", "index"]),
    ("Write rules", &["schema", "extract", "signatures", "lift"]),
    ("Connect and maintain", &["mcp", "cache"]),
];

/// The examples at the end of the help of a command: what to type, and
/// what it does.
const EXAMPLES: &[(&str, &[(&str, &str)])] = &[
    (
        "analyze",
        &[
            ("capibara analyze sample.exe", "write a report to read"),
            (
                "capibara analyze -v sample.exe",
                "with every match, recovered string, and function",
            ),
            (
                "capibara analyze --json -o report.json sample.exe",
                "write a report for scripts to a file",
            ),
            (
                "capibara analyze --profile fast sample.exe",
                "skip the slower analyses",
            ),
            (
                "capibara analyze --raw x86_64 --os windows shellcode.bin",
                "analyze code without a file format",
            ),
        ],
    ),
    (
        "explain",
        &[
            (
                "capibara explain sample.exe starter.host.memory.allocate_rwx",
                "explain every match of a rule",
            ),
            (
                "capibara explain sample.exe starter.host.memory.allocate_rwx --at 0x401000",
                "explain one match",
            ),
        ],
    ),
    (
        "query",
        &[
            (
                "capibara query sample.exe 'call_api(Site, Library, Name)'",
                "list every call to an API function",
            ),
            (
                "capibara query sample.exe 'call_api(Site, _, \"VirtualAlloc\"), arg(Site, 3, V), const(V, 0x40)'",
                "find calls by the value of an argument",
            ),
            (
                "capibara query sample.exe --json --limit 10 'string(Address, Text, _)'",
                "write the first ten strings as JSON",
            ),
        ],
    ),
    (
        "pack",
        &[
            (
                "capibara pack add core@^1.0",
                "install a pack from the index",
            ),
            (
                "capibara pack add https://example.com/rules.git",
                "install a pack from a Git repository",
            ),
            ("capibara pack list", "list the installed packs"),
            ("capibara pack new my_pack", "start a pack"),
        ],
    ),
    (
        "index",
        &[
            ("capibara index update", "get the newest copy of the index"),
            (
                "capibara index search network",
                "find packs about networking",
            ),
        ],
    ),
    (
        "extract",
        &[(
            "capibara extract sample.exe -o tests/snapshots/sample.cfacts",
            "make a snapshot for the tests of a pack",
        )],
    ),
    (
        "signatures",
        &[(
            "capibara signatures --library zlib -o signatures/zlib.sig program",
            "make signatures from a program that contains the library",
        )],
    ),
    (
        "lift",
        &[
            (
                "capibara lift sample.exe",
                "lift the code at the entry point",
            ),
            (
                "capibara lift --address 0x401000 --count 10 --no-pcode sample.exe",
                "disassemble ten instructions",
            ),
        ],
    ),
    (
        "mcp",
        &[(
            "capibara mcp --root ~/samples",
            "let a client analyze the files in one directory",
        )],
    ),
];

/// A topic of the help that isn't a command.
struct Topic {
    name: &'static str,
    /// Other words that people may look for.
    aliases: &'static [&'static str],
    summary: &'static str,
    write: fn(&mut Page),
}

const TOPICS: &[Topic] = &[
    Topic {
        name: "usage",
        aliases: &["start", "tutorial", "getting-started"],
        summary: "How to use Capibara, step by step",
        write: write_usage,
    },
    Topic {
        name: "report",
        aliases: &["colors", "output"],
        summary: "How to read a report, and what its colors mean",
        write: write_report,
    },
    Topic {
        name: "metrics",
        aliases: &["metric", "obfuscation"],
        summary: "What the obfuscation metrics measure and how to read them",
        write: metrics::write_overview,
    },
    Topic {
        name: "verdicts",
        aliases: &["verdict", "confirmed", "possible", "unreachable", "witness"],
        summary: "What confirmed, possible, and unreachable mean",
        write: write_verdicts,
    },
    Topic {
        name: "normalization",
        aliases: &["techniques", "hidden", "hidden-features", "sources"],
        summary: "The techniques that hide code, which Capibara undoes",
        write: write_normalization,
    },
    Topic {
        name: "queries",
        aliases: &["language", "rules"],
        summary: "How to ask questions in the rule language",
        write: write_queries,
    },
    Topic {
        name: "environment",
        aliases: &["variables", "files", "exit-status"],
        summary: "Environment variables, files, and exit statuses",
        write: write_environment,
    },
];

/// Returns the definition of the command line, with its help.
pub(crate) fn command(color: ColorWhen) -> Command {
    let mut command = Cli::command().styles(HELP_STYLES).color(color.for_clap());
    for (name, examples) in EXAMPLES {
        if command.find_subcommand(name).is_none() {
            continue; // A build without the feature of the command.
        }
        // Clap removes the colors where it writes text without them.
        let mut page = Page::new(true, None);
        page.title("Examples:", &Line::new());
        for (example, meaning) in *examples {
            page.unbroken(2, &Line::of(Role::Code, example));
            page.unbroken(6, &Line::of(Role::Faint, meaning));
        }
        let text = page.into_text();
        command = command.mut_subcommand(name, |command| command.after_help(text));
    }
    let mut page = Page::new(true, None);
    write_overview(&mut page, &command);
    command.override_help(page.into_text())
}

/// Writes the overview: the groups of commands, and the topics.
fn write_overview(page: &mut Page, command: &Command) {
    let mut line = Line::of(Role::Strong, "capibara ");
    line.push(Role::Faint, env!("CARGO_PKG_VERSION"));
    page.line(0, &line);
    page.line(
        0,
        &Line::new().plain("Finds what a program can do, and measures how obfuscated its code is."),
    );
    page.title("Usage:", &Line::new());
    for (usage, meaning) in [
        ("capibara COMMAND [OPTIONS]", ""),
        ("capibara FILE [OPTIONS]", "short for capibara analyze FILE"),
    ] {
        page.row(
            2,
            32,
            &Line::of(Role::Code, usage),
            &Line::of(Role::Faint, meaning),
        );
    }
    for (group, names) in GROUPS {
        page.title(&format!("{group}:"), &Line::new());
        for name in *names {
            if let Some(command) = command.find_subcommand(name) {
                let about = command.get_about().map(ToString::to_string);
                page.row(
                    2,
                    18,
                    &Line::of(Role::Code, name),
                    &Line::new().plain(about.unwrap_or_default()),
                );
            }
        }
    }
    page.title(
        "Learn more:",
        &Line::of(Role::Faint, "capibara help TOPIC or COMMAND"),
    );
    for topic in TOPICS {
        page.row(
            2,
            18,
            &Line::of(Role::Code, topic.name),
            &Line::new().plain(topic.summary),
        );
    }
    page.title("Options:", &Line::new());
    for (option, meaning) in [
        ("--color WHEN", "Use colors: auto, always, or never"),
        ("-h, --help", "Print help; with a command, -h is shorter"),
        ("-V, --version", "Print the version"),
    ] {
        page.row(
            2,
            18,
            &Line::of(Role::Code, option),
            &Line::new().plain(meaning),
        );
    }
    page.title("Examples:", &Line::new());
    for (example, meaning) in [
        ("capibara analyze sample.exe", "find out what a file can do"),
        ("capibara help metrics", "see what the metrics measure"),
    ] {
        page.row(
            2,
            32,
            &Line::of(Role::Code, example),
            &Line::of(Role::Faint, meaning),
        );
    }
}

/// Finds what a word of the help command names, which can be written with
/// spaces, underscores, or hyphens.
fn write_topic(page: &mut Page, words: &[String]) -> bool {
    let topic = words.join("-").to_lowercase().replace([' ', '_'], "-");
    if let Some(found) = TOPICS
        .iter()
        .find(|known| known.name == topic || known.aliases.contains(&topic.as_str()))
    {
        (found.write)(page);
        return true;
    }
    if let Some(metric) = METRICS.iter().find(|metric| metric.topic() == topic) {
        metric.write(page);
        return true;
    }
    false
}

/// Returns how many letters to add, remove, or change to turn one word into
/// another.
fn distance(from: &str, to: &str) -> usize {
    let to: Vec<char> = to.chars().collect();
    let mut row: Vec<usize> = (0..=to.len()).collect();
    for (index, letter) in from.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = index + 1;
        for (column, other) in to.iter().enumerate() {
            let changed = diagonal + usize::from(letter != *other);
            diagonal = row[column + 1];
            row[column + 1] = changed.min(diagonal + 1).min(row[column] + 1);
        }
    }
    row[to.len()]
}

/// Returns the topics and commands whose names contain a word or are at most
/// two letters away from it.
fn similar(command: &Command, word: &str) -> Vec<String> {
    let word = word.to_lowercase();
    // No name is this long, and comparing takes the product of the lengths.
    if word.len() < 3 || word.len() > 64 {
        return Vec::new();
    }
    let mut names: Vec<String> = command
        .get_subcommands()
        .map(|command| command.get_name().to_string())
        .chain(TOPICS.iter().map(|topic| topic.name.to_string()))
        .chain(METRICS.iter().map(metrics::Metric::topic))
        .filter(|name| {
            name.contains(&word)
                || name
                    .split('-')
                    .chain([name.as_str()])
                    .any(|part| distance(&word, part) <= if word.len() > 4 { 2 } else { 1 })
        })
        .collect();
    names.truncate(4);
    names
}

pub(crate) fn run_command(args: &HelpArgs, mut command: Command) -> Result<()> {
    if args.topic.is_empty() {
        command.print_long_help()?;
        return Ok(());
    }
    let mut page = Page::prose();
    if write_topic(&mut page, &args.topic) {
        page.print()?;
        return Ok(());
    }
    // The help of a command, such as pack add, is what its --help prints.
    command.build();
    let mut found = &mut command;
    for word in &args.topic {
        if found.find_subcommand(word).is_none() {
            let topic = args.topic.join(" ");
            let similar = similar(&command, &args.topic.join("-"));
            if similar.is_empty() {
                bail!("the help has no topic {topic:?}; capibara help lists the topics");
            }
            bail!(
                "the help has no topic {topic:?}; did you mean {}?",
                similar.join(", ")
            );
        }
        found = found.find_subcommand_mut(word).expect("found above");
    }
    found.print_long_help()?;
    Ok(())
}

/// Writes a paragraph of a topic.
fn paragraph(page: &mut Page, text: &str) {
    page.blank();
    page.line(2, &Line::prose(text));
}

/// Writes commands to type, each with what it does.
fn commands(page: &mut Page, commands: &[(&str, &str)]) {
    page.blank();
    for (command, meaning) in commands {
        page.unbroken(4, &Line::of(Role::Code, command));
        if !meaning.is_empty() {
            page.line(8, &Line::of(Role::Faint, meaning));
        }
    }
}

fn write_usage(page: &mut Page) {
    page.title("Using Capibara", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Capibara reads PE and ELF files for x86 and x86-64, and raw code such as \
             shellcode. It never starts the file: where it has to run code to see through \
             obfuscation, an emulator inside Capibara runs it.",
        ),
    );

    page.title("1. Get rules", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Rules say what a program can do, and come in packs. Without rules, a report has \
             only metrics. The rules of capa cover many behaviors, and Capibara can translate \
             them:",
        ),
    );
    commands(
        page,
        &[
            ("git clone https://github.com/mandiant/capa-rules", ""),
            ("capibara pack import-capa capa-rules capa-pack", ""),
            ("capibara pack add capa-pack", ""),
        ],
    );
    paragraph(
        page,
        "Authors share packs in an index. Search it, and install a pack by name:",
    );
    commands(
        page,
        &[
            ("capibara index update", ""),
            ("capibara index search", ""),
            ("capibara pack add NAME", ""),
        ],
    );

    page.title("2. Analyze a file", &Line::new());
    page.line(
        2,
        &Line::prose(
            "The report lists what the program can do and measures its obfuscation. `capibara \
             help report` explains how to read it.",
        ),
    );
    commands(
        page,
        &[
            ("capibara analyze sample.exe", ""),
            (
                "capibara analyze -v sample.exe",
                "Shows every match, and the strings and functions that the file hides.",
            ),
            (
                "capibara analyze --profile fast sample.exe",
                "Takes seconds, but doesn't see through obfuscation.",
            ),
        ],
    );

    page.title("3. Ask why a rule matched", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Give the name of the rule, which the report writes under each capability. The \
             answer shows the facts that made the rule match, step by step.",
        ),
    );
    commands(page, &[("capibara explain sample.exe RULE", "")]);

    page.title("4. Ask your own questions", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Queries find calls, strings, functions, and how data flows between them. \
             `capibara help queries` is a short introduction.",
        ),
    );
    commands(
        page,
        &[(
            "capibara query sample.exe 'call_api(Site, Library, Name)'",
            "",
        )],
    );

    page.title("5. Use the results elsewhere", &Line::new());
    page.line(
        2,
        &Line::prose(
            "`analyze`, `explain`, and `query` write JSON with `--json`. `capibara mcp` serves \
             the analysis to language-model agents.",
        ),
    );
}

fn write_report(page: &mut Page) {
    page.title("Reading a report", &Line::new());
    page.line(
        2,
        &Line::prose("A report of `capibara analyze` has up to five parts:"),
    );
    page.blank();
    for (part, meaning) in [
        (
            "File",
            "What the file is, whether it looks packed, and how much code Capibara found. If \
             the file looks packed, the rest of the report covers only the code that unpacks \
             it.",
        ),
        (
            "Capabilities",
            "What the program can do, one entry for each rule that matched, in groups by the \
             first part of the rule's name. An entry has the verdict, what the rule found, the \
             identifiers in ATT&CK and the Malware Behavior Catalog, the rule's name, and where \
             it matched.",
        ),
        (
            "Hidden from the file",
            "With `-v`, the functions and strings that the program finds or builds only when it \
             runs, and which technique hid each of them.",
        ),
        (
            "Metrics",
            "How obfuscated the code is. `capibara help metrics` explains each row, and the \
             name of a row is a topic too, as in `capibara help branch bias`.",
        ),
        (
            "Warnings",
            "What may be missing from the report, such as results that stopped at a limit.",
        ),
    ] {
        page.row(2, 24, &Line::of(Role::Strong, part), &Line::prose(meaning));
    }
    page.title("Colors", &Line::new());
    for (role, name, meaning) in [
        (
            Role::Good,
            "green",
            "a confirmed match, or a check that passed",
        ),
        (Role::Caution, "yellow", "a possible match, or a warning"),
        (Role::Bad, "red", "an error, or a check that failed"),
        (
            Role::Hidden,
            "magenta",
            "what obfuscation hid, and signs of obfuscation or packing",
        ),
        (Role::Address, "blue", "addresses in the program"),
        (
            Role::Code,
            "cyan",
            "names of rules, commands, and other text to type",
        ),
        (
            Role::Faint,
            "dim",
            "zeros, unreachable matches, and details",
        ),
    ] {
        page.row(2, 24, &Line::of(role, name), &Line::prose(meaning));
    }
    paragraph(
        page,
        "Colors never say more than the words. They appear on a terminal, unless NO_COLOR is \
         set. `--color never` turns them off, and `--color always` keeps them for a pager:",
    );
    commands(
        page,
        &[("capibara analyze --color always sample.exe | less -R", "")],
    );
    paragraph(
        page,
        "The text is for people and can change between versions. Scripts should read the JSON \
         report, which `capibara schema report` describes.",
    );
}

/// Returns the role of a verdict.
pub(crate) fn verdict_role(verdict: &str) -> Role {
    match verdict {
        "confirmed" => Role::Good,
        "possible" => Role::Caution,
        _ => Role::Faint,
    }
}

fn write_verdicts(page: &mut Page) {
    page.title("Verdicts", &Line::new());
    page.line(
        2,
        &Line::prose(
            "A rule can match code that never runs, so each match has a verdict about whether \
             the code can run. A capability has the strongest verdict of its matches.",
        ),
    );
    page.blank();
    for (verdict, meaning) in [
        (
            "confirmed",
            "Capibara found a way to run the code: a path from an entry point, with inputs that \
             lead there. It then ran that path again with those inputs and reached the match. \
             The JSON report has the path and the inputs, called a witness.",
        ),
        (
            "possible",
            "Capibara found no such path within its limits, and no proof that there is none. \
             Most matches in large programs are possible. `capibara analyze -v` says why each \
             one isn't confirmed, and `--profile deep` searches longer.",
        ),
        (
            "unreachable",
            "No entry point leads to the code, or a branch that always goes the other way \
             guards it. This is often dead code, or code that obfuscation added.",
        ),
    ] {
        page.row(
            2,
            16,
            &Line::of(verdict_role(verdict), verdict),
            &Line::prose(meaning),
        );
    }
    paragraph(
        page,
        "A witness chooses the results of functions outside the file, such as the data that a \
         download returns. Confirmed means that the code can run when those functions answer \
         that way, not that it runs every time. `--profile fast` doesn't look for witnesses, so \
         no match is confirmed.",
    );
}

fn write_normalization(page: &mut Page) {
    page.title("Normalization", &Line::new());
    page.line(
        2,
        &Line::prose(
            "Before it runs the rules, Capibara undoes common ways to hide code, and it marks \
             everything that it finds with the technique that hid it. The report names the \
             technique after a match, as in `hidden by api_hashing`, and in the metrics. A \
             query can ask for one technique, as in `call_api(S, L, N) from api_hashing`.",
        ),
    );
    page.blank();
    let techniques = capibara_facts::schema().sources.iter();
    for source in techniques.filter(|source| source.name != capibara_facts::ORIGINAL) {
        page.row(
            2,
            30,
            &Line::of(Role::Hidden, &source.name),
            &Line::new().plain(&source.description),
        );
    }
    page.row(
        2,
        30,
        &Line::of(Role::Hidden, "several"),
        &Line::new()
            .plain("In reports, a match that needs the results of more than one technique."),
    );
    paragraph(
        page,
        "Normalization is part of the default and deep profiles. `--profile fast` skips it.",
    );
}

/// The examples of the topic about queries.
const QUERIES: &[(&str, &str)] = &[
    (
        "call_api(Site, Library, Name)",
        "Every call to an API function: where it is, and what it calls.",
    ),
    (
        "call_api(Site, _, \"VirtualAlloc\")",
        "Only the calls to one function. An underscore stands for anything.",
    ),
    (
        "call_api(Site, _, Name), prefix(Name, \"Reg\")",
        "Calls to functions whose names start with Reg. The tests contains, suffix, iequal, \
         and regex work the same way.",
    ),
    (
        "call_api(Site, _, Name), in_function(Site, F), function_name(F, Function)",
        "The same variable in two places must have the same value, so this finds the function \
         that makes each call.",
    ),
    (
        "call_api(Site, _, \"VirtualAlloc\"), arg(Site, 3, Value), const(Value, 0x40)",
        "Calls whose fourth argument is 0x40. Arguments count from 0.",
    ),
    (
        "call_api(Site, _, Name), arg(Site, _, V), const(V, A), string(A, Text, _)",
        "The strings that calls receive.",
    ),
    (
        "function(F), count(S; in_function(S, F), insn(S, \"xor\")) >= 3",
        "Functions with at least three xor instructions.",
    ),
    (
        "call_api(Site, _, Name) from api_hashing",
        "Only the calls that this technique hid. Brackets hold several, as in from \
         [api_hashing, runtime_imports].",
    ),
    (
        "function(F), not function_name(F, _)",
        "Functions without a name.",
    ),
];

fn write_queries(page: &mut Page) {
    page.title("Queries", &Line::new());
    page.line(
        2,
        &Line::prose(
            "`capibara query FILE 'QUERY'` answers a question about a file. Capibara describes \
             a program as facts, such as `call_api(0x401000, \"kernel32.dll\", \"ReadFile\")`. A \
             query is a list of patterns for facts, with commas between them. The answer has a \
             row for each way to make all of them true.",
        ),
    );
    paragraph(
        page,
        "Names that start with an uppercase letter are variables, and each one becomes a \
         column. Text is in double quotes, so put the whole query in single quotes. On \
         Windows, the Command Prompt needs double quotes around the query instead, and there \
         and in Windows PowerShell, each double quote inside the query needs a backslash \
         before it.",
    );
    page.title("Examples", &Line::new());
    for (query, meaning) in QUERIES {
        page.unbroken(2, &Line::of(Role::Code, query));
        page.line(6, &Line::prose(meaning));
    }
    page.title("Going further", &Line::new());
    page.line(
        2,
        &Line::prose(
            "`capibara schema facts` lists every kind of fact with its arguments. Rules are \
             written in the same language: a query that finds what you want is most of a rule. \
             `capibara pack new` starts a pack for your rules.",
        ),
    );
}

fn write_environment(page: &mut Page) {
    page.title("Environment variables", &Line::new());
    let limit = capibara::DEFAULT_LIMIT_MB;
    for (name, meaning) in [
        (
            "CAPIBARA_HOME",
            "The directory of the installed packs. `--home` overrides it.".to_string(),
        ),
        (
            "CAPIBARA_CACHE",
            "The directory of the fact cache, which makes later queries of a file fast."
                .to_string(),
        ),
        (
            "CAPIBARA_CACHE_MB",
            format!("The most megabytes that the cache holds, {limit} by default. 0 turns it off."),
        ),
        (
            "NO_COLOR",
            "Any value turns colors off, unless `--color` says otherwise.".to_string(),
        ),
        (
            "CLICOLOR_FORCE",
            "Any value turns colors on, even without a terminal.".to_string(),
        ),
    ] {
        page.row(2, 22, &Line::of(Role::Code, name), &Line::prose(&meaning));
    }

    page.title("Files", &Line::new());
    let unknown = || "unknown, because no home directory is known".to_string();
    let store = capibara_rules::Store::default_root();
    let packs = store
        .as_ref()
        .map_or_else(unknown, |root| root.display().to_string());
    let config = store.as_ref().map_or_else(unknown, |root| {
        root.join("config.toml").display().to_string()
    });
    let cache = capibara::FactCache::default_root().display().to_string();
    for (name, path, meaning) in [
        ("Installed packs", packs, ""),
        (
            "Configuration",
            config,
            "Optional. `index` names another index of packs, and `require_signatures = true` \
             refuses packs that no trusted key signed.",
        ),
        (
            "Fact cache",
            cache,
            "`capibara cache list` shows what it holds.",
        ),
    ] {
        page.row(
            2,
            22,
            &Line::new().plain(name),
            &Line::of(Role::Strong, path),
        );
        if !meaning.is_empty() {
            page.line(22, &Line::prose(meaning));
        }
    }

    page.title("Exit statuses", &Line::new());
    for (status, meaning) in [
        (
            "0",
            "The command did what it was asked to. Finding nothing isn't an error.",
        ),
        (
            "1",
            "It failed, or a check of `pack lint`, `test`, `verify`, or `index check` did.",
        ),
        ("2", "The command line has a mistake."),
    ] {
        page.row(2, 6, &Line::of(Role::Strong, status), &Line::prose(meaning));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use capibara::RuleSet;

    fn plain(text: &str) -> String {
        anstream::adapter::strip_str(text).to_string()
    }

    fn topic(words: &[&str]) -> Option<String> {
        let words: Vec<String> = words.iter().map(ToString::to_string).collect();
        let mut page = Page::new(false, Some(80));
        write_topic(&mut page, &words).then(|| page.into_text())
    }

    /// Splits a command line as a shell does, for words without backslashes.
    fn split(line: &str) -> Vec<String> {
        let mut words = vec![String::new()];
        let mut quoted = false;
        for character in line.chars() {
            match character {
                '\'' => quoted = !quoted,
                ' ' if !quoted => words.push(String::new()),
                _ => words.last_mut().unwrap().push(character),
            }
        }
        words
    }

    #[test]
    fn the_overview_lists_every_command_and_topic() {
        let command = command(ColorWhen::Never);
        let mut page = Page::new(false, None);
        write_overview(&mut page, &command);
        let text = page.into_text();
        for subcommand in command.get_subcommands() {
            let name = subcommand.get_name();
            let groups = GROUPS
                .iter()
                .filter(|(_, names)| names.contains(&name))
                .count();
            assert_eq!(groups, usize::from(name != "help"), "{name}");
        }
        for topic in TOPICS {
            assert!(text.contains(topic.summary), "{}", topic.name);
        }
        // It fits a terminal of the usual width.
        for line in text.lines() {
            assert!(line.chars().count() < 80, "{line}");
        }
    }

    #[test]
    fn the_examples_are_valid_commands() {
        let mut command = command(ColorWhen::Never);
        for (name, examples) in EXAMPLES {
            if cfg!(not(feature = "mcp")) && *name == "mcp" {
                continue;
            }
            for (example, _) in *examples {
                assert!(example.len() < 98, "{example}");
                let words = split(example);
                assert_eq!(words[1], *name, "{example}");
                if let Err(error) = command.try_get_matches_from_mut(&words) {
                    panic!("{example}: {error}");
                }
            }
        }
    }

    #[test]
    fn every_topic_has_a_page_that_fits() {
        let names = TOPICS
            .iter()
            .flat_map(|topic| topic.aliases.iter().chain([&topic.name]))
            .map(ToString::to_string)
            .chain(METRICS.iter().map(metrics::Metric::topic));
        let mut seen = std::collections::BTreeSet::new();
        for name in names {
            assert!(seen.insert(name.clone()), "{name} names two topics");
            let text = topic(&[&name]).expect("a page");
            assert!(text.lines().count() > 5, "{name}: {text}");
            assert!(!text.contains('`'), "{name}: {text}");
            for line in text.lines() {
                let length = line.chars().count();
                // Queries stay on one line, for copying.
                assert!(length <= 80 || line.contains("capibara query"), "{line}");
            }
        }
        // Commands go by their own names.
        for subcommand in command(ColorWhen::Never).get_subcommands() {
            assert!(!seen.contains(subcommand.get_name()));
        }
        assert_eq!(topic(&["branch", "bias"]), topic(&["branch-bias"]));
        assert_eq!(topic(&["Branch_Bias"]), topic(&["branch-bias"]));
        assert_eq!(topic(&["nothing"]), None);
    }

    #[test]
    fn misspelled_topics_get_suggestions() {
        let command = command(ColorWhen::Never);
        for (word, found) in [
            ("metrcis", "metrics"),
            ("abstraction", "abstraction-depth"),
            ("bais", ""),
            ("analyse", "analyze"),
            ("entropi", "entropy"),
        ] {
            let similar = similar(&command, word);
            assert_eq!(similar.join(" "), found, "{word}");
        }
        assert!(similar(&command, &"x".repeat(1_000_000)).is_empty());
        assert_eq!(distance("kitten", "sitting"), 3);
        assert_eq!(distance("", "abc"), 3);
    }

    #[test]
    fn the_queries_of_the_help_compile() {
        let rules = RuleSet::new(Vec::new()).expect("no rules");
        let queries = QUERIES
            .iter()
            .map(|(query, _)| *query)
            .chain(METRICS.iter().filter_map(|metric| metric.query));
        for query in queries {
            if let Err(error) = capibara::compile_query(&rules, query) {
                panic!("{query}: {error}");
            }
        }
        for (_, examples) in EXAMPLES.iter().filter(|(name, _)| *name == "query") {
            for (example, _) in *examples {
                let words = split(example);
                let query = words.iter().find(|word| word.contains('(')).unwrap();
                if let Err(error) = capibara::compile_query(&rules, query) {
                    panic!("{query}: {error}");
                }
            }
        }
    }

    #[test]
    fn clap_writes_the_overview() {
        let help = command(ColorWhen::Never).render_long_help().to_string();
        assert!(help.contains("Analyze files:"), "{help}");
        assert_eq!(plain(&help), help);
    }
}
