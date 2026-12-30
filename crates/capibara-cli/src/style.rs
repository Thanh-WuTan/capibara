//! Text for people: colors, layout, and safe output.
//!
//! Every command writes its text through this module, so that a color
//! always means the same thing, and so that text from an analyzed file
//! can't control the terminal. A file can name a function or a section
//! with bytes that a terminal takes for commands, such as ones that hide
//! text or change the title of the window; [`safe`] writes them as escapes.

use std::borrow::Cow;
use std::fmt::Display;
use std::io::{self, IsTerminal, Write};

use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use clap::ValueEnum;

/// When to use colors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum ColorWhen {
    /// On a terminal, unless NO_COLOR is set.
    #[default]
    Auto,
    /// Always, for example for a pager that shows colors.
    Always,
    /// Never.
    Never,
}

impl ColorWhen {
    /// Makes this the choice for standard output and standard error.
    pub(crate) fn apply(self) {
        self.choice().write_global();
    }

    /// Returns the choice for one of clap's commands.
    pub(crate) fn for_clap(self) -> clap::ColorChoice {
        match self {
            ColorWhen::Auto => clap::ColorChoice::Auto,
            ColorWhen::Always => clap::ColorChoice::Always,
            ColorWhen::Never => clap::ColorChoice::Never,
        }
    }

    fn choice(self) -> ColorChoice {
        match self {
            ColorWhen::Auto => ColorChoice::Auto,
            ColorWhen::Always => ColorChoice::Always,
            ColorWhen::Never => ColorChoice::Never,
        }
    }
}

/// What a piece of text is, which decides its color.
///
/// The words always say the same as the colors, so that text without
/// colors loses nothing. Only the 16 basic colors are used, which follow
/// the terminal's theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Ordinary text.
    Plain,
    /// The title of a section.
    Title,
    /// What matters most in a line, such as the name of a capability.
    Strong,
    /// Details that can wait.
    Faint,
    /// An address, or another number that code uses.
    Address,
    /// Something to type or to look up: a command, an option, or a name.
    Code,
    /// A confirmed match, or a check that passed.
    Good,
    /// A possible match, or a warning.
    Caution,
    /// An error, or a check that failed.
    Bad,
    /// What obfuscation hid, and signs of obfuscation.
    Hidden,
}

impl Role {
    /// Returns the style of the role on a terminal with colors.
    pub(crate) const fn style(self) -> Style {
        let plain = Style::new();
        match self {
            Role::Plain => plain,
            Role::Title => AnsiColor::Cyan.on_default().bold(),
            Role::Strong => plain.bold(),
            Role::Faint => plain.dimmed(),
            Role::Address => AnsiColor::Blue.on_default(),
            Role::Code => AnsiColor::Cyan.on_default(),
            Role::Good => AnsiColor::Green.on_default(),
            Role::Caution => AnsiColor::Yellow.on_default(),
            Role::Bad => AnsiColor::Red.on_default().bold(),
            Role::Hidden => AnsiColor::Magenta.on_default(),
        }
    }
}

/// The styles of clap's own help and errors, which match the roles.
pub(crate) const HELP_STYLES: clap::builder::Styles = clap::builder::Styles::styled()
    .header(Role::Title.style())
    .usage(Role::Title.style())
    .literal(Role::Code.style())
    .placeholder(Role::Faint.style())
    .error(Role::Bad.style())
    .valid(Role::Good.style())
    .invalid(Role::Caution.style());

/// Returns true for characters that change how a terminal shows other
/// text: control characters, which start escape sequences, and invisible
/// characters, including those that reorder text.
fn controls_text(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Returns text with every character that could control the terminal
/// written as an escape, such as `\u{1b}`.
pub(crate) fn safe(text: &str) -> Cow<'_, str> {
    if !text.contains(controls_text) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 16);
    for character in text.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if controls_text(c) => escaped.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => escaped.push(c),
        }
    }
    Cow::Owned(escaped)
}

/// A space at which a line doesn't break, such as the one between a number
/// and its unit. It is written as an ordinary space.
const TIE: char = '\u{a0}';

/// A line of text whose parts have roles. Everything that a line holds is
/// [`safe`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Line {
    spans: Vec<(Role, String)>,
}

impl Line {
    /// Returns an empty line.
    pub(crate) fn new() -> Line {
        Line::default()
    }

    /// Returns a line with one part.
    pub(crate) fn of(role: Role, text: impl Display) -> Line {
        Line::new().add(role, text)
    }

    /// Returns a line from text in which pairs of backquotes mark what to
    /// type or to look up.
    pub(crate) fn prose(text: &str) -> Line {
        let mut line = Line::new();
        for (index, part) in text.split('`').enumerate() {
            let role = if index % 2 == 1 {
                Role::Code
            } else {
                Role::Plain
            };
            line.push(role, part);
        }
        line
    }

    /// Adds a part.
    pub(crate) fn push(&mut self, role: Role, text: impl Display) {
        let text = text.to_string();
        if text.is_empty() {
            return;
        }
        let text = safe(&text);
        match self.spans.last_mut() {
            Some((last, spans)) if *last == role => spans.push_str(&text),
            _ => self.spans.push((role, text.into_owned())),
        }
    }

    /// Adds a part, and returns the line.
    pub(crate) fn add(mut self, role: Role, text: impl Display) -> Line {
        self.push(role, text);
        self
    }

    /// Adds ordinary text, and returns the line.
    pub(crate) fn plain(self, text: impl Display) -> Line {
        self.add(Role::Plain, text)
    }

    /// Adds the parts of another line.
    pub(crate) fn append(&mut self, other: &Line) {
        for (role, text) in &other.spans {
            self.push(*role, text);
        }
    }

    /// Returns the line with every space tied, so that it never breaks.
    pub(crate) fn tied(mut self) -> Line {
        for (_, text) in &mut self.spans {
            *text = text.replace(' ', &TIE.to_string());
        }
        self
    }

    /// Returns the number of characters.
    pub(crate) fn width(&self) -> usize {
        self.spans
            .iter()
            .map(|(_, text)| text.chars().count())
            .sum()
    }

    /// Adds spaces until the line has at least `width` characters.
    pub(crate) fn pad(&mut self, width: usize) {
        let missing = width.saturating_sub(self.width());
        if missing > 0 {
            self.push(Role::Plain, " ".repeat(missing));
        }
    }

    /// Returns the line with colors or without.
    pub(crate) fn render(&self, color: bool) -> String {
        let mut text = String::new();
        for (role, part) in &self.spans {
            let part = part.replace(TIE, " ");
            let style = role.style();
            if color && style != Style::new() {
                text.push_str(&format!("{style}{part}{style:#}"));
            } else {
                text.push_str(&part);
            }
        }
        text
    }

    /// Breaks the line at spaces, so that each piece has at most `first`
    /// or, after the first one, `rest` characters, unless a word is longer.
    fn wrap(&self, first: usize, rest: usize) -> Vec<Line> {
        // Words, each with the spaces before it. A word can have parts of
        // several roles, such as an address and the comma after it.
        let mut words: Vec<(usize, Line)> = Vec::new();
        let mut spaces = 0;
        let mut in_word = false;
        for (role, text) in &self.spans {
            for piece in text.split_inclusive(' ') {
                let word = piece.trim_end_matches(' ');
                if !word.is_empty() {
                    if in_word {
                        if let Some((_, line)) = words.last_mut() {
                            line.push(*role, word);
                        }
                    } else {
                        words.push((spaces, Line::of(*role, word)));
                    }
                    in_word = true;
                }
                if word.len() < piece.len() {
                    spaces = if in_word { 1 } else { spaces + 1 };
                    in_word = false;
                }
            }
        }
        let mut lines = vec![Line::new()];
        let mut width = 0;
        for (spaces, word) in words {
            let limit = if lines.len() == 1 { first } else { rest };
            let length = word.width();
            if width > 0 && width + spaces + length > limit {
                lines.push(Line::new());
                width = 0;
            }
            // Spaces at the start of the text stay; ones at a break don't.
            let kept = if width == 0 && lines.len() > 1 {
                0
            } else {
                spaces
            };
            let line = lines.last_mut().expect("at least one line");
            if kept > 0 {
                line.push(Role::Plain, " ".repeat(kept));
            }
            line.append(&word);
            width += kept + length;
        }
        lines
    }
}

/// The widest column of a table that others line up after, which has room
/// for a SHA-256 hash. Longer cells push the rest of their row to the right.
const MAX_COLUMN: usize = 64;

/// A table with a header.
#[derive(Clone, Debug, Default)]
pub(crate) struct Table {
    header: Vec<String>,
    rows: Vec<Vec<Line>>,
}

impl Table {
    /// Returns a table without rows. A header that starts with `>` belongs
    /// to a column of numbers, which line up on the right.
    pub(crate) fn new(header: &[impl AsRef<str>]) -> Table {
        Table {
            header: header.iter().map(|name| name.as_ref().into()).collect(),
            rows: Vec::new(),
        }
    }

    /// Adds a row.
    pub(crate) fn row(&mut self, cells: Vec<Line>) {
        self.rows.push(cells);
    }

    /// Returns true if the table has no rows.
    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Text that a command writes, laid out for a width.
#[derive(Clone, Debug)]
pub(crate) struct Page {
    color: bool,
    /// The width to break lines at, if any.
    width: Option<usize>,
    text: String,
}

impl Page {
    /// Returns an empty page with colors or without, for a width.
    pub(crate) fn new(color: bool, width: Option<usize>) -> Page {
        Page {
            color,
            width,
            text: String::new(),
        }
    }

    /// Returns an empty page for standard output. Lines break only on a
    /// terminal: elsewhere each item stays on one line, so that tools such
    /// as grep find it whole.
    pub(crate) fn stdout() -> Page {
        Page::new(stdout_color(), terminal_width())
    }

    /// Returns an empty page of prose for standard output, whose lines
    /// break at a width that is easy to read, on a terminal or not.
    pub(crate) fn prose() -> Page {
        Page::new(
            stdout_color(),
            Some(terminal_width().unwrap_or(80).min(100)),
        )
    }

    /// Returns the text of the page.
    pub(crate) fn into_text(self) -> String {
        self.text
    }

    /// Ends the paragraph. Doesn't write more than one empty line, or one
    /// at the start.
    pub(crate) fn blank(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with("\n\n") {
            self.text.push('\n');
        }
    }

    /// Writes a line that starts after `indent` spaces, as do the lines
    /// that it breaks into.
    pub(crate) fn line(&mut self, indent: usize, line: &Line) {
        self.hanging(indent, indent, line);
    }

    /// Writes a line that starts after `indent` spaces. The lines that it
    /// breaks into start after `hanging` spaces.
    pub(crate) fn hanging(&mut self, indent: usize, hanging: usize, line: &Line) {
        let lines = match self.width {
            // A narrow terminal can't hold two columns.
            Some(width) if width >= hanging + 20 => {
                line.wrap(width - indent.min(width), width - hanging)
            }
            _ => vec![line.clone()],
        };
        for (index, line) in lines.iter().enumerate() {
            let spaces = if index == 0 { indent } else { hanging };
            let text = format!("{:spaces$}{}", "", line.render(self.color));
            self.text.push_str(text.trim_end());
            self.text.push('\n');
        }
    }

    /// Writes a line as it is, without breaking it, such as a command to
    /// type.
    pub(crate) fn unbroken(&mut self, indent: usize, line: &Line) {
        let text = format!("{:indent$}{}", "", line.render(self.color));
        self.text.push_str(text.trim_end());
        self.text.push('\n');
    }

    /// Writes the title of a section, with a remark after it.
    pub(crate) fn title(&mut self, title: &str, remark: &Line) {
        self.blank();
        let mut line = Line::of(Role::Title, title);
        if remark.width() > 0 {
            line.push(Role::Plain, "  ");
            line.append(remark);
        }
        self.line(0, &line);
    }

    /// Writes a label, and a value in the column that starts at `column`,
    /// in which the value stays when it breaks.
    pub(crate) fn row(&mut self, indent: usize, column: usize, label: &Line, value: &Line) {
        let mut line = label.clone();
        // A label that reaches the column still gets a space after it.
        let start = column.saturating_sub(indent).max(label.width() + 1);
        line.pad(start);
        line.append(value);
        self.hanging(indent, column, &line);
    }

    /// Writes a table.
    pub(crate) fn table(&mut self, indent: usize, table: &Table) {
        let right = |column: usize| table.header[column].starts_with('>');
        let header: Vec<Line> = table
            .header
            .iter()
            .map(|name| Line::of(Role::Faint, name.trim_start_matches('>')))
            .collect();
        let widths: Vec<usize> = (0..header.len())
            .map(|column| {
                table
                    .rows
                    .iter()
                    .chain([&header])
                    .filter_map(|row| row.get(column))
                    .map(Line::width)
                    .filter(|&width| width <= MAX_COLUMN)
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        for row in [&header].into_iter().chain(&table.rows) {
            let mut line = Line::new();
            let mut last = 0;
            for (column, cell) in row.iter().enumerate() {
                if column > 0 {
                    line.push(Role::Plain, "  ");
                }
                last = line.width();
                let missing = widths[column].saturating_sub(cell.width());
                if right(column) {
                    line.push(Role::Plain, " ".repeat(missing));
                    line.append(cell);
                } else {
                    line.append(cell);
                    if column + 1 < row.len() {
                        line.push(Role::Plain, " ".repeat(missing));
                    }
                }
            }
            self.hanging(indent, indent + last, &line);
        }
    }

    /// Writes the page to standard output.
    pub(crate) fn print(self) -> io::Result<()> {
        print(&self.text)
    }
}

/// Returns true if standard output shows colors.
pub(crate) fn stdout_color() -> bool {
    AutoStream::choice(&io::stdout()) != ColorChoice::Never
}

/// Returns the width of the terminal, if standard output is one.
fn terminal_width() -> Option<usize> {
    usable_width(terminal_size::terminal_size_of(io::stdout()))
}

/// Returns how many columns of a terminal lines may use.
fn usable_width(size: Option<(terminal_size::Width, terminal_size::Height)>) -> Option<usize> {
    let (terminal_size::Width(width), _) = size?;
    // Some terminals don't know their size and say 0. Others start a new
    // line as soon as one is full, so the last column stays free.
    (width >= 20).then(|| usize::from(width) - 1)
}

/// Writes text to standard output. The text has colors only if standard
/// output shows them.
pub(crate) fn print(text: &str) -> io::Result<()> {
    let mut out = stdout();
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// Returns standard output. Where a terminal needs it, such as the old
/// console of Windows, this turns on the support for colors.
pub(crate) fn stdout() -> Box<dyn Write> {
    if stdout_color() {
        Box::new(AutoStream::always(io::stdout().lock()))
    } else {
        Box::new(io::stdout().lock())
    }
}

/// Writes one line to standard output.
pub(crate) fn say(line: &Line) -> io::Result<()> {
    print(&format!("{}\n", line.render(stdout_color())))
}

/// Writes a line to standard error, broken at the width of a terminal. A
/// line that can't be written is lost, since there is nowhere else to write
/// it.
pub(crate) fn note(line: &Line) {
    let color = AutoStream::choice(&io::stderr()) != ColorChoice::Never;
    let width = usable_width(terminal_size::terminal_size_of(io::stderr()));
    let mut page = Page::new(color, width);
    page.line(0, line);
    let text = page.into_text();
    let mut stderr: Box<dyn Write> = if color {
        Box::new(AutoStream::always(io::stderr().lock()))
    } else {
        Box::new(io::stderr().lock())
    };
    let _ = stderr.write_all(text.as_bytes());
}

/// Writes a message, which can have several lines, to standard error after
/// a label.
fn labeled(role: Role, label: &str, message: &str) {
    let mut lines = message.lines();
    note(&Line::of(role, label).plain(format!(": {}", lines.next().unwrap_or_default())));
    for line in lines {
        note(&Line::new().plain(line));
    }
}

/// Writes a warning to standard error.
pub(crate) fn warn(message: impl Display) {
    labeled(Role::Caution, "warning", &message.to_string());
}

/// Writes an error to standard error.
pub(crate) fn error(message: impl Display) {
    labeled(Role::Bad, "error", &message.to_string());
}

/// An error with advice on what to do about it, in which pairs of
/// backquotes mark what to type.
#[derive(Debug)]
pub(crate) struct Advised {
    pub(crate) error: String,
    pub(crate) advice: &'static str,
}

impl std::fmt::Display for Advised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.error)
    }
}

impl std::error::Error for Advised {}

/// Writes what to do about an error to standard error. Pairs of backquotes
/// mark what to type.
pub(crate) fn tip(text: &str) {
    let mut line = Line::of(Role::Good, "tip").plain(": ");
    line.append(&Line::prose(text));
    note(&line);
}

/// A line on the terminal that says what a command is doing, for as long
/// as the value lives. Without a terminal on standard error, it writes
/// nothing, so that logs don't get it.
pub(crate) struct Status {
    width: usize,
}

impl Status {
    /// Shows what the command is doing.
    pub(crate) fn new(message: &str) -> Status {
        let stderr = io::stderr();
        if !stderr.is_terminal() {
            return Status { width: 0 };
        }
        // A message that breaks into two lines can't be removed.
        let limit = terminal_size::terminal_size_of(&stderr)
            .map_or(80, |(terminal_size::Width(width), _)| usize::from(width));
        let message: String = safe(message)
            .chars()
            .take(limit.saturating_sub(1))
            .collect();
        let _ = write!(stderr.lock(), "{message}\r");
        let _ = io::stderr().flush();
        Status {
            width: message.chars().count(),
        }
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        if self.width > 0 {
            let _ = write!(io::stderr().lock(), "{:1$}\r", "", self.width);
            let _ = io::stderr().flush();
        }
    }
}

/// Writes a count with a word, in the plural unless the count is one.
pub(crate) fn plural(count: usize, word: &str) -> String {
    if count == 1 {
        return format!("1 {word}");
    }
    let count = grouped(count as u64);
    match word.strip_suffix('y') {
        Some(stem) if !stem.ends_with(['a', 'e', 'o', 'u']) => format!("{count} {stem}ies"),
        _ if word.ends_with("ch") => format!("{count} {word}es"),
        _ => format!("{count} {word}s"),
    }
}

/// Writes a number with commas between groups of three digits.
pub(crate) fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(width: usize, line: &Line) -> Vec<String> {
        let mut page = Page::new(false, Some(width));
        page.hanging(2, 6, line);
        page.into_text().lines().map(str::to_string).collect()
    }

    #[test]
    fn text_from_files_cannot_control_the_terminal() {
        assert_eq!(safe("main"), "main");
        assert_eq!(safe("caf\u{e9}"), "caf\u{e9}");
        assert_eq!(safe("\u{1b}[2J"), "\\u{1b}[2J");
        assert_eq!(safe("a\u{9b}31m\u{7f}"), "a\\u{9b}31m\\u{7f}");
        assert_eq!(safe("a\r\nb\t"), "a\\r\\nb\\t");
        // Reordered text, which can make a name look like another one.
        assert_eq!(safe("a\u{202e}exe.txt"), "a\\u{202e}exe.txt");
        assert_eq!(safe("a\u{200b}\u{e0041}"), "a\\u{200b}\\u{e0041}");

        let line = Line::of(Role::Address, "\u{1b}]0;title\u{7}");
        assert_eq!(line.render(false), "\\u{1b}]0;title\\u{7}");
        assert_eq!(
            line.render(true),
            "\u{1b}[34m\\u{1b}]0;title\\u{7}\u{1b}[0m"
        );
    }

    #[test]
    fn colors_change_nothing_but_the_colors() {
        let line = Line::prose("Run `capibara help` now.").add(Role::Faint, " Or later.");
        let plain = line.render(false);
        assert_eq!(plain, "Run capibara help now. Or later.");
        let colored = line.render(true);
        assert_ne!(colored, plain);
        assert_eq!(anstream::adapter::strip_str(&colored).to_string(), plain);
    }

    #[test]
    fn long_lines_break_at_spaces() {
        let line = Line::of(Role::Address, "0x1000")
            .plain(", then some words and ")
            .add(Role::Code, "code");
        assert_eq!(
            lines(26, &line),
            ["  0x1000, then some words", "      and code"]
        );
        // The comma stays with the address, and long words stay whole.
        assert_eq!(lines(8, &line), ["  0x1000, then some words and code"]);
        let long = Line::of(Role::Plain, format!("a {} b", "x".repeat(40)));
        assert_eq!(
            lines(30, &long),
            ["  a", &format!("      {}", "x".repeat(40)), "      b"]
        );
        // Tied words stay together.
        let mut tied = Line::new().plain("one ");
        tied.append(&Line::new().plain("two three").tied());
        assert_eq!(lines(22, &tied), ["  one two three"]);
        let mut page = Page::new(false, Some(24));
        page.line(4, &Line::new().plain("aaaa bbbb cccc ").plain("dd eee"));
        assert_eq!(page.into_text(), "    aaaa bbbb cccc dd\n    eee\n");
        let mut line = Line::new().plain("aaaa bbbb cccc ");
        line.append(&Line::new().plain("dd eee").tied());
        let mut page = Page::new(false, Some(24));
        page.line(4, &line);
        assert_eq!(page.into_text(), "    aaaa bbbb cccc\n    dd eee\n");
        // Without a width, nothing breaks.
        let mut page = Page::new(false, None);
        page.line(0, &long);
        assert_eq!(page.into_text().lines().count(), 1);
    }

    #[test]
    fn rows_line_up() {
        let mut page = Page::new(false, None);
        page.title("Title", &Line::new());
        page.row(
            2,
            10,
            &Line::of(Role::Plain, "one"),
            &Line::of(Role::Plain, "1"),
        );
        page.row(
            2,
            10,
            &Line::of(Role::Plain, "a long label"),
            &Line::of(Role::Plain, "2"),
        );
        page.blank();
        page.blank();
        let mut table = Table::new(&["name", ">size"]);
        table.row(vec![Line::new().plain("a"), Line::new().plain("10")]);
        table.row(vec![Line::new().plain("bcdef"), Line::new().plain("2")]);
        page.table(0, &table);
        assert_eq!(
            page.into_text(),
            "Title\n  one     1\n  a long label 2\n\nname   size\na        10\nbcdef     2\n"
        );
    }

    #[test]
    fn a_long_cell_does_not_stretch_its_column() {
        let mut page = Page::new(false, None);
        let mut table = Table::new(&["hash", "text", "size"]);
        for text in ["short".to_string(), "x".repeat(500)] {
            table.row(vec![
                Line::new().plain("0".repeat(64)),
                Line::new().plain(text),
                Line::new().plain("1"),
            ]);
        }
        page.table(0, &table);
        let text = page.into_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0].find("text"), Some(66));
        assert_eq!(lines[0].find("size"), Some(73));
        assert_eq!(lines[1].find("1"), Some(73));
        assert_eq!(lines[2].len(), 66 + 500 + 3);
    }

    #[test]
    fn counts_read_as_words() {
        assert_eq!(plural(1, "pack"), "1 pack");
        assert_eq!(plural(0, "pack"), "0 packs");
        assert_eq!(plural(2, "entry"), "2 entries");
        assert_eq!(plural(3, "branch"), "3 branches");
        assert_eq!(plural(3, "key"), "3 keys");
        assert_eq!(plural(3_000, "capability"), "3,000 capabilities");
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }
}
