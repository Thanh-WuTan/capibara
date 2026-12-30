//! The `schema` commands.

use anyhow::Result;
use capibara_facts::schema;
use capibara_rules::derived_predicates;

use crate::style::{Line, Page, Role, print};
use crate::{SchemaArgs, SchemaCommand};

pub(crate) fn run_command(args: &SchemaArgs) -> Result<()> {
    match args.command {
        SchemaCommand::Facts { json: true } => {
            let text = serde_json::to_string_pretty(&capibara::fact_schema_json())?;
            print(&format!("{text}\n"))?;
        }
        SchemaCommand::Facts { json: false } => {
            let mut page = Page::stdout();
            write_facts(&mut page);
            page.print()?;
        }
        SchemaCommand::Report => print(capibara::report_json_schema())?,
    }
    Ok(())
}

/// Writes the fact schema: a line for each source, predicate, and derived
/// predicate, followed by its description.
fn write_facts(page: &mut Page) {
    let schema = schema();
    page.title("Fact schema", &Line::of(Role::Faint, &schema.version));
    page.line(
        0,
        &Line::prose("Rules and queries match these facts. `capibara help queries` shows how."),
    );

    page.title(
        "Sources",
        &Line::of(
            Role::Faint,
            "where facts come from, as in: from api_hashing",
        ),
    );
    for source in &schema.sources {
        page.line(2, &Line::of(Role::Hidden, &source.name));
        page.line(6, &Line::new().plain(&source.description));
    }

    page.title(
        "Predicates",
        &Line::of(Role::Faint, "facts that Capibara extracts from a file"),
    );
    for predicate in &schema.predicates {
        let mut line = Line::of(Role::Code, &predicate.name).plain("(");
        for (index, argument) in predicate.arguments.iter().enumerate() {
            if index > 0 {
                line.push(Role::Plain, ", ");
            }
            line.push(Role::Plain, &argument.name);
            line.push(Role::Faint, format!(": {}", argument.kind));
        }
        line.push(Role::Plain, ")");
        page.line(2, &line);
        page.line(6, &Line::new().plain(&predicate.description));
    }

    page.title(
        "Derived predicates",
        &Line::of(Role::Faint, "what follows from the facts"),
    );
    for predicate in derived_predicates() {
        page.line(
            2,
            &Line::of(Role::Code, &predicate.name)
                .plain(format!("({})", predicate.arguments.join(", "))),
        );
        page.line(6, &Line::new().plain(&predicate.description));
    }
}
