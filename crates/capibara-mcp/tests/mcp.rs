//! Tests of the MCP server: sessions of both eras of the protocol, the
//! tools, errors, cancellation, and progress.

use std::io::Cursor;
use std::path::PathBuf;
use std::time::Duration;

use capibara::RuleSet;
use capibara_mcp::{Config, Session, serve};
use capibara_rules::Store;
use serde_json::{Value, json};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn session() -> Session {
    let root = root();
    // No installed packs, so the store's directory is never read.
    let store = Store::open(std::env::temp_dir().join("capibara-mcp-no-store"));
    let rules = RuleSet::load(&store, &[root.join("examples/packs/starter")], false).unwrap();
    let config = Config {
        roots: vec![root.join("testdata")],
        budget: capibara_rules::DEFAULT_BUDGET,
    };
    Session::new(config, rules, None)
}

/// Serves messages, and returns the messages that the server wrote.
fn exchange(messages: &[Value], progress: Duration) -> Vec<Value> {
    let mut input = String::new();
    for message in messages {
        input.push_str(&serde_json::to_string(message).unwrap());
        input.push('\n');
    }
    let mut output: Vec<u8> = Vec::new();
    serve(Cursor::new(input), &mut output, session(), progress).unwrap();
    let text = String::from_utf8(output).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
    })
}

fn request(id: u64, method: &str, mut params: Value) -> Value {
    if params.get("_meta").is_none() {
        params["_meta"] = modern_meta();
    }
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    request(
        id,
        "tools/call",
        json!({"name": tool, "arguments": arguments}),
    )
}

fn file(name: &str) -> String {
    root().join("testdata/bin").join(name).display().to_string()
}

fn answer(messages: &[Value], id: u64) -> &Value {
    messages
        .iter()
        .find(|message| message["id"] == id)
        .unwrap_or_else(|| panic!("no answer to {id} in {messages:#?}"))
}

#[test]
fn serves_modern_clients() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let messages = exchange(
        &[
            request(1, "server/discover", json!({})),
            request(2, "tools/list", json!({})),
            call(
                3,
                "query",
                json!({"path": pe, "query": "call_api(S, Library, \"LoadLibraryA\")"}),
            ),
            call(
                4,
                "explain",
                json!({"path": pe, "rule": "starter.host.linking.resolve_from_loaded_library"}),
            ),
            call(5, "list_functions", json!({"path": pe, "limit": 2})),
            call(6, "list_rules", json!({})),
            call(7, "fact_schema", json!({})),
            call(8, "analyze", json!({"path": pe, "profile": "fast"})),
            call(9, "analyze", json!({"path": file("opaque-elf-x86_64")})),
            call(
                10,
                "analyze",
                json!({"path": file("opaque-elf-x86_64"), "detail": "full"}),
            ),
        ],
        Duration::from_secs(60),
    );
    assert_eq!(messages.len(), 10);

    let discover = &answer(&messages, 1)["result"];
    assert_eq!(discover["resultType"], "complete");
    assert_eq!(discover["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(discover["capabilities"], json!({"tools": {}}));
    assert_eq!(
        discover["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "capibara"
    );
    assert!(discover["ttlMs"].as_u64().unwrap() > 0);
    assert_eq!(discover["cacheScope"], "public");

    let list = &answer(&messages, 2)["result"];
    let names: Vec<&str> = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "analyze",
            "query",
            "explain",
            "list_functions",
            "list_rules",
            "fact_schema"
        ]
    );
    for tool in list["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    assert_eq!(
        list["tools"][1]["outputSchema"]["title"],
        "Capibara query results"
    );
    assert_eq!(list["resultType"], "complete");

    let query = &answer(&messages, 3)["result"];
    assert_eq!(query["isError"], false);
    assert_eq!(
        query["structuredContent"]["rows"],
        json!([["0x4016b5", "kernel32.dll"]])
    );
    // The text content is the same JSON.
    let text: Value = serde_json::from_str(query["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, query["structuredContent"]);

    let explanation = &answer(&messages, 4)["result"]["structuredContent"];
    assert_eq!(explanation["total"], 1);
    assert_eq!(explanation["matches"][0]["address"], "0x4016c1");

    let functions = &answer(&messages, 5)["result"]["structuredContent"];
    assert!(functions["total"].as_u64().unwrap() > 2);
    assert_eq!(functions["functions"].as_array().unwrap().len(), 2);
    assert_eq!(functions["truncated"], true);
    assert!(
        functions["functions"][0]["entry"]
            .as_str()
            .unwrap()
            .starts_with("0x")
    );

    let rules = &answer(&messages, 6)["result"]["structuredContent"];
    assert_eq!(rules["packs"][0]["name"], "starter");
    assert!(
        rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["rule"] == "starter.host.memory.allocate_rwx")
    );

    let schema = &answer(&messages, 7)["result"]["structuredContent"];
    assert_eq!(schema["version"], "1.0.0");

    // A summary leaves out the lists of branches, but not their totals.
    let summary = &answer(&messages, 9)["result"]["structuredContent"]["metrics"]["branches"];
    let full = &answer(&messages, 10)["result"]["structuredContent"]["metrics"]["branches"];
    assert_eq!(summary["listed"], json!([]));
    assert!(summary["listed_total"].as_u64().unwrap() > 0);
    assert_eq!(
        full["listed"].as_array().unwrap().len() as u64,
        full["listed_total"].as_u64().unwrap()
    );

    let report = &answer(&messages, 8)["result"]["structuredContent"];
    assert_eq!(report["schema_version"], "1.0.0");
    assert_eq!(report["analysis"]["profile"], "fast");
    assert!(
        report["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability["rule"] == "starter.host.memory.allocate_rwx")
    );
}

#[test]
fn serves_legacy_clients() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let legacy = |id: u64, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let messages = exchange(
        &[
            legacy(
                1,
                "initialize",
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                }),
            ),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            legacy(2, "tools/list", json!({})),
            legacy(
                3,
                "tools/call",
                json!({"name": "query", "arguments": {"path": pe, "query": "os(Name)"}}),
            ),
            legacy(4, "ping", json!({})),
        ],
        Duration::from_secs(60),
    );
    // The notification gets no answer.
    assert_eq!(messages.len(), 4);
    let initialize = &answer(&messages, 1)["result"];
    assert_eq!(initialize["protocolVersion"], "2025-06-18");
    assert_eq!(initialize["serverInfo"]["name"], "capibara");
    assert_eq!(initialize["capabilities"], json!({"tools": {}}));
    let list = &answer(&messages, 2)["result"];
    assert!(list.get("resultType").is_none());
    assert!(list["tools"][1].get("outputSchema").is_some());
    let query = &answer(&messages, 3)["result"];
    assert_eq!(query["structuredContent"]["rows"], json!([["windows"]]));
    assert!(query.get("resultType").is_none());
    assert_eq!(answer(&messages, 4)["result"], json!({}));

    // Revisions before 2025-06-18 have no structured results, and an
    // unknown revision gets the newest legacy one.
    let messages = exchange(
        &[
            legacy(1, "initialize", json!({"protocolVersion": "2024-11-05"})),
            legacy(2, "tools/list", json!({})),
            legacy(
                3,
                "tools/call",
                json!({"name": "query", "arguments": {"path": pe, "query": "os(Name)"}}),
            ),
        ],
        Duration::from_secs(60),
    );
    assert!(
        answer(&messages, 2)["result"]["tools"][1]
            .get("outputSchema")
            .is_none()
    );
    let query = &answer(&messages, 3)["result"];
    assert!(query.get("structuredContent").is_none());
    assert!(
        query["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("windows")
    );
    let messages = exchange(
        &[legacy(
            1,
            "initialize",
            json!({"protocolVersion": "1999-01-01"}),
        )],
        Duration::from_secs(60),
    );
    assert_eq!(
        answer(&messages, 1)["result"]["protocolVersion"],
        "2025-11-25"
    );
}

#[test]
fn reports_errors() {
    capibara_testdata::require!();
    let pe = file("features-pe-i386.exe");
    let mut old = request(2, "tools/list", json!({}));
    old["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2030-01-01");
    let mut incapable = request(3, "tools/list", json!({}));
    incapable["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove("io.modelcontextprotocol/clientCapabilities");
    let input = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        old,
        incapable,
        call(4, "disassemble", json!({})),
        request(5, "resources/list", json!({})),
        call(
            6,
            "query",
            json!({"path": "/etc/hostname", "query": "os(N)"}),
        ),
        call(7, "query", json!({"path": pe, "query": "insn(S, 3)"})),
        call(8, "query", json!({"path": pe})),
        call(9, "explain", json!({"path": pe, "rule": "allocate_rwx"})),
        call(
            10,
            "query",
            json!({"path": pe, "query": "os(N)", "raw": {"arch": "arm"}}),
        ),
    ];
    let messages = exchange(&input, Duration::from_secs(60));
    let error = |id: u64| answer(&messages, id)["error"].clone();
    assert_eq!(error(1)["code"], -32602);
    assert_eq!(error(2)["code"], -32022);
    assert_eq!(error(2)["data"]["requested"], "2030-01-01");
    assert!(
        error(2)["data"]["supported"]
            .as_array()
            .unwrap()
            .contains(&json!("2026-07-28"))
    );
    assert_eq!(error(3)["code"], -32602);
    assert_eq!(error(4)["code"], -32602);
    assert_eq!(error(4)["message"], "Unknown tool: disassemble");
    assert_eq!(error(5)["code"], -32601);
    // Failures of tools are results that say so.
    let failure = |id: u64| {
        let result = &answer(&messages, id)["result"];
        assert_eq!(result["isError"], true, "{result}");
        result["content"][0]["text"].as_str().unwrap().to_string()
    };
    assert!(
        failure(6).contains("outside the directories"),
        "{}",
        failure(6)
    );
    assert!(
        failure(7).contains("1 error in the query"),
        "{}",
        failure(7)
    );
    assert_eq!(failure(8), "query is required");
    assert!(failure(9).contains("did you mean starter.host.memory.allocate_rwx?"));
    assert!(failure(10).contains("unknown architecture arm"));

    // Lines that aren't JSON get a parse error without an id.
    let mut output: Vec<u8> = Vec::new();
    serve(
        Cursor::new("not json\n\n"),
        &mut output,
        session(),
        Duration::from_secs(60),
    )
    .unwrap();
    let message: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(message["error"]["code"], -32700);
    assert!(message["id"].is_null());
}

#[test]
fn cancelled_requests_get_no_answer() {
    let obfuscated = file("obfuscated-pe-x86_64.exe");
    let messages = exchange(
        &[
            // The reader sees the cancellation while the analysis runs.
            call(1, "analyze", json!({"path": obfuscated})),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 1, "reason": "test"},
            }),
            request(2, "tools/list", json!({})),
        ],
        Duration::from_secs(60),
    );
    assert_eq!(messages.len(), 1, "{messages:#?}");
    assert_eq!(messages[0]["id"], 2);
}

#[test]
fn long_calls_report_progress() {
    capibara_testdata::require!();
    let obfuscated = file("obfuscated-pe-x86_64.exe");
    let mut analyze = call(1, "analyze", json!({"path": obfuscated}));
    analyze["params"]["_meta"]["progressToken"] = json!("tick");
    let messages = exchange(&[analyze], Duration::from_millis(10));
    let (progress, answers): (Vec<&Value>, Vec<&Value>) = messages
        .iter()
        .partition(|message| message["method"] == "notifications/progress");
    assert_eq!(answers.len(), 1);
    assert!(!progress.is_empty());
    assert_eq!(progress[0]["params"]["progressToken"], "tick");
    assert_eq!(progress[0]["params"]["progress"], 1);
    // Notifications come before the answer, and progress increases.
    assert_eq!(messages.last().unwrap()["id"], 1);
    let values: Vec<u64> = progress
        .iter()
        .map(|message| message["params"]["progress"].as_u64().unwrap())
        .collect();
    assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
}
