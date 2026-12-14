//! Capibara's analysis as Model Context Protocol (MCP) tools.
//!
//! The server reads JSON-RPC messages, one per line, from its input and
//! writes one per line to its output, as the stdio transport of MCP says.
//! It serves both eras of the protocol: clients of revision 2026-07-28 call
//! `server/discover` and send the protocol version in the `_meta` of every
//! request, and older clients open with `initialize`. It offers only tools,
//! which are a thin layer over the `capibara` crate, and it has no
//! language-model code.
//!
//! The server handles one request at a time. A client can cancel a request
//! that is waiting or running; the server then doesn't answer it, though a
//! running analysis still finishes. While a tool runs, the server sends
//! progress notifications to clients that ask for them, so that clients
//! with timeouts know that it is working.

mod tools;

use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};

pub use tools::{Config, Session, definitions};

/// The revisions of the protocol whose requests carry their version.
pub const MODERN_VERSIONS: &[&str] = &["2026-07-28"];

/// The revisions of the protocol that open with `initialize`, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The first legacy revision with structured tool results and output
/// schemas.
const STRUCTURED_SINCE: &str = "2025-06-18";

/// The key of the protocol version in the `_meta` of a request.
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";

/// The key of the client's capabilities in the `_meta` of a request.
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";

/// The key of the server's description in the `_meta` of a result.
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

/// How long clients may cache the server's description and tool list.
const CACHE_MILLISECONDS: u64 = 3_600_000;

/// What the server tells clients about how to use it.
const INSTRUCTIONS: &str = "Capibara finds the capabilities of PE and ELF files for x86 and x86-64, such as process injection or persistence, with rules in a Datalog language, and measures how obfuscated the files are. Its answers are computed, not guessed: each capability comes with the derivation that proves it and, when Capibara could run the code to it, an execution witness. Start with analyze. Ask precise questions with query, whose language fact_schema describes, and see why a rule matched with explain. Capibara caches the facts of each file, so later calls about the same file are fast.";

/// A JSON-RPC error.
struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    fn json(&self) -> Value {
        let mut error = json!({"code": self.code, "message": self.message});
        if let Some(data) = &self.data {
            error["data"] = data.clone();
        }
        error
    }
}

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED_VERSION: i64 = -32022;

/// The protocol that a request follows.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Era {
    /// Revision 2026-07-28 or later: the request carries its version.
    Modern,
    /// An older revision, which `initialize` chose.
    Legacy(String),
}

impl Era {
    /// Returns true if results may have structured content.
    fn structured(&self) -> bool {
        match self {
            Era::Modern => true,
            Era::Legacy(version) => version.as_str() >= STRUCTURED_SINCE,
        }
    }
}

/// Where messages go: the output, shared with progress notifications.
type Output<'a> = Arc<Mutex<Box<dyn Write + Send + 'a>>>;

/// Writes a message as one line.
fn send(output: &Output, message: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_string(message).expect("messages serialize");
    line.push('\n');
    let mut output = output
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    output.write_all(line.as_bytes())?;
    output.flush()
}

/// Returns the key of a request id in the sets of requests.
fn id_key(id: &Value) -> String {
    id.to_string()
}

/// Returns true for ids that the protocol allows: strings and numbers.
fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_number()
}

/// The requests that the reader has passed on and the server hasn't
/// answered yet, and which of them the client cancelled.
#[derive(Default)]
struct Requests {
    pending: HashSet<String>,
    cancelled: HashSet<String>,
}

/// The requests, shared by the reader, the server, and progress
/// notifications.
type Shared = Arc<Mutex<Requests>>;

/// Locks the requests, even if a thread panicked while it held them.
fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, Requests> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Returns an error answer.
fn error_answer(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": RpcError::new(code, message).json()})
}

/// A server for one client.
struct Server<'a> {
    session: Session,
    /// The legacy revision that `initialize` chose, if the client sent it.
    legacy: Option<String>,
    output: Output<'a>,
    requests: Shared,
    progress_interval: Duration,
}

/// Reads messages until the input ends, records the requests among them,
/// and passes them on. Cancellations of pending requests mark them, and
/// the server drops their answers.
fn read_messages(
    mut input: impl BufRead,
    requests: &Shared,
    sender: &mpsc::Sender<Result<Value, String>>,
) -> std::io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let message = match std::str::from_utf8(&line) {
            Err(_) => Err("the message isn't UTF-8".to_string()),
            Ok(text) if text.trim().is_empty() => continue,
            Ok(text) => serde_json::from_str::<Value>(text).map_err(|error| error.to_string()),
        };
        if let Ok(message) = &message {
            if message.get("method") == Some(&json!("notifications/cancelled")) {
                if let Some(id) = message
                    .get("params")
                    .and_then(|params| params.get("requestId"))
                {
                    let key = id_key(id);
                    let mut requests = lock(requests);
                    if requests.pending.contains(&key) {
                        requests.cancelled.insert(key);
                    }
                }
                continue;
            }
            let items = match message {
                Value::Array(items) => items.iter().collect(),
                other => vec![other],
            };
            let mut requests = lock(requests);
            for item in items {
                if item.get("method").is_some()
                    && let Some(id) = item.get("id").filter(|id| valid_id(id))
                {
                    requests.pending.insert(id_key(id));
                }
            }
        }
        if sender.send(message).is_err() {
            return Ok(());
        }
    }
}

/// Serves a client: reads messages from `input` until it ends, and writes
/// answers and notifications to `output`. Progress notifications go out at
/// `progress_interval`. If writing to `output` fails, the client is gone,
/// and the server returns at once, without waiting for more input.
pub fn serve(
    input: impl BufRead + Send + 'static,
    output: impl Write + Send,
    session: Session,
    progress_interval: Duration,
) -> std::io::Result<()> {
    let output: Output = Arc::new(Mutex::new(Box::new(output)));
    let requests: Shared = Arc::default();
    let (sender, receiver) = mpsc::channel::<Result<Value, String>>();
    let mut server = Server {
        session,
        legacy: None,
        output: Arc::clone(&output),
        requests: Arc::clone(&requests),
        progress_interval,
    };
    // Read messages as they come, so that a cancellation can arrive while
    // a tool runs. The reader isn't scoped, so that a failed output doesn't
    // wait for it.
    let reader = std::thread::spawn(move || read_messages(input, &requests, &sender));
    for message in receiver {
        if let Some(answer) = server.handle(message) {
            send(&server.output, &answer)?;
        }
    }
    reader.join().expect("the reader doesn't panic")
}

impl Server<'_> {
    /// Returns true if the client cancelled a request.
    fn is_cancelled(&self, id: &Value) -> bool {
        lock(&self.requests).cancelled.contains(&id_key(id))
    }

    /// Forgets a request that the server answered or dropped, and returns
    /// true if the client cancelled it.
    fn finish(&self, id: &Value) -> bool {
        let key = id_key(id);
        let mut requests = lock(&self.requests);
        requests.pending.remove(&key);
        requests.cancelled.remove(&key)
    }

    /// Handles a message or a batch of them, and returns the answer to
    /// send, if any.
    fn handle(&mut self, message: Result<Value, String>) -> Option<Value> {
        match message {
            Err(error) => Some(error_answer(
                Value::Null,
                PARSE_ERROR,
                format!("Parse error: {error}"),
            )),
            Ok(Value::Array(items)) if items.is_empty() => Some(error_answer(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: the batch is empty",
            )),
            Ok(Value::Array(items)) => {
                let answers: Vec<Value> = items
                    .into_iter()
                    .filter_map(|item| self.handle_one(item))
                    .collect();
                (!answers.is_empty()).then_some(Value::Array(answers))
            }
            Ok(message) => self.handle_one(message),
        }
    }

    /// Handles one message, and returns the answer to send, if any.
    fn handle_one(&mut self, message: Value) -> Option<Value> {
        let Value::Object(object) = &message else {
            return Some(error_answer(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: a message must be an object",
            ));
        };
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            // Responses from the client need no answer: the server sends no
            // requests.
            if object.contains_key("result") || object.contains_key("error") {
                return None;
            }
            let id = object.get("id").filter(|id| valid_id(id)).cloned();
            return Some(error_answer(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "Invalid Request: no method",
            ));
        };
        // Notifications, such as notifications/initialized, need no
        // answer.
        let id = object.get("id")?.clone();
        if !valid_id(&id) {
            return Some(error_answer(
                Value::Null,
                INVALID_REQUEST,
                "Invalid Request: an id must be a string or a number",
            ));
        }
        if object.get("jsonrpc") != Some(&json!("2.0")) {
            self.finish(&id);
            return Some(error_answer(
                id,
                INVALID_REQUEST,
                "Invalid Request: jsonrpc must be 2.0",
            ));
        }
        if self.is_cancelled(&id) {
            self.finish(&id);
            return None;
        }
        let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = self.dispatch(method, &params, &id);
        if self.finish(&id) {
            return None;
        }
        Some(match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error.json()}),
        })
    }

    /// Returns the description of the server.
    fn server_info() -> Value {
        json!({"name": "capibara", "title": "Capibara", "version": env!("CARGO_PKG_VERSION")})
    }

    /// Returns the protocol of a request, or the error to answer with.
    fn era(&self, params: &Value) -> Result<Era, RpcError> {
        let meta = params.get("_meta");
        match meta.and_then(|meta| meta.get(VERSION_KEY)) {
            Some(version) => {
                let version = version.as_str().unwrap_or_default();
                if !MODERN_VERSIONS.contains(&version) {
                    return Err(unsupported(version));
                }
                if !meta
                    .and_then(|meta| meta.get(CAPABILITIES_KEY))
                    .is_some_and(Value::is_object)
                {
                    return Err(RpcError::new(
                        INVALID_PARAMS,
                        format!("Invalid params: _meta must have {CAPABILITIES_KEY}"),
                    ));
                }
                Ok(Era::Modern)
            }
            None => match &self.legacy {
                Some(version) => Ok(Era::Legacy(version.clone())),
                None => Err(RpcError::new(
                    INVALID_PARAMS,
                    format!(
                        "Invalid params: _meta must have {VERSION_KEY}, or the client must send initialize first"
                    ),
                )),
            },
        }
    }

    /// Adds what every result of a modern request has.
    fn complete(era: &Era, mut result: Value) -> Value {
        if *era == Era::Modern {
            result["resultType"] = json!("complete");
            result["_meta"] = json!({SERVER_INFO_KEY: Server::server_info()});
        }
        result
    }

    fn dispatch(&mut self, method: &str, params: &Value, id: &Value) -> Result<Value, RpcError> {
        match method {
            "initialize" => Ok(self.initialize(params)),
            "server/discover" => {
                if let Some(version) = params
                    .get("_meta")
                    .and_then(|meta| meta.get(VERSION_KEY))
                    .and_then(Value::as_str)
                    && !MODERN_VERSIONS.contains(&version)
                {
                    return Err(unsupported(version));
                }
                Ok(json!({
                    "resultType": "complete",
                    "supportedVersions": MODERN_VERSIONS,
                    "capabilities": {"tools": {}},
                    "instructions": INSTRUCTIONS,
                    "ttlMs": CACHE_MILLISECONDS,
                    "cacheScope": "public",
                    "_meta": {SERVER_INFO_KEY: Server::server_info()},
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => {
                let era = self.era(params)?;
                if params.get("cursor").is_some_and(|cursor| !cursor.is_null()) {
                    return Err(RpcError::new(
                        INVALID_PARAMS,
                        "Invalid params: unknown cursor",
                    ));
                }
                let mut result = json!({"tools": definitions(era.structured())});
                if era == Era::Modern {
                    result["ttlMs"] = json!(CACHE_MILLISECONDS);
                    result["cacheScope"] = json!("public");
                }
                Ok(Server::complete(&era, result))
            }
            "tools/call" => {
                let era = self.era(params)?;
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Err(RpcError::new(
                        INVALID_PARAMS,
                        "Invalid params: name is required",
                    ));
                };
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(arguments)) => arguments.clone(),
                    Some(_) => {
                        return Err(RpcError::new(
                            INVALID_PARAMS,
                            "Invalid params: arguments must be an object",
                        ));
                    }
                };
                let token = params
                    .get("_meta")
                    .and_then(|meta| meta.get("progressToken"))
                    .cloned();
                let Some(outcome) = self.call_with_progress(name, &arguments, token, id) else {
                    return Err(RpcError::new(
                        INVALID_PARAMS,
                        format!("Unknown tool: {name}"),
                    ));
                };
                let result = match outcome {
                    Ok(value) => {
                        let text = serde_json::to_string(&value).expect("results serialize");
                        let mut result = json!({
                            "content": [{"type": "text", "text": text}],
                            "isError": false,
                        });
                        if era.structured() {
                            result["structuredContent"] = value;
                        }
                        result
                    }
                    Err(error) => json!({
                        "content": [{"type": "text", "text": error}],
                        "isError": true,
                    }),
                };
                Ok(Server::complete(&era, result))
            }
            _ => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }

    /// Answers `initialize`, which opens a session of a legacy revision.
    fn initialize(&mut self, params: &Value) -> Value {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = LEGACY_VERSIONS
            .iter()
            .find(|known| **known == requested)
            .unwrap_or(&LEGACY_VERSIONS[0]);
        self.legacy = Some((*version).to_string());
        json!({
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": Server::server_info(),
            "instructions": INSTRUCTIONS,
        })
    }

    /// Calls a tool, sending progress notifications while it runs if the
    /// client gave a token. Returns None for unknown tools, and the error
    /// message of a tool that failed.
    fn call_with_progress(
        &mut self,
        name: &str,
        arguments: &Map<String, Value>,
        token: Option<Value>,
        id: &Value,
    ) -> Option<Result<Value, String>> {
        let (done, finished) = mpsc::channel::<()>();
        let (output, requests, interval) = (
            Arc::clone(&self.output),
            Arc::clone(&self.requests),
            self.progress_interval,
        );
        let id = id_key(id);
        let session = &mut self.session;
        std::thread::scope(|scope| {
            if let Some(token) = token {
                scope.spawn(move || {
                    let mut progress = 0u64;
                    while let Err(RecvTimeoutError::Timeout) = finished.recv_timeout(interval) {
                        if lock(&requests).cancelled.contains(&id) {
                            break;
                        }
                        progress += 1;
                        let notification = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": token,
                                "progress": progress,
                                "message": format!("{name} is still running"),
                            },
                        });
                        if send(&output, &notification).is_err() {
                            break;
                        }
                    }
                });
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| session.call(name, arguments)));
            drop(done);
            match outcome {
                Ok(outcome) => outcome.map(|result| result.map_err(|error| format!("{error:#}"))),
                Err(panic) => {
                    let message = panic
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_default();
                    Some(Err(format!("internal error in Capibara: {message}")))
                }
            }
        })
    }
}

/// Returns the error for an unsupported protocol version.
fn unsupported(requested: &str) -> RpcError {
    let mut supported: Vec<&str> = MODERN_VERSIONS.to_vec();
    supported.extend(LEGACY_VERSIONS);
    RpcError {
        code: UNSUPPORTED_VERSION,
        message: "Unsupported protocol version".into(),
        data: Some(json!({"supported": supported, "requested": requested})),
    }
}
