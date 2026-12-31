//! `builtin:anthropic`: the Claude API (`api.anthropic.com`), as Claude Code and the SDKs use
//! it, and the console's token endpoint (`platform.claude.com`).
//!
//! What has Anthropic reach out on its own: the web fetch tool, MCP servers it calls itself
//! (`mcp_servers`, the `mcp_toolset` tool), and images and documents given by URL. Web
//! search stays: it cannot be held to a cache, which `docs/request-rules.md` says. Claude
//! Code's Remote Control and cloud sessions go through paths of their own, which are not
//! among those let through. Claude Code 2.1.354 is what the paths were taken from.

use serde::Deserialize;
use serde_json::Value;

use super::parse::{Many, Strict, ToolKinds, UNSHOWN_TYPE, kind_is_odd, kind_of, shown_name};
use super::{BodyKind, Finding, Judged, Route};

type Entry = (&'static [&'static str], &'static str, Route);

const GET: &[&str] = &["GET"];
const POST: &[&str] = &["POST"];
const ANY: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];
/// Where the method is not known from Claude Code, only that the path is read or written.
const READ_WRITE: &[&str] = &["GET", "POST", "PATCH"];

const MESSAGES: Route = Route::Body(BodyKind::AnthropicMessages);

const REMOTE: Route = Route::Feature(
    "Claude Code's Remote Control and cloud sessions, which run on Anthropic's side, where ProxyBox does not see what they reach",
);

/// `api.anthropic.com`: inference, and what Claude Code asks for around it (its settings,
/// flags, usage, telemetry, the sign-in's profile, the registry of MCP servers it lists).
const API: &[Entry] = &[
    (POST, "/v1/messages", MESSAGES),
    (POST, "/v1/messages/count_tokens", MESSAGES),
    (GET, "/v1/models", Route::Head),
    (GET, "/v1/models/*", Route::Head),
    (GET, "/v1/oauth/hello", Route::Head),
    // The connectors of the account, listed: they are reached at mcp-proxy.anthropic.com,
    // which the grants decide on.
    (GET, "/v1/mcp_servers", Route::Head),
    (GET, "/api/claude_cli/bootstrap", Route::Head),
    (GET, "/api/claude_code/policy_limits", Route::Head),
    (GET, "/api/claude_code/settings", Route::Head),
    (READ_WRITE, "/api/eval-authed/*", Route::Head),
    (READ_WRITE, "/api/eval/*", Route::Head),
    (POST, "/api/event_logging/batch", Route::Head),
    (POST, "/api/event_logging/v2/batch", Route::Head),
    (
        GET,
        "/api/claude_code/organizations/metrics_enabled",
        Route::Head,
    ),
    (POST, "/api/claude_code/metrics", Route::Head),
    (GET, "/api/oauth/usage", Route::Head),
    (GET, "/api/oauth/profile", Route::Head),
    (GET, "/api/claude_cli_profile", Route::Head),
    (GET, "/api/oauth/claude_cli/roles", Route::Head),
    (POST, "/api/oauth/claude_cli/create_api_key", Route::Head),
    (READ_WRITE, "/api/claude_code_grove", Route::Head),
    (READ_WRITE, "/api/oauth/account/settings", Route::Head),
    (
        READ_WRITE,
        "/api/oauth/account/grove_notice_viewed",
        Route::Head,
    ),
    (GET, "/api/claude_code_penguin_mode", Route::Head),
    (
        GET,
        "/api/organization/claude_code_first_token_date",
        Route::Head,
    ),
    // Whether a domain may be fetched, asked before Claude Code's WebFetch fetches it from
    // the environment.
    (GET, "/api/web/domain_info", Route::Head),
    (POST, "/api/claude_cli_feedback", Route::Head),
    (GET, "/api/directory/**", Route::Head),
    (ANY, "/v1/environments/**", REMOTE),
    (ANY, "/v1/sessions/**", REMOTE),
    (ANY, "/v1/code/**", REMOTE),
    (ANY, "/v1/session_ingress/**", REMOTE),
    (ANY, "/v2/session_ingress/**", REMOTE),
    (ANY, "/api/oauth/file_upload", REMOTE),
    (ANY, "/api/oauth/files/**", REMOTE),
    (
        ANY,
        "/api/ws/**",
        Route::Feature("voice, whose sessions ProxyBox does not see"),
    ),
];

/// `platform.claude.com`: the sign-in's tokens, refreshed.
const PLATFORM: &[Entry] = &[(POST, "/v1/oauth/token", Route::Head)];

#[cfg(test)]
pub(super) const TABLES: &[&[Entry]] = &[API, PLATFORM];

pub fn route(host: &str, method: &str, path: &str) -> Route {
    let table = match host {
        "api.anthropic.com" => API,
        "platform.claude.com" => PLATFORM,
        _ => return Route::Unlisted,
    };
    super::lookup(table, method, path)
}

// ---- the body ----

/// What a Messages body is read for: the tools it declares, in `tools` and in the messages,
/// the MCP servers it names, the content it gives by URL, and the state kept at Anthropic it
/// takes up (a thread, a container).
#[derive(Deserialize)]
pub struct MessagesBody {
    #[serde(default)]
    tools: Option<Vec<Strict>>,
    #[serde(default)]
    mcp_servers: Option<Vec<serde::de::IgnoredAny>>,
    #[serde(default)]
    system: Many<Block>,
    #[serde(default)]
    messages: Many<Message>,
    #[serde(default)]
    thread: Option<Strict>,
    /// The container code runs in: one kept at Anthropic, by its id (alone, or with skills),
    /// or a new one, with the skills it is to have.
    #[serde(default)]
    container: Option<Strict>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    content: Many<Block>,
}

/// A content block, for what it can hold: content by URL (an image's or a document's
/// source), more blocks (a tool's result, a document made of them), tools added during the
/// conversation. A tool call's input is the model's, and not read.
#[derive(Deserialize)]
struct Block {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    /// An image's or a document's; a search result's is its URL as text, for citations,
    /// which nothing fetches, and is skipped.
    #[serde(default)]
    source: Many<Source>,
    #[serde(default)]
    content: Many<Block>,
    /// What a `tool_addition` adds.
    #[serde(default)]
    tool: Option<Strict>,
    /// What a `compaction` adds and removes.
    #[serde(default)]
    tool_changes: Many<ToolChange>,
}

#[derive(Deserialize)]
struct Source {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    content: Many<Block>,
}

#[derive(Deserialize)]
struct ToolChange {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    tool: Option<Strict>,
}

/// Keeps the first finding.
fn note(finding: &mut Option<Finding>, found: Option<Finding>) {
    if finding.is_none() {
        *finding = found;
    }
}

pub fn judge_messages(body: MessagesBody) -> Judged {
    let mut judged = Judged::default();
    let mut finding = None;
    if body
        .mcp_servers
        .as_ref()
        .is_some_and(|servers| !servers.is_empty())
    {
        note(
            &mut finding,
            Some(Finding::new(
                "MCP servers Anthropic would call itself (mcp_servers)",
                "not a matter of permission: call the MCP server from the environment, where ProxyBox decides on it (mondenkind mcp), and give its tools as tools of the request",
            )),
        );
    }
    if let Some(Strict(thread)) = &body.thread
        && thread.get("type").and_then(Value::as_str) != Some("create")
        && !thread.is_null()
    {
        note(
            &mut finding,
            Some(Finding::new(
                "the request continues a thread kept at Anthropic, whose tools ProxyBox cannot see in the request",
                "not a matter of permission: send the whole conversation, with its tools, in each request",
            )),
        );
    }
    if let Some(Strict(container)) = &body.container {
        note(&mut finding, judge_container(container));
    }
    for Strict(tool) in body.tools.iter().flatten() {
        note(&mut finding, judge_tool(tool, &mut judged.tools));
    }
    for block in &body.system.0 {
        note(&mut finding, judge_block(block, &mut judged.tools));
    }
    for message in &body.messages.0 {
        for block in &message.content.0 {
            note(&mut finding, judge_block(block, &mut judged.tools));
        }
    }
    judged.finding = finding;
    judged
}

/// A container kept at Anthropic is one the request does not show: what it was made with
/// and what it holds. A new one, with the skills it is given, is the request's own.
fn judge_container(container: &Value) -> Option<Finding> {
    let kept = match container {
        Value::Null => false,
        Value::String(_) => true,
        Value::Object(container) => container.get("id").is_some_and(|id| !id.is_null()),
        _ => {
            return Some(Finding::new(
                "a container in a form ProxyBox does not read",
                "not a matter of permission: give the container as the API documents it",
            ));
        }
    };
    kept.then(|| {
        Finding::new(
            "the request takes up a container kept at Anthropic (`container` by its id), which ProxyBox cannot see into from the request",
            "not a matter of permission: leave the container's id out, for a new container each time (its skills may stay)",
        )
    })
}

fn judge_block(block: &Block, kinds: &mut ToolKinds) -> Option<Finding> {
    let mut finding = None;
    for source in &block.source.0 {
        if source.kind.as_deref() == Some("url") {
            let what = match block.kind.as_deref() {
                Some("document") => "a document",
                _ => "an image",
            };
            note(
                &mut finding,
                Some(Finding::new(
                    format!("{what} given by URL, which Anthropic would fetch itself"),
                    "not a matter of permission: give the content itself (base64), or upload it as a file and give its id",
                )),
            );
        }
        for inner in &source.content.0 {
            note(&mut finding, judge_block(inner, kinds));
        }
    }
    for inner in &block.content.0 {
        note(&mut finding, judge_block(inner, kinds));
    }
    if block.kind.as_deref() == Some("tool_addition") {
        note(
            &mut finding,
            judge_addition(block.tool.as_ref().map(|Strict(tool)| tool), kinds),
        );
    }
    for change in &block.tool_changes.0 {
        if change.kind.as_deref() == Some("tool_addition") {
            note(
                &mut finding,
                judge_addition(change.tool.as_ref().map(|Strict(tool)| tool), kinds),
            );
        }
    }
    finding
}

/// A tool added during the conversation: by its definition, judged as any tool; by a
/// reference to one the request declares, nothing to judge.
fn judge_addition(tool: Option<&Value>, kinds: &mut ToolKinds) -> Option<Finding> {
    let tool = tool?;
    match tool.get("type").and_then(Value::as_str) {
        Some("tool_definition") => match tool.get("definition") {
            Some(definition) => judge_tool(definition, kinds),
            None => Some(unreadable_tools()),
        },
        Some("tool_reference" | "mcp_tool_reference" | "mcp_toolset_reference") => None,
        _ => Some(unreadable_tools()),
    }
}

fn unreadable_tools() -> Finding {
    Finding::new(
        "tools declared in a form ProxyBox does not read",
        "not a matter of permission: declare the tools as the API documents them",
    )
}

/// The kinds of tool let through: run by the client (the shell, the editor, the computer and
/// the browser, memory, waiting), run by Anthropic without reaching out (code execution,
/// whose network is off; searching the request's own tools; asking another model), and web
/// search.
const LET_THROUGH: &[&str] = &[
    "custom",
    "bash_20241022",
    "bash_20250124",
    "text_editor_20241022",
    "text_editor_20250124",
    "text_editor_20250429",
    "text_editor_20250728",
    "computer_20241022",
    "computer_20250124",
    "computer_20251124",
    "computer_toolset_20260801",
    "browser_toolset_20260801",
    "memory_20250818",
    "wait_20261101",
    "code_execution_20250522",
    "code_execution_20250825",
    "code_execution_20260120",
    "code_execution_20260521",
    "tool_search_tool_regex",
    "tool_search_tool_bm25",
    "tool_search_tool_regex_20251119",
    "tool_search_tool_bm25_20251119",
    "advisor_20260301",
    "web_search_20250305",
    "web_search_20260209",
    "web_search_20260318",
];

fn judge_tool(tool: &Value, kinds: &mut ToolKinds) -> Option<Finding> {
    if !tool.is_object() || kind_is_odd(tool) {
        return Some(unreadable_tools());
    }
    // A tool of the user's own has no type, or `custom`.
    let kind = kind_of(tool).unwrap_or("custom");
    kinds.add(kind);
    if LET_THROUGH.contains(&kind) {
        return None;
    }
    let shown = shown_name(kind, UNSHOWN_TYPE);
    Some(if kind.starts_with("web_fetch_") {
        Finding::new(
            format!("{shown} has Anthropic fetch pages itself"),
            "not a matter of permission: fetch pages from the environment, where ProxyBox decides on them (Claude Code's WebFetch does), or leave the tool out",
        )
    } else if kind == "mcp_toolset" {
        Finding::new(
            "an MCP server Anthropic would call itself (mcp_toolset)",
            "not a matter of permission: call the MCP server from the environment, where ProxyBox decides on it (mondenkind mcp), and give its tools as tools of the request",
        )
    } else {
        Finding::new(
            format!("the tool type {shown} is not among those the rule lets through"),
            "not a matter of permission: leave the tool out; if it is needed, tell the user, whose administrator would have ProxyBox's list of tools extended",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::{BodyKind, Coding, Route, judge};

    fn messages(json: &str) -> super::Judged {
        judge(
            BodyKind::AnthropicMessages,
            &Coding::Identity,
            json.as_bytes(),
            1 << 20,
        )
        .unwrap()
    }

    fn refused(json: &str) -> String {
        messages(json)
            .finding
            .unwrap_or_else(|| panic!("let through: {json}"))
            .reason
    }

    /// What Claude Code 2.1 sends: tools of its own, web search, and a conversation whose
    /// tool calls and results mention what would be refused elsewhere.
    const CLAUDE_CODE: &str = r#"{
      "model":"claude-opus-5-5","max_tokens":32000,"stream":true,
      "system":[{"type":"text","text":"You are Claude Code","cache_control":{"type":"ephemeral"}}],
      "tools":[
        {"name":"Bash","description":"run","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}},
        {"name":"WebFetch","description":"fetch","input_schema":{"type":"object"},"defer_loading":true},
        {"type":"custom","name":"Read","input_schema":{"type":"object"}},
        {"type":"web_search_20250305","name":"web_search","max_uses":8}
      ],
      "messages":[
        {"role":"user","content":"read https://example.com"},
        {"role":"assistant","content":[
          {"type":"text","text":"ok"},
          {"type":"tool_use","id":"t1","name":"WebFetch","input":{"url":"https://example.com","source":{"type":"url","url":"https://x"},"tools":[{"type":"web_fetch_20250910"}]}}
        ]},
        {"role":"user","content":[
          {"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"page"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]},
          {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBER"}},
          {"type":"image","source":{"type":"file","file_id":"file_1"}}
        ]},
        {"role":"assistant","content":[
          {"type":"server_tool_use","id":"s1","name":"web_search","input":{"query":"q"}},
          {"type":"web_search_tool_result","tool_use_id":"s1","content":[{"type":"web_search_result","url":"https://example.com","title":"t","encrypted_content":"e"}]}
        ]}
      ],
      "context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]},
      "thinking":{"type":"adaptive"},"metadata":{"user_id":"u"}
    }"#;

    #[test]
    fn claude_code_as_it_is_used_goes_through() {
        let judged = messages(CLAUDE_CODE);
        assert_eq!(judged.finding, None);
        assert_eq!(judged.tools.to_string(), "custom,web_search_20250305");
    }

    #[test]
    fn fetching_on_anthropic_side_is_refused() {
        for (json, says) in [
            (
                r#"{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#,
                "fetch pages",
            ),
            (
                r#"{"tools":[{"type":"web_fetch_20270101","name":"web_fetch"}]}"#,
                "fetch pages",
            ),
            (
                r#"{"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]}"#,
                "mcp_toolset",
            ),
            (
                r#"{"mcp_servers":[{"type":"url","url":"https://x","name":"x"}]}"#,
                "mcp_servers",
            ),
            (
                r#"{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}"#,
                "an image given by URL",
            ),
            (
                r#"{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}"#,
                "a document given by URL",
            ),
            (
                r#"{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"image","source":{"type":"url","url":"https://x"}}]}]}]}"#,
                "an image given by URL",
            ),
            (
                r#"{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"image","source":{"type":"url","url":"https://x"}}]}}]}]}"#,
                "an image given by URL",
            ),
            (
                r#"{"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"web_fetch_20260309","name":"f"}}}]}]}"#,
                "fetch pages",
            ),
            (
                r#"{"messages":[{"role":"assistant","content":[{"type":"compaction","encrypted_content":"e","tool_changes":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"mcp_toolset"}}}]}]}]}"#,
                "mcp_toolset",
            ),
            (
                r#"{"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"something_new"}}]}]}"#,
                "does not read",
            ),
            (
                r#"{"thread":{"type":"continue","previous_message_id":"msg_1"}}"#,
                "thread",
            ),
            (r#"{"tools":[{"type":"teleport_20990101"}]}"#, "teleport"),
            (r#"{"tools":["web_fetch"]}"#, "does not read"),
            (
                r#"{"tools":[{"type":"web_fetch_ sk-secret"}]}"#,
                "(a type ProxyBox does not show) has Anthropic fetch pages itself",
            ),
            (
                r#"{"tools":[{"type":"code_execution_20250825","name":"c"}],"container":"container_011"}"#,
                "a container kept at Anthropic",
            ),
            (
                r#"{"container":{"id":"container_011","skills":[{"type":"anthropic","skill_id":"pptx"}]}}"#,
                "a container kept at Anthropic",
            ),
            (r#"{"container":7}"#, "does not read"),
        ] {
            let reason = refused(json);
            assert!(reason.contains(says), "{json}: {reason}");
        }
    }

    #[test]
    fn what_stays_on_anthropic_side_without_reaching_out_goes_through() {
        for json in [
            r#"{"tools":[{"type":"code_execution_20250825","name":"code_execution"}],"container":{"skills":[{"type":"anthropic","skill_id":"pptx"}]}}"#,
            r#"{"container":null}"#,
            r#"{"container":{"id":null,"skills":[]}}"#,
            r#"{"tools":[{"type":"tool_search_tool_regex_20251119","name":"s"},{"type":"memory_20250818","name":"memory"}]}"#,
            r#"{"mcp_servers":[],"thread":{"type":"create"}}"#,
            r#"{"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"tool_reference","tool_name":"Bash"}}]}]}"#,
            r#"{"messages":[{"role":"user","content":[{"type":"search_result","source":"https://example.com","title":"t","content":[{"type":"text","text":"x"}]}]}]}"#,
        ] {
            assert_eq!(messages(json).finding, None, "{json}");
        }
    }

    #[test]
    fn claude_code_paths_are_listed_and_remote_sessions_are_not() {
        let route = super::route;
        assert_eq!(
            route("api.anthropic.com", "POST", "/v1/messages"),
            super::MESSAGES
        );
        assert_eq!(
            route("api.anthropic.com", "POST", "/v1/messages/count_tokens"),
            super::MESSAGES
        );
        assert_eq!(
            route("api.anthropic.com", "GET", "/api/oauth/usage"),
            Route::Head
        );
        assert_eq!(
            route("api.anthropic.com", "POST", "/v1/messages/batches"),
            Route::Unlisted
        );
        assert!(matches!(
            route("api.anthropic.com", "POST", "/v1/sessions"),
            Route::Feature(text) if text.contains("Remote Control")
        ));
        assert!(matches!(
            route("api.anthropic.com", "GET", "/v1/environments/bridge/x"),
            Route::Feature(_)
        ));
        assert_eq!(
            route("platform.claude.com", "POST", "/v1/oauth/token"),
            Route::Head
        );
        assert_eq!(route("claude.ai", "GET", "/"), Route::Unlisted);
    }
}
