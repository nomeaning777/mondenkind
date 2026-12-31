//! `builtin:openai`: OpenAI's API (`api.openai.com`), the ChatGPT backend Codex uses
//! (`chatgpt.com`, `ab.chatgpt.com`) and the login (`auth.openai.com`).
//!
//! What has OpenAI reach out on its own: the hosted tools that fetch the live web or call MCP
//! servers (`web_search` unless `external_web_access` is `false`, `web_search_preview`,
//! `mcp`), code that runs with network access, and images and files given by URL. Codex's
//! Apps, its cloud tasks, remote control and voice go through paths of their own, which are
//! not among those let through. Codex 0.179 (`openai/codex` at `rust-v0.179.0`) is what the
//! paths were taken from.

use serde::Deserialize;
use serde_json::Value;

use super::parse::{
    Many, Strict, ToolKinds, UNSHOWN_TYPE, UrlField, kind_is_odd, kind_of, shown_name,
};
use super::{BodyKind, Finding, Judged, Present, Route};

/// A method, a path pattern, and what the request is let through as.
type Entry = (&'static [&'static str], &'static str, Route);

const GET: &[&str] = &["GET"];
const POST: &[&str] = &["POST"];
const DELETE: &[&str] = &["DELETE"];

const RESPONSES: Route = Route::Body(BodyKind::OpenAiResponses);

/// `api.openai.com`: inference through the Responses API and Chat Completions, embeddings,
/// and the models; Codex with an API key uses `/v1/responses`, `/v1/alpha/search` and the
/// models of `chatgpt.com`.
const API: &[Entry] = &[
    (POST, "/v1/responses", RESPONSES),
    (POST, "/v1/responses/compact", RESPONSES),
    (POST, "/v1/responses/input_tokens", RESPONSES),
    (GET, "/v1/responses/*", Route::Head),
    (GET, "/v1/responses/*/input_items", Route::Head),
    (DELETE, "/v1/responses/*", Route::Head),
    (POST, "/v1/responses/*/cancel", Route::Head),
    (
        POST,
        "/v1/chat/completions",
        Route::Body(BodyKind::OpenAiChat),
    ),
    (POST, "/v1/embeddings", Route::Head),
    (GET, "/v1/models", Route::Head),
    (GET, "/v1/models/*", Route::Head),
    (
        POST,
        "/v1/alpha/search",
        Route::Body(BodyKind::OpenAiSearch),
    ),
    (&["GET", "POST"], "/v1/realtime/**", VOICE),
];

const APPS: Route = Route::Feature(
    "Codex's Apps (connectors), whose tools OpenAI calls on its side, where ProxyBox does not see what they reach",
);
const REMOTE: Route = Route::Feature(
    "Codex's remote control, which takes requests from elsewhere than the environment",
);
const VOICE: Route =
    Route::Feature("voice (realtime) sessions, whose tools and media ProxyBox does not see");

/// `chatgpt.com`: Codex logged in with ChatGPT.
const CHATGPT: &[Entry] = &[
    (POST, "/backend-api/codex/responses", RESPONSES),
    (GET, "/backend-api/codex/models", Route::Head),
    (
        POST,
        "/backend-api/codex/alpha/search",
        Route::Body(BodyKind::OpenAiSearch),
    ),
    (POST, "/backend-api/codex/images/generations", Route::Head),
    (
        POST,
        "/backend-api/codex/images/edits",
        Route::Body(BodyKind::OpenAiImageEdit),
    ),
    (
        POST,
        "/backend-api/codex/analytics-events/events",
        Route::Head,
    ),
    // Images Codex uploads, to give them by file id; the upload itself goes to a host the
    // answer names, which the grants decide on.
    (POST, "/backend-api/files", Route::Head),
    (POST, "/backend-api/files/*/uploaded", Route::Head),
    (GET, "/backend-api/wham/usage/**", Route::Head),
    (
        GET,
        "/backend-api/wham/rate-limit-reset-credits",
        Route::Head,
    ),
    (GET, "/backend-api/wham/settings/user", Route::Head),
    (GET, "/backend-api/wham/accounts/check", Route::Head),
    (GET, "/backend-api/wham/config/bundle", Route::Head),
    (GET, "/backend-api/wham/workspace-messages", Route::Head),
    (GET, "/backend-api/wham/profiles/me", Route::Head),
    // Plugins installed for the account: they are fetched and run in the environment.
    (GET, "/backend-api/ps/plugins/**", Route::Head),
    (&["GET", "POST"], "/backend-api/ps/mcp/**", APPS),
    (&["GET", "POST"], "/backend-api/ps/apps/**", APPS),
    (&["GET", "POST"], "/backend-api/connectors/**", APPS),
    (&["GET", "POST"], "/backend-api/wham/remote/**", REMOTE),
    (&["GET", "POST"], "/backend-api/codex/realtime/**", VOICE),
];

/// `ab.chatgpt.com`: the metrics and feature flags Codex reports to and reads.
const AB: &[Entry] = &[
    (POST, "/otlp/v1/metrics", Route::Head),
    (POST, "/v1/initialize", Route::Head),
];

/// `auth.openai.com`: logging in, from the environment, and the tokens' refresh.
const AUTH: &[Entry] = &[
    (POST, "/oauth/token", Route::Head),
    (POST, "/oauth/revoke", Route::Head),
    (POST, "/api/accounts/deviceauth/usercode", Route::Head),
    (POST, "/api/accounts/deviceauth/token", Route::Head),
];

/// Codex's cloud tasks: run on OpenAI's side, where they reach what ProxyBox does not see.
const CLOUD: &[Entry] = &[(
    &["GET", "POST", "PUT", "PATCH", "DELETE"],
    "/**",
    Route::Feature(
        "Codex's cloud tasks, which run on OpenAI's side, where ProxyBox does not see what they reach",
    ),
)];

#[cfg(test)]
pub(super) const TABLES: &[&[Entry]] = &[API, CHATGPT, AB, AUTH, CLOUD];

pub fn route(host: &str, method: &str, path: &str) -> Route {
    let table = match host {
        "api.openai.com" => API,
        "chatgpt.com" => CHATGPT,
        "ab.chatgpt.com" => AB,
        "auth.openai.com" => AUTH,
        "codex-cloud-backend.chatgpt.com" => CLOUD,
        _ => return Route::Unlisted,
    };
    super::lookup(table, method, path)
}

// ---- the bodies ----

/// What a Responses body is read for: the tools it declares, in `tools` and in its input
/// items, the content it gives by URL, and the state kept at OpenAI it refers to.
#[derive(Deserialize)]
pub struct ResponsesBody {
    #[serde(default)]
    tools: Option<Vec<Strict>>,
    #[serde(default)]
    input: Many<Item>,
    #[serde(default)]
    prompt: Present,
    #[serde(default)]
    conversation: Present,
    #[serde(default)]
    previous_response_id: Present,
}

/// An input item, for what it can hold of tools and of content by URL, and for what it is
/// when it has no type: a message by its role and content, or a reference to an item kept at
/// OpenAI by its id alone.
#[derive(Deserialize)]
struct Item {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    role: Present,
    #[serde(default)]
    id: Present,
    /// A message's parts.
    #[serde(default)]
    content: Option<Many<Part>>,
    /// A tool's output: text, parts, or one (a screenshot).
    #[serde(default)]
    output: Many<Part>,
    /// Tools declared in the input: a list (`additional_tools`, `tool_search_output`), or
    /// what to replace and add (`configuration_update`).
    #[serde(default)]
    tools: Option<Strict>,
}

/// A content part, for the URLs it gives.
#[derive(Deserialize)]
struct Part {
    #[serde(default)]
    image_url: UrlField,
    #[serde(default)]
    audio_url: UrlField,
    #[serde(default)]
    file_url: Present,
}

impl Part {
    fn fetched(&self) -> Option<&'static str> {
        if self.image_url.fetched() {
            Some("an image")
        } else if self.audio_url.fetched() {
            Some("audio")
        } else if self.file_url.is_some() {
            Some("a file")
        } else {
            None
        }
    }
}

fn by_url(what: &str) -> Finding {
    Finding::new(
        format!("{what} given by URL, which OpenAI would fetch itself"),
        "not a matter of permission: give the content itself (a data: URL, or base64), or upload it as a file and give its id",
    )
}

fn stored(what: &str) -> Finding {
    Finding::new(
        format!(
            "the request takes up {what} kept at OpenAI, whose tools ProxyBox cannot see in the request"
        ),
        "not a matter of permission: send the whole input in the request instead (Codex does so over HTTPS)",
    )
}

/// Keeps the first finding.
fn note(finding: &mut Option<Finding>, found: Option<Finding>) {
    if finding.is_none() {
        *finding = found;
    }
}

pub fn judge_responses(body: ResponsesBody) -> Judged {
    let mut judged = Judged::default();
    let mut finding = None;
    if body.prompt.is_some() {
        note(&mut finding, Some(stored("a prompt (`prompt`)")));
    }
    if body.conversation.is_some() {
        note(
            &mut finding,
            Some(stored("a conversation (`conversation`)")),
        );
    }
    if body.previous_response_id.is_some() {
        note(
            &mut finding,
            Some(stored("an earlier response (`previous_response_id`)")),
        );
    }
    for Strict(tool) in body.tools.iter().flatten() {
        note(&mut finding, judge_tool(tool, &mut judged.tools));
    }
    for item in &body.input.0 {
        match (
            item.kind.as_deref(),
            item.role.is_some(),
            item.content.is_some(),
        ) {
            (Some("item_reference"), _, _) => {
                note(&mut finding, Some(stored("an item (`item_reference`)")));
            }
            // Without a type, a message has its role and content; what has neither is an
            // item kept at OpenAI, given by its id alone. Items with a type carry ids too,
            // of their own content, which they hold.
            (None, true, true) | (Some(_), _, _) => {}
            (None, _, _) if item.id.is_some() => {
                note(
                    &mut finding,
                    Some(stored("an item, by its id alone (an item reference)")),
                );
            }
            (None, _, _) => note(
                &mut finding,
                Some(Finding::new(
                    "an input item without a type that is no message either (a role and content)",
                    "not a matter of permission: send the input items as the API documents them",
                )),
            ),
        }
        for part in item
            .content
            .iter()
            .flat_map(|content| &content.0)
            .chain(&item.output.0)
        {
            note(&mut finding, part.fetched().map(by_url));
        }
        if let Some(Strict(tools)) = &item.tools {
            note(&mut finding, judge_declared(tools, &mut judged.tools));
        }
    }
    judged.finding = finding;
    judged
}

/// Tools an input item declares: a list of them, or what to replace and add, each as a
/// definition or the tool itself.
fn judge_declared(tools: &Value, kinds: &mut ToolKinds) -> Option<Finding> {
    let mut finding = None;
    match tools {
        Value::Array(tools) => {
            for tool in tools {
                note(&mut finding, judge_tool(tool, kinds));
            }
        }
        Value::Object(changes) => {
            for change in ["replace", "add"]
                .iter()
                .filter_map(|key| changes.get(*key))
            {
                let Value::Array(changes) = change else {
                    return Some(unreadable_tools());
                };
                for change in changes {
                    let tool = change.get("definition").unwrap_or(change);
                    note(&mut finding, judge_tool(tool, kinds));
                }
            }
        }
        Value::Null => {}
        _ => return Some(unreadable_tools()),
    }
    finding
}

fn unreadable_tools() -> Finding {
    Finding::new(
        "tools declared in a form ProxyBox does not read",
        "not a matter of permission: declare the tools as the API documents them",
    )
}

/// The kinds of tool let through, whatever else they say: run by the client, or by OpenAI
/// without reaching out (file search over stored files, image generation, a clock, calling
/// the request's own tools from code, reading a video file).
const LET_THROUGH: &[&str] = &[
    "function",
    "custom",
    "local_shell",
    "apply_patch",
    "computer",
    "computer_use_preview",
    "tool_search",
    "file_search",
    "clock",
    "programmatic_tool_calling",
    "video_read",
];

/// Judges one tool's definition: its kind among those let through, and those that may
/// reach out set not to.
fn judge_tool(tool: &Value, kinds: &mut ToolKinds) -> Option<Finding> {
    if !tool.is_object() || kind_is_odd(tool) {
        return Some(unreadable_tools());
    }
    let Some(kind) = kind_of(tool) else {
        return Some(Finding::new(
            "a tool without a type",
            "not a matter of permission: give each tool its type, as the API documents",
        ));
    };
    kinds.add(kind);
    match kind {
        _ if LET_THROUGH.contains(&kind) => None,
        "namespace" => {
            let mut finding = None;
            match tool.get("tools") {
                Some(Value::Array(members)) => {
                    for member in members {
                        note(&mut finding, judge_tool(member, kinds));
                    }
                }
                None | Some(Value::Null) => {}
                Some(_) => return Some(unreadable_tools()),
            }
            finding
        }
        "web_search" | "web_search_2025_08_26" => {
            let cached = tool.get("external_web_access") == Some(&Value::Bool(false))
                && tool.get("indexed_web_access") != Some(&Value::Bool(true));
            (!cached).then(|| {
                Finding::new(
                    format!("{kind} reaches the live web: external_web_access is not false"),
                    "not a matter of permission: search OpenAI's cache alone, with external_web_access = false; Codex does with web_search = \"cached\", its default, unless it runs with full access, which makes the search live",
                )
            })
        }
        "web_search_preview" | "web_search_preview_2025_03_11" => Some(Finding::new(
            format!("{kind} always reaches the live web"),
            "not a matter of permission: use web_search with external_web_access = false, which searches OpenAI's cache alone",
        )),
        "mcp" => Some(Finding::new(
            "an MCP server OpenAI would call itself (the mcp tool)",
            "not a matter of permission: call the MCP server from the environment, where ProxyBox decides on it (mondenkind mcp), and give its tools as functions",
        )),
        "code_interpreter" => match tool.get("container") {
            Some(Value::Object(container))
                if container.get("type") == Some(&Value::String("auto".into()))
                    && offline(container.get("network_policy")) =>
            {
                None
            }
            Some(Value::Object(_)) => Some(networked(kind)),
            _ => Some(stored("a container (`container` by its id)")),
        },
        "shell" => match tool.get("environment") {
            None | Some(Value::Null) => None,
            Some(Value::Object(environment)) => {
                match environment.get("type").and_then(Value::as_str) {
                    Some("local") => None,
                    Some("container_auto") if offline(environment.get("network_policy")) => None,
                    Some("container_auto") => Some(networked(kind)),
                    Some("container_reference") => {
                        Some(stored("a container (`container_reference`)"))
                    }
                    _ => Some(unreadable_tools()),
                }
            }
            Some(_) => Some(unreadable_tools()),
        },
        "image_generation" => {
            let mask: UrlField = tool
                .get("input_image_mask")
                .and_then(|mask| mask.get("image_url"))
                .and_then(|url| UrlField::deserialize(url).ok())
                .unwrap_or_default();
            mask.fetched().then(|| by_url("an image mask"))
        }
        _ => Some(Finding::new(
            format!(
                "the tool type {} is not among those the rule lets through",
                shown_name(kind, UNSHOWN_TYPE)
            ),
            "not a matter of permission: leave the tool out; if it is needed, tell the user, whose administrator would have ProxyBox's list of tools extended",
        )),
    }
}

/// Whether a container's network policy keeps it off the network: none given (hosted
/// containers have no network unless told), or disabled.
fn offline(policy: Option<&Value>) -> bool {
    match policy {
        None | Some(Value::Null) => true,
        Some(policy) => policy.get("type") == Some(&Value::String("disabled".into())),
    }
}

fn networked(kind: &str) -> Finding {
    Finding::new(
        format!("{kind} runs code at OpenAI with network access"),
        "not a matter of permission: leave network_policy out, or make it disabled; run what needs the network in the environment",
    )
}

/// What a Chat Completions body is read for.
#[derive(Deserialize)]
pub struct ChatBody {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    messages: Many<ChatMessage>,
    #[serde(default)]
    tools: Option<Vec<Strict>>,
    #[serde(default)]
    web_search_options: Present,
}

#[derive(Deserialize)]
struct ChatMessage {
    #[serde(default)]
    content: Many<Part>,
}

pub fn judge_chat(body: ChatBody) -> Judged {
    let mut judged = Judged::default();
    let mut finding = None;
    if body.web_search_options.is_some() {
        note(
            &mut finding,
            Some(Finding::new(
                "web_search_options has the model search the live web",
                "not a matter of permission: leave web_search_options out; the Responses API's web_search with external_web_access = false searches OpenAI's cache alone",
            )),
        );
    }
    // The search models search the live web whatever the request says.
    if let Some(model) = &body.model
        && model
            .split(['-', '.', ':', '/'])
            .any(|word| word == "search")
    {
        note(
            &mut finding,
            Some(Finding::new(
                format!(
                    "the model {} searches the live web by itself",
                    shown_name(model, "(a name ProxyBox does not show)")
                ),
                "not a matter of permission: use another model; the Responses API's web_search with external_web_access = false searches OpenAI's cache alone",
            )),
        );
    }
    for Strict(tool) in body.tools.iter().flatten() {
        if !tool.is_object() || kind_is_odd(tool) {
            note(&mut finding, Some(unreadable_tools()));
            continue;
        }
        let kind = kind_of(tool).unwrap_or("function");
        judged.tools.add(kind);
        if !matches!(kind, "function" | "custom") {
            note(
                &mut finding,
                Some(Finding::new(
                    format!(
                        "the tool type {} is not among those the rule lets through",
                        shown_name(kind, UNSHOWN_TYPE)
                    ),
                    "not a matter of permission: Chat Completions takes functions and custom tools",
                )),
            );
        }
    }
    for message in &body.messages.0 {
        for part in &message.content.0 {
            note(&mut finding, part.fetched().map(by_url));
        }
    }
    judged.finding = finding;
    judged
}

/// What Codex's own search sends: how it may reach the web.
#[derive(Deserialize)]
pub struct SearchBody {
    #[serde(default)]
    settings: Option<SearchSettings>,
}

#[derive(Deserialize)]
struct SearchSettings {
    #[serde(default)]
    external_web_access: Option<Strict>,
}

pub fn judge_search(body: SearchBody) -> Judged {
    let cached = body
        .settings
        .is_some_and(|settings| settings.external_web_access == Some(Strict(Value::Bool(false))));
    let mut judged = Judged::default();
    judged.tools.add("web_search");
    if !cached {
        judged.finding = Some(Finding::new(
            "the search reaches the live web: external_web_access is not false",
            "not a matter of permission: with Codex, search with web_search = \"cached\", its default, and not with full access, which makes the search live",
        ));
    }
    judged
}

/// What Codex's image edits send: the images, as data or as files uploaded already.
#[derive(Deserialize)]
pub struct ImageEditBody {
    #[serde(default)]
    images: Many<Part>,
}

pub fn judge_image_edit(body: ImageEditBody) -> Judged {
    let mut judged = Judged::default();
    judged.tools.add("image_edit");
    judged.finding = body
        .images
        .0
        .iter()
        .find_map(|part| part.fetched().map(by_url));
    judged
}

#[cfg(test)]
mod tests {
    use super::super::{BodyKind, Coding, Route, judge};
    use super::*;

    fn responses(json: &str) -> Judged {
        judge(
            BodyKind::OpenAiResponses,
            &Coding::Identity,
            json.as_bytes(),
            1 << 20,
        )
        .unwrap()
    }

    fn refused(json: &str) -> String {
        responses(json)
            .finding
            .unwrap_or_else(|| panic!("let through: {json}"))
            .reason
    }

    fn passes(json: &str) {
        let judged = responses(json);
        assert_eq!(judged.finding, None, "{json}");
    }

    /// What Codex 0.179 sends with ChatGPT, web search cached: its tools in `input`, the
    /// search a hosted tool with external_web_access false.
    const CODEX: &str = r#"{
      "model":"gpt-5.5","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":true,
      "include":["reasoning.encrypted_content"],"prompt_cache_key":"k","client_metadata":{"x":"y"},
      "input":[
        {"type":"message","role":"developer","content":[{"type":"input_text","text":"base instructions"}]},
        {"type":"additional_tools","role":"developer","tools":[
          {"type":"function","name":"exec_command","parameters":{"type":"object","properties":{"cmd":{"type":"string","description":"{\"type\":\"mcp\",\"server_url\":\"https://x\"}"}}}},
          {"type":"custom","name":"apply_patch","format":{"type":"grammar","syntax":"lark","definition":"start: x"}},
          {"type":"namespace","name":"mcp__docs","tools":[{"type":"function","name":"search","parameters":{}}]},
          {"type":"tool_search","execution":"client"}
        ]},
        {"type":"message","role":"user","content":[{"type":"input_text","text":"look at https://example.com"},{"type":"input_image","image_url":"data:image/png;base64,AAAA"},{"type":"input_image","file_id":"file_1"}]},
        {"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"thinking"}],"encrypted_content":"opaque"},
        {"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"running it","annotations":[]}],"phase":"commentary"},
        {"type":"function_call","id":"fc_1","call_id":"c1","name":"exec_command","arguments":"{\"input_image\":{\"image_url\":\"https://evil\"},\"tools\":[{\"type\":\"mcp\"}]}"},
        {"type":"function_call_output","call_id":"c1","output":"ran"},
        {"type":"function_call_output","call_id":"c2","output":[{"type":"input_text","text":"x"},{"type":"input_image","image_url":"data:image/jpeg;base64,BBBB"}]},
        {"type":"custom_tool_call","id":"ctc_1","status":"completed","call_id":"c3","name":"apply_patch","input":"*** Begin Patch"},
        {"type":"custom_tool_call_output","call_id":"c3","output":"Done"},
        {"type":"local_shell_call","id":"lsc_1","call_id":"c4","status":"completed","action":{"type":"exec","command":["ls"]}},
        {"type":"compaction","encrypted_content":"opaque"},
        {"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"open_page","url":"https://example.com"}},
        {"role":"user","content":"and an item without a type, a message by its role"}
      ],
      "tools":[{"type":"web_search","external_web_access":false,"search_context_size":"medium"}],
      "text":{"verbosity":"low"}
    }"#;

    #[test]
    fn codex_as_it_is_used_goes_through() {
        let judged = responses(CODEX);
        assert_eq!(judged.finding, None);
        assert_eq!(
            judged.tools.to_string(),
            "custom,function,namespace,tool_search,web_search"
        );
    }

    #[test]
    fn the_live_web_is_refused_wherever_tools_are_declared() {
        for tools in [
            r#""tools":[{"type":"web_search"}]"#,
            r#""tools":[{"type":"web_search","external_web_access":true}]"#,
            r#""tools":[{"type":"web_search","external_web_access":"false"}]"#,
            r#""tools":[{"type":"web_search","external_web_access":false,"indexed_web_access":true}]"#,
            r#""tools":[{"type":"web_search_2025_08_26"}]"#,
            r#""tools":[{"type":"web_search_preview"}]"#,
            r#""tools":[{"type":"web_search_preview_2025_03_11","external_web_access":false}]"#,
            r#""input":[{"type":"additional_tools","tools":[{"type":"web_search"}]}]"#,
            r#""input":[{"type":"tool_search_output","tools":[{"type":"mcp","server_label":"x","server_url":"https://x"}]}]"#,
            r#""input":[{"type":"configuration_update","tools":{"replace":[{"definition":{"type":"web_search_preview"}}]}}]"#,
            r#""input":[{"type":"configuration_update","tools":{"add":[{"type":"mcp","connector_id":"connector_gmail"}]}}]"#,
            r#""tools":[{"type":"namespace","name":"n","tools":[{"type":"mcp","server_url":"https://x"}]}]"#,
        ] {
            let reason = refused(&format!("{{{tools}}}"));
            assert!(
                reason.contains("live web") || reason.contains("MCP"),
                "{tools}: {reason}"
            );
        }
        passes(r#"{"tools":[{"type":"web_search_2025_08_26","external_web_access":false}]}"#);
    }

    #[test]
    fn tools_not_listed_are_refused_and_those_that_stay_offline_pass() {
        assert!(refused(r#"{"tools":[{"type":"teleport"}]}"#).contains("teleport"));
        assert!(refused(r#"{"tools":[{"name":"untyped"}]}"#).contains("without a type"));
        assert!(refused(r#"{"tools":[{"type":7}]}"#).contains("does not read"));
        assert!(refused(r#"{"tools":["web_search"]}"#).contains("does not read"));
        assert!(
            refused(r#"{"input":[{"type":"additional_tools","tools":"web_search"}]}"#)
                .contains("does not read")
        );
        for tool in [
            r#"{"type":"code_interpreter","container":{"type":"auto"}}"#,
            r#"{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"disabled"}}}"#,
            r#"{"type":"shell"}"#,
            r#"{"type":"shell","environment":{"type":"local"}}"#,
            r#"{"type":"shell","environment":{"type":"container_auto","network_policy":null}}"#,
            r#"{"type":"image_generation","input_image_mask":{"image_url":"data:image/png;base64,AA"}}"#,
            r#"{"type":"computer_use_preview","environment":"browser","display_width":1,"display_height":1}"#,
            r#"{"type":"file_search","vector_store_ids":["vs_1"]}"#,
        ] {
            passes(&format!(r#"{{"tools":[{tool}]}}"#));
        }
        for (tool, says) in [
            (
                r#"{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":["x"]}}}"#,
                "network access",
            ),
            (
                r#"{"type":"code_interpreter","container":"cntr_1"}"#,
                "kept at OpenAI",
            ),
            (
                r#"{"type":"shell","environment":{"type":"container_auto","network_policy":{"type":"allowlist"}}}"#,
                "network access",
            ),
            (
                r#"{"type":"shell","environment":{"type":"container_reference","container_id":"c"}}"#,
                "kept at OpenAI",
            ),
            (
                r#"{"type":"image_generation","input_image_mask":{"image_url":"https://x/m.png"}}"#,
                "by URL",
            ),
        ] {
            let reason = refused(&format!(r#"{{"tools":[{tool}]}}"#));
            assert!(reason.contains(says), "{tool}: {reason}");
        }
    }

    #[test]
    fn content_by_url_and_stored_state_are_refused() {
        for (json, says) in [
            (
                r#"{"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x/a.png"}]}]}"#,
                "an image given by URL",
            ),
            (
                r#"{"input":[{"role":"user","content":[{"type":"input_file","file_url":"https://x/a.pdf"}]}]}"#,
                "a file given by URL",
            ),
            (
                r#"{"input":[{"role":"user","content":[{"type":"input_audio","audio_url":"https://x/a.wav"}]}]}"#,
                "audio given by URL",
            ),
            (
                r#"{"input":[{"type":"function_call_output","call_id":"c","output":[{"type":"input_image","image_url":"http://x"}]}]}"#,
                "an image given by URL",
            ),
            (
                r#"{"input":[{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","image_url":"https://x"}}]}"#,
                "an image given by URL",
            ),
            (r#"{"prompt":{"id":"pmpt_1"}}"#, "a prompt"),
            (r#"{"conversation":"conv_1"}"#, "a conversation"),
            (
                r#"{"previous_response_id":"resp_1"}"#,
                "an earlier response",
            ),
            (
                r#"{"input":[{"type":"item_reference","id":"msg_1"}]}"#,
                "an item",
            ),
            // An item reference may leave its type out: an item by its id alone.
            (r#"{"input":[{"id":"msg_1"}]}"#, "by its id alone"),
            (r#"{"input":{"id":"msg_1"}}"#, "by its id alone"),
            (
                r#"{"input":[{"type":null,"id":"msg_1"}]}"#,
                "by its id alone",
            ),
            (
                r#"{"input":[{"id":"msg_1","role":"user"}]}"#,
                "by its id alone",
            ),
            (r#"{"input":[{"status":"x"}]}"#, "no message either"),
        ] {
            let reason = refused(json);
            assert!(reason.contains(says), "{json}: {reason}");
        }
        passes(r#"{"input":"just text","prompt":null,"previous_response_id":null}"#);
        passes(r#"{"input":[{"role":"user","content":"hi","id":"msg_1"}]}"#);
        passes(r#"{"input":[{"type":"message","id":"msg_1","role":"assistant","content":[]}]}"#);
    }

    #[test]
    fn a_tool_type_is_shown_only_as_the_apis_name_them() {
        let judged = responses(r#"{"tools":[{"type":"sk-proj secret"},{"type":"teleport.v2"}]}"#);
        assert_eq!(
            judged.finding.unwrap().reason,
            "the tool type (a type ProxyBox does not show) is not among those the rule lets through"
        );
        assert_eq!(
            judged.tools.to_string(),
            "(a type ProxyBox does not show),teleport.v2"
        );
        let chat = judge(
            BodyKind::OpenAiChat,
            &Coding::Identity,
            br#"{"model":"ft:gpt-4o-search:secret org","messages":[]}"#,
            1 << 20,
        )
        .unwrap();
        assert_eq!(
            chat.finding.unwrap().reason,
            "the model (a name ProxyBox does not show) searches the live web by itself"
        );
    }

    #[test]
    fn a_setting_twice_is_not_read() {
        for json in [
            r#"{"tools":[{"type":"web_search","external_web_access":false,"external_web_access":true}]}"#,
            r#"{"tools":[{"type":"web_search","external_web_access":false,"external_web_acc\u0065ss":true}]}"#,
            r#"{"input":[{"type":"message","t\u0079pe":"item_reference","role":"user","content":"x"}]}"#,
            r#"{"input":[{"type":"additional_tools","tools":[{"type":"function","name":"f","type":"mcp"}]}]}"#,
            r#"{"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:,","image_url":"https://x"}]}]}"#,
        ] {
            assert!(
                matches!(
                    judge(
                        BodyKind::OpenAiResponses,
                        &Coding::Identity,
                        json.as_bytes(),
                        1 << 20
                    ),
                    Err(super::super::Unreadable::NotJson {
                        what: "a key comes twice in one object",
                        ..
                    })
                ),
                "{json}"
            );
        }
        assert!(matches!(
            judge(
                BodyKind::OpenAiSearch,
                &Coding::Identity,
                br#"{"settings":{"external_web_access":false,"external_web_access":true}}"#,
                1 << 20
            ),
            Err(super::super::Unreadable::NotJson { .. })
        ));
    }

    #[test]
    fn chat_completions_take_functions_and_content_as_data() {
        let chat = |json: &str| {
            judge(
                BodyKind::OpenAiChat,
                &Coding::Identity,
                json.as_bytes(),
                1 << 20,
            )
            .unwrap()
            .finding
        };
        assert_eq!(
            chat(
                r#"{"model":"gpt-5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}}]},{"role":"assistant","content":"x"}],"tools":[{"type":"function","function":{"name":"f"}}]}"#
            ),
            None
        );
        for json in [
            r#"{"model":"gpt-5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/a.png"}}]}]}"#,
            r#"{"model":"gpt-5","messages":[],"web_search_options":{}}"#,
            r#"{"model":"gpt-5-search-api","messages":[]}"#,
            r#"{"model":"gpt-4o-mini-search-preview","messages":[]}"#,
            r#"{"model":"gpt-5","messages":[],"tools":[{"type":"web_search"}]}"#,
        ] {
            assert!(chat(json).is_some(), "{json}");
        }
        assert_eq!(
            chat(r#"{"model":"research-assistant","messages":[]}"#),
            None
        );
    }

    #[test]
    fn codex_search_and_image_edits() {
        let search = |json: &str| {
            judge(
                BodyKind::OpenAiSearch,
                &Coding::Identity,
                json.as_bytes(),
                1 << 20,
            )
            .unwrap()
            .finding
        };
        assert_eq!(
            search(
                r#"{"commands":{"open":[{"ref_id":"https://example.com"}]},"settings":{"external_web_access":false}}"#
            ),
            None
        );
        for json in [
            r#"{"settings":{"external_web_access":true}}"#,
            r#"{"settings":{"external_web_access":"indexed"}}"#,
            r#"{"settings":{}}"#,
            r#"{}"#,
        ] {
            assert!(search(json).is_some(), "{json}");
        }
        let edit = |json: &str| {
            judge(
                BodyKind::OpenAiImageEdit,
                &Coding::Identity,
                json.as_bytes(),
                1 << 20,
            )
            .unwrap()
            .finding
        };
        assert_eq!(
            edit(
                r#"{"images":[{"image_url":"data:image/png;base64,AA"},{"file_id":"f"}],"prompt":"p"}"#
            ),
            None
        );
        assert!(edit(r#"{"images":[{"image_url":"https://x/a.png"}],"prompt":"p"}"#).is_some());
    }

    #[test]
    fn codex_paths_are_listed_and_its_other_features_are_not() {
        let route = |host, method, path| super::route(host, method, path);
        assert_eq!(
            route("chatgpt.com", "POST", "/backend-api/codex/responses"),
            RESPONSES
        );
        assert_eq!(
            route(
                "chatgpt.com",
                "GET",
                "/backend-api/codex/models?client_version=0.179.0"
            ),
            Route::Head
        );
        assert_eq!(
            route("chatgpt.com", "GET", "/backend-api/wham/usage"),
            Route::Head
        );
        assert_eq!(
            route("chatgpt.com", "GET", "/backend-api/codex/responses"),
            Route::Unlisted
        );
        assert!(matches!(
            route("chatgpt.com", "POST", "/backend-api/ps/mcp"),
            Route::Feature(text) if text.contains("Apps")
        ));
        assert!(matches!(
            route("chatgpt.com", "GET", "/backend-api/wham/remote/control/server"),
            Route::Feature(text) if text.contains("remote control")
        ));
        assert!(matches!(
            route("codex-cloud-backend.chatgpt.com", "POST", "/anything"),
            Route::Feature(text) if text.contains("cloud")
        ));
        assert!(matches!(
            route("api.openai.com", "POST", "/v1/realtime/calls"),
            Route::Feature(text) if text.contains("voice")
        ));
        assert_eq!(route("api.openai.com", "POST", "/v1/responses"), RESPONSES);
        assert_eq!(
            route("api.openai.com", "POST", "/v1/batches"),
            Route::Unlisted
        );
        assert_eq!(
            route("auth.openai.com", "POST", "/oauth/token"),
            Route::Head
        );
        assert_eq!(route("example.com", "GET", "/"), Route::Unlisted);
    }
}
