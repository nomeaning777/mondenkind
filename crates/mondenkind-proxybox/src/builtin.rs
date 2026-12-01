//! The permission sets ProxyBox brings itself, from `sets/builtin.toml` at the repository's
//! root, compiled in: toolchains, package registries, GitHub. Definitions name them with the
//! prefix `builtin:` wherever they name a set (`includes = ["builtin:rust"]`,
//! `requestable_permission_sets = ["builtin:go"]`), and only the ones named are taken in.
//! They follow ProxyBox's version: a new image brings what upstream changed, at the next
//! application of the definitions.
//!
//! A built-in set may take parameters, `parameters = { host = "domain", token = { secret =
//! "github-enterprise" } }`, written `${host}` in its strings and keys; a set of the
//! definitions passes them as `includes = [{ set = "builtin:github-enterprise", with = { host
//! = "ghe.example.com" } }]`. A secret parameter has a default name; a domain parameter has
//! none and takes a plain host name only, never a pattern.
//!
//! What differs from one ProxyBox to another stays in the definitions: built-in sets have no
//! GCP roles or audiences. They may name secrets, which are then the owner's of that name, as
//! for any set. MCP servers that are the same everywhere, Google's Workspace servers for one,
//! are declared in the same file (`[mcp_servers]`), and are the only ones its sets grant.
//! Definitions whose sets name one, built-in or their own (to allow fewer of its tools), take
//! it in, under a name no definitions file may declare.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use mondenkind_core::BUILTIN_PREFIX;
use serde::Deserialize;

use crate::definitions::{DefinitionsError, McpServerConfig, PermissionSetConfig};

/// The built-in sets, as written.
pub const SOURCE: &str = include_str!("../../../sets/builtin.toml");

/// What a built-in set may not have: what only one ProxyBox's definitions can say.
const LOCAL_ONLY: [&str; 4] = ["gcp", "gcp_hosts", "jwt", "cloudsql"];

/// A parameter of a built-in set.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Parameter {
    /// `"domain"`: a host name, given by whoever includes the set.
    Kind(String),
    /// A secret's name, with the one used when none is given.
    Secret { secret: String },
}

/// The built-in sets by name (without the prefix), as TOML tables.
fn sets() -> &'static BTreeMap<String, toml::Table> {
    static SETS: OnceLock<BTreeMap<String, toml::Table>> = OnceLock::new();
    SETS.get_or_init(|| {
        let file: toml::Table = toml::from_str(SOURCE).expect("sets/builtin.toml is TOML");
        file.get("permission_sets")
            .and_then(toml::Value::as_table)
            .expect("sets/builtin.toml has [permission_sets]")
            .iter()
            .map(|(name, set)| {
                let set = set
                    .as_table()
                    .expect("each built-in set is a table")
                    .clone();
                (name.clone(), set)
            })
            .collect()
    })
}

/// The MCP servers the built-in sets grant, by name, as written.
pub fn mcp_servers() -> &'static BTreeMap<String, McpServerConfig> {
    static SERVERS: OnceLock<BTreeMap<String, McpServerConfig>> = OnceLock::new();
    SERVERS.get_or_init(|| {
        let file: toml::Table = toml::from_str(SOURCE).expect("sets/builtin.toml is TOML");
        match file.get("mcp_servers") {
            Some(servers) => servers
                .clone()
                .try_into()
                .expect("sets/builtin.toml's [mcp_servers] are MCP servers"),
            None => BTreeMap::new(),
        }
    })
}

/// The names of the built-in sets, with the prefix.
pub fn names() -> Vec<String> {
    sets()
        .keys()
        .map(|name| format!("{BUILTIN_PREFIX}{name}"))
        .collect()
}

/// The set `name` (with the prefix) with `with` for its parameters, as a set of the
/// definitions would be written.
pub fn instantiate(
    name: &str,
    with: &BTreeMap<String, String>,
) -> Result<PermissionSetConfig, DefinitionsError> {
    let bare = name.strip_prefix(BUILTIN_PREFIX).unwrap_or(name);
    let mut set = sets()
        .get(bare)
        .cloned()
        .ok_or_else(|| DefinitionsError::BuiltinUnknown {
            name: name.to_owned(),
        })?;
    let parameter_error = |parameter: &str, reason: String| DefinitionsError::BuiltinParameter {
        set: name.to_owned(),
        parameter: parameter.to_owned(),
        reason,
    };
    let parameters: BTreeMap<String, Parameter> = match set.remove("parameters") {
        Some(value) => value.try_into().map_err(|e: toml::de::Error| {
            DefinitionsError::BuiltinSource(format!("{name}: {e}"))
        })?,
        None => BTreeMap::new(),
    };
    if let Some(unknown) = with.keys().find(|key| !parameters.contains_key(*key)) {
        return Err(parameter_error(
            unknown,
            "the set takes no such parameter".to_owned(),
        ));
    }
    let mut bindings = BTreeMap::new();
    for (parameter, kind) in &parameters {
        let value = match (with.get(parameter), kind) {
            (Some(value), Parameter::Kind(kind)) if kind == "domain" => {
                if !plain_host(value) {
                    return Err(parameter_error(
                        parameter,
                        format!("{value:?} is not a plain host name (no patterns)"),
                    ));
                }
                value.clone()
            }
            (None, Parameter::Kind(kind)) if kind == "domain" => {
                return Err(parameter_error(
                    parameter,
                    format!(
                        "has no default; include the set with it: includes = [{{ set = \"{name}\", with = {{ {parameter} = \"...\" }} }}]"
                    ),
                ));
            }
            (given, Parameter::Secret { secret }) => {
                let value = given.unwrap_or(secret);
                mondenkind_core::SecretName::new(value.as_str())
                    .map_err(|e| parameter_error(parameter, format!("{value:?}: {e}")))?;
                value.clone()
            }
            (_, Parameter::Kind(kind)) => {
                return Err(DefinitionsError::BuiltinSource(format!(
                    "{name}: parameter {parameter} is of kind {kind:?}; only \"domain\" and secrets are"
                )));
            }
        };
        bindings.insert(parameter.clone(), value);
    }
    let mut value = toml::Value::Table(set);
    substitute(&mut value, &bindings);
    if let Some(left) = leftover(&value) {
        return Err(DefinitionsError::BuiltinSource(format!(
            "{name}: {left:?} names a parameter the set does not declare"
        )));
    }
    let toml::Value::Table(set) = value else {
        unreachable!("a table stays a table")
    };
    if let Some(field) = LOCAL_ONLY.iter().find(|field| set.contains_key(**field)) {
        return Err(DefinitionsError::BuiltinSource(format!(
            "{name}: has {field}, which only the definitions may say"
        )));
    }
    // An MCP server a built-in set grants is one of the file's own.
    for rule in set
        .get("mcp")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let server = rule.get("server").and_then(toml::Value::as_str);
        if !server.is_some_and(|server| mcp_servers().contains_key(server)) {
            return Err(DefinitionsError::BuiltinSource(format!(
                "{name}: mcp names server {server:?}, which sets/builtin.toml does not declare"
            )));
        }
    }
    toml::Value::Table(set)
        .try_into()
        .map_err(|e: toml::de::Error| DefinitionsError::BuiltinSource(format!("{name}: {e}")))
}

/// A host name and nothing more: lower-case labels of letters, digits and `-`, dot-separated.
fn plain_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Puts the parameters' values for `${name}` in every string and key.
fn substitute(value: &mut toml::Value, bindings: &BTreeMap<String, String>) {
    let replace = |text: &str| {
        bindings
            .iter()
            .fold(text.to_owned(), |text, (name, value)| {
                text.replace(&format!("${{{name}}}"), value)
            })
    };
    match value {
        toml::Value::String(text) => *text = replace(text),
        toml::Value::Array(items) => {
            for item in items {
                substitute(item, bindings);
            }
        }
        toml::Value::Table(table) => {
            let entries = std::mem::take(table);
            for (key, mut item) in entries {
                substitute(&mut item, bindings);
                table.insert(replace(&key), item);
            }
        }
        _ => {}
    }
}

/// A string or key still naming a parameter, after the substitution.
fn leftover(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(text) if text.contains("${") => Some(text.clone()),
        toml::Value::Array(items) => items.iter().find_map(leftover),
        toml::Value::Table(table) => table.iter().find_map(|(key, item)| {
            if key.contains("${") {
                Some(key.clone())
            } else {
                leftover(item)
            }
        }),
        _ => None,
    }
}
