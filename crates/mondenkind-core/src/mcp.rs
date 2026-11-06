//! MCP access: which tools of a relayed MCP server an environment may call.
//!
//! The server itself (where it is, how ProxyBox authenticates to it) is not the policy's
//! business; the policy knows servers by name and decides tool by tool.

use std::collections::BTreeSet;
use std::fmt;

use crate::{IdError, McpServerId};

/// Longest tool name accepted.
pub const MAX_TOOL_LEN: usize = 128;

/// A tool's name as the server lists it: printable, without whitespace, at most
/// [`MAX_TOOL_LEN`] bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Display)]
pub struct ToolName(String);

impl ToolName {
    pub fn new(value: impl Into<String>) -> Result<Self, McpError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_TOOL_LEN
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(McpError::Tool(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which tools: all of them, or the ones listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tools {
    Any,
    Only(BTreeSet<ToolName>),
}

impl Tools {
    pub fn allows(&self, tool: &str) -> bool {
        match self {
            Tools::Any => true,
            Tools::Only(names) => names.iter().any(|name| name.as_str() == tool),
        }
    }

    /// Widens to what `other` allows as well.
    pub fn add(&mut self, other: &Tools) {
        match (&mut *self, other) {
            (Tools::Any, _) => {}
            (_, Tools::Any) => *self = Tools::Any,
            (Tools::Only(mine), Tools::Only(theirs)) => mine.extend(theirs.iter().cloned()),
        }
    }

    /// The names listed, or `None` for any.
    pub fn names(&self) -> Option<Vec<String>> {
        match self {
            Tools::Any => None,
            Tools::Only(names) => Some(names.iter().map(ToString::to_string).collect()),
        }
    }
}

/// Why written parts do not make an MCP access.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum McpError {
    #[error("server: {0}")]
    Server(#[from] IdError),
    #[error("tool name {0:?} must be printable, without whitespace, and at most 128 bytes")]
    Tool(String),
}

/// Access to one relayed MCP server, limited to tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpAccess {
    pub server: McpServerId,
    pub tools: Tools,
}

impl McpAccess {
    /// Every tool of `server`.
    pub fn any(server: McpServerId) -> Self {
        Self {
            server,
            tools: Tools::Any,
        }
    }

    /// From the parts as written: the server's name and the tools, `None` for any.
    pub fn from_parts(server: &str, tools: Option<&[String]>) -> Result<Self, McpError> {
        Ok(Self {
            server: McpServerId::new(server)?,
            tools: match tools {
                None => Tools::Any,
                Some(names) => Tools::Only(
                    names
                        .iter()
                        .map(|name| ToolName::new(name.as_str()))
                        .collect::<Result<_, _>>()?,
                ),
            },
        })
    }

    /// The parts as written: the server's name and the tools, `None` for any.
    pub fn parts(&self) -> (String, Option<Vec<String>>) {
        (self.server.to_string(), self.tools.names())
    }

    pub fn is_unrestricted(&self) -> bool {
        matches!(self.tools, Tools::Any)
    }

    pub fn allows(&self, server: &McpServerId, tool: &str) -> bool {
        self.server == *server && self.tools.allows(tool)
    }
}

impl fmt::Display for McpAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mcp {}", self.server)?;
        if let Some(names) = self.tools.names() {
            write!(f, " {}", names.join(","))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accesses_are_built_from_parts_and_displayed() {
        let any = McpAccess::from_parts("context7", None).unwrap();
        assert!(any.is_unrestricted());
        assert_eq!(any.to_string(), "mcp context7");
        assert_eq!(any.parts(), ("context7".to_owned(), None));
        let server = McpServerId::new("context7").unwrap();
        assert!(any.allows(&server, "anything"));
        assert!(!any.allows(&McpServerId::new("other").unwrap(), "anything"));

        let some = McpAccess::from_parts(
            "context7",
            Some(&[
                "get-library-docs".to_owned(),
                "resolve-library-id".to_owned(),
            ]),
        )
        .unwrap();
        assert!(!some.is_unrestricted());
        assert_eq!(
            some.to_string(),
            "mcp context7 get-library-docs,resolve-library-id"
        );
        assert!(some.allows(&server, "get-library-docs"));
        assert!(!some.allows(&server, "delete-everything"));
        assert_eq!(
            some.parts().1,
            Some(vec![
                "get-library-docs".to_owned(),
                "resolve-library-id".to_owned()
            ])
        );

        assert!(matches!(
            McpAccess::from_parts("Bad Server", None),
            Err(McpError::Server(_))
        ));
        assert!(matches!(
            McpAccess::from_parts("context7", Some(&["has space".to_owned()])),
            Err(McpError::Tool(_))
        ));
        assert!(matches!(
            McpAccess::from_parts("context7", Some(&[String::new()])),
            Err(McpError::Tool(_))
        ));
    }

    #[test]
    fn tools_widen_by_union() {
        let only = |names: &[&str]| {
            Tools::Only(names.iter().map(|n| ToolName::new(*n).unwrap()).collect())
        };
        let mut tools = only(&["a"]);
        tools.add(&only(&["b"]));
        assert_eq!(tools.names(), Some(vec!["a".to_owned(), "b".to_owned()]));
        tools.add(&Tools::Any);
        assert_eq!(tools, Tools::Any);
        let mut any = Tools::Any;
        any.add(&only(&["c"]));
        assert_eq!(any, Tools::Any);
    }
}
