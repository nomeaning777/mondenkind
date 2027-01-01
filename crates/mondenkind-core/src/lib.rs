//! Mondenkind Core
//!
//! Domain model and policy evaluation shared by every component of mondenkind.
//! This crate performs no IO.

mod cloudsql;
mod domain;
mod environment;
mod environment_access;
mod grant;
mod http;
mod id;
mod jwt;
mod mcp;
mod permission;
mod permission_set;
mod policy;
mod principal;
mod redirect;
mod request;
mod request_rule;
mod secret;
mod ssh;
mod tcp;
mod warpgate;

pub use cloudsql::{CLOUDSQL_SERVER_PORT, CloudSqlInstance, CloudSqlInstanceError};
pub use domain::{
    DomainError, DomainMatcher, DomainMatcherError, DomainName, DomainRegex, MAX_DOMAIN_LEN,
    MAX_LABEL_LEN, REGEX_PREFIX, SUFFIX_PREFIX,
};
pub use environment::IsolatedEnvironment;
pub use environment_access::{EnvironmentAccess, EnvironmentAccessError};
pub use grant::{Grant, Provenance};
pub use http::{
    HttpAccess, HttpAccessError, HttpError, HttpMethod, Methods, PathPattern, Paths,
    has_dot_segment, percent_decoded,
};
pub use id::{
    BUILTIN_PREFIX, EgressName, EnvironmentId, GcpRole, GroupId, IdError, MAX_ID_LEN, McpServerId,
    PermissionSetId, RequestId, RequestRuleName, SecretName, TEMPORARY_SECRET_PREFIX, UserId,
};
pub use jwt::{
    ClaimValue, Claims, JwtAccess, JwtAudience, JwtError, MAX_AUDIENCE_LEN, MAX_CLAIM_NAME_LEN,
    RESERVED_CLAIMS, merge_claims,
};
pub use mcp::{MAX_TOOL_LEN, McpAccess, McpError, ToolName, Tools};
pub use permission::Permission;
pub use permission_set::{EnvValue, PermissionSet};
pub use policy::{
    AccessMode, Attachment, DEFAULT_TEMPORARY_SECRET_MAX_DURATION, Decision, DenyReason,
    EnvironmentDecision, EnvironmentDenied, Injected, JwtDenied, JwtIdentity, JwtInjected,
    OutOfForce, Policy, PolicyError, ReachedEnvironment, RequestLimits, SecretLookupError,
    TemporarySecretProblem,
};
pub use principal::{Principal, PrincipalError};
pub use redirect::{LoopbackError, LoopbackRedirect};
pub use request::{DeclaredSecret, PermissionRequest, RequestError, RequestState, RequestedItem};
pub use request_rule::{
    DEFAULT_MAX_BODY, Inspector, MAX_MAX_BODY, MIN_MAX_BODY, RequestRule, RequestRuleError,
    RuleMode,
};
pub use secret::{
    Asked, FormatError, InjectWhen, Injection, InjectionError, InjectionParts,
    MAX_PLACEHOLDER_NAME_LEN, Narrowness, PLACEHOLDER, Scope, SecretParameter, SecretRef,
    SecretRefError, display_scope,
};
pub use ssh::{
    HOST_KEY_ALGORITHMS, HostKey, SshTarget, SshTargetError, SshTargetParts, UserPattern,
};
pub use tcp::{Ports, TcpAccess, TcpError, TcpHost, on_a_private_network};
pub use warpgate::{BastionAddress, MAX_WARPGATE_ROLE_LEN, WarpgateRole, WarpgateRoleError};
