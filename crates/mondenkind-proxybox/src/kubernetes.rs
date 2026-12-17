//! Environments from a Kubernetes cluster: the `kubernetes` subcommand.
//!
//! The definitions file names everything but the environments that come and go with the
//! cluster's workloads: permission sets, users and groups (each with the Kubernetes namespaces
//! whose workloads are theirs), secrets, MCP servers, and any environment that stands still.
//! This module adds an environment for every VirtualMachineInstance labelled
//! `mondenkind/environment` in a claimed namespace, owned by the principal its annotation
//! names among those claiming the namespace (or the one principal claiming it), with the
//! additional groups it names likewise and the sets it chooses among the owner's selectable
//! ones, at the addresses the VMI reports, with a tailnet node when the VMI asks for one
//! (with the tags it names among those `[tailscale] environment_extra_tags` allows),
//! the ports it says it opens to other environments and the egress it goes out through, and
//! applies the result over the admin API. Then it follows the
//! cluster through its watches: a change is applied within `SETTLE` of it, however many follow,
//! and ProxyBox is not asked again for definitions it already has; the whole picture is taken
//! afresh every `resync` and whenever the file changes. Where the file is mounted from a
//! ConfigMap (`definitions_config_map`), the definitions are read from the ConfigMap through
//! the cluster's API instead, and a change there is followed within a moment as well: the
//! kubelet refreshes the mounted file only up to a minute or so later.
//!
//! The file is the operator's. A workload chooses among the principals the operator opened
//! its namespace to, and nobody else; those are one user and groups, never two users, since
//! Kubernetes does not say who made a workload. Claiming a namespace is trusting whoever may
//! make workloads there. A workload whose environment cannot be added (its name
//! is the file's or another workload's, its owner or groups are not among those, or the
//! definitions would not validate with it) is left out and reported, and the rest are applied
//! all the same.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use futures_util::stream::select_all;
use futures_util::{Stream, StreamExt};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::Client;
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use kube::runtime::watcher::{self, Event, watch_object};
use kube::runtime::{WatchStreamExt, watcher as watch};
use mondenkind_core::{GroupId, PermissionSetId, Principal};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::admin::{AdminApi, AdminError, put_definitions};
use crate::config::{ConfigMapRef, KubernetesConfig};
use crate::definitions::{DefinitionsError, DefinitionsFile};
use crate::duration::{DurationError, span_to_duration};
use crate::tailnet::{EnvironmentTags, NodeTagError};

/// The label that makes a workload an environment; its value is the environment's name.
pub const ENVIRONMENT_LABEL: &str = "mondenkind/environment";
/// The annotation naming the environment's owner, `user:<name>` or `group:<name>`, among the
/// principals claiming the namespace; may be left out when one principal claims it.
pub const OWNER_ANNOTATION: &str = "mondenkind/owner";
/// The annotation listing the environment's additional groups, comma separated, each a
/// group claiming the namespace, with or without `group:` in front.
pub const ADDITIONAL_GROUPS_ANNOTATION: &str = "mondenkind/additional-groups";
/// The annotation naming the environment's tailnet node; the environment's name otherwise.
pub const HOSTNAME_ANNOTATION: &str = "mondenkind/hostname";
/// The annotation listing the node's forwards: `port` or `port:port` (node, workload), comma
/// separated, such as `22, 2222:8080`.
pub const FORWARD_ANNOTATION: &str = "mondenkind/forward";
/// The annotation choosing sets for the environment alone, comma separated, among its owner's
/// `selectable_permission_sets`; any other is left out with a warning.
pub const PERMISSION_SETS_ANNOTATION: &str = "mondenkind/permission-sets";
/// The annotation listing the ports the environment opens to other environments: `port` or
/// `port:port` (of its name, in the workload), comma separated, such as `9900, 80:8080`. Who
/// reaches them is for the others' permission sets to say (`environments`).
pub const SERVE_ANNOTATION: &str = "mondenkind/serve";
/// The annotation naming the egress the environment goes out through (`egress` in the
/// definitions): a set of the owner's must give it, or the environment's connections to the
/// internet fail.
pub const EGRESS_ANNOTATION: &str = "mondenkind/egress";
/// The annotation listing Tailscale tags for the environment's tailnet node besides the one
/// every environment's node carries, comma separated, with or without `tag:` in front, such
/// as `team-a, tag:db-reader`; it asks for a node by itself. Whoever makes workloads names
/// them, so only tags listed in `[tailscale] environment_extra_tags` are taken; any other is
/// left out with a warning.
pub const TAILNET_TAGS_ANNOTATION: &str = "mondenkind/tailnet-tags";

/// How long changes are left to settle before the definitions are applied, counted from the
/// first of them: those that follow within it are applied with it, and none holds it up (a VM
/// starting reports one change after another).
const SETTLE: Duration = Duration::from_millis(500);
/// How often the definitions file is looked at for changes.
const FILE_POLL: Duration = Duration::from_secs(2);
/// How long to wait for ProxyBox when it does not answer yet, or fails (an HTTP 5xx).
const RETRY: Duration = Duration::from_secs(2);

/// A workload that is an environment: what its object says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    pub namespace: String,
    pub name: String,
    /// The environment's name, the label's value.
    pub environment: String,
    /// The addresses it is reached at; never empty.
    pub addresses: Vec<IpAddr>,
    /// The tailnet node's name, when the workload names one.
    pub hostname: Option<String>,
    /// Ports on the node and the ports in the workload they lead to.
    pub forwards: Vec<(u16, u16)>,
    /// Ports the workload opens to other environments, under its name, and the ports in the
    /// workload they lead to.
    pub serve: Vec<(u16, u16)>,
    /// The owner the workload names, if it names one.
    pub owner: Option<Principal>,
    /// The additional groups the workload names.
    pub additional_groups: Vec<GroupId>,
    /// The sets the workload chooses, as it names them; checked against its owner's
    /// selectable ones when compiled.
    pub permission_sets: Vec<String>,
    /// The egress the workload goes out through, when it names one.
    pub egress: Option<mondenkind_core::EgressName>,
    /// The tags the workload names for its node, each with `tag:` in front, once each;
    /// checked against `[tailscale] environment_extra_tags` when compiled.
    pub tailnet_tags: Vec<String>,
}

impl fmt::Display for Workload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WorkloadError {
    #[error("no {ENVIRONMENT_LABEL} label")]
    Unlabelled,
    #[error("no address yet")]
    NoAddress,
    #[error("annotation {FORWARD_ANNOTATION}: {0:?} is not `port` or `port:port`, both non-zero")]
    Forward(String),
    #[error("annotation {FORWARD_ANNOTATION}: port {0} is forwarded twice")]
    DuplicateForward(u16),
    #[error("annotation {SERVE_ANNOTATION}: {0:?} is not `port` or `port:port`, both non-zero")]
    Serve(String),
    #[error("annotation {SERVE_ANNOTATION}: port {0} is served twice")]
    DuplicateServe(u16),
    #[error("status.interfaces: {0:?} is not an address")]
    Address(String),
    #[error("annotation {OWNER_ANNOTATION}: {0:?}: {1}")]
    Owner(String, String),
    #[error("annotation {ADDITIONAL_GROUPS_ANNOTATION}: {0:?}: {1}")]
    Group(String, String),
    #[error("annotation {EGRESS_ANNOTATION}: {0:?}: {1}")]
    Egress(String, String),
}

impl Workload {
    /// Reads a VirtualMachineInstance.
    pub fn from_vmi(object: &DynamicObject) -> Result<Self, WorkloadError> {
        let metadata = &object.metadata;
        let environment = metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(ENVIRONMENT_LABEL))
            .cloned()
            .ok_or(WorkloadError::Unlabelled)?;
        let annotation = |key: &str| {
            metadata
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get(key))
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let forwards = match annotation(FORWARD_ANNOTATION) {
            Some(text) => parse_ports(
                &text,
                WorkloadError::Forward,
                WorkloadError::DuplicateForward,
            )?,
            None => Vec::new(),
        };
        let serve = match annotation(SERVE_ANNOTATION) {
            Some(text) => parse_ports(&text, WorkloadError::Serve, WorkloadError::DuplicateServe)?,
            None => Vec::new(),
        };
        let owner = match annotation(OWNER_ANNOTATION) {
            Some(text) => Some(
                text.parse::<Principal>()
                    .map_err(|e| WorkloadError::Owner(text.clone(), e.to_string()))?,
            ),
            None => None,
        };
        let mut additional_groups = Vec::new();
        if let Some(text) = annotation(ADDITIONAL_GROUPS_ANNOTATION) {
            for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                let name = entry.strip_prefix("group:").unwrap_or(entry);
                let group = GroupId::new(name)
                    .map_err(|e| WorkloadError::Group(entry.to_owned(), e.to_string()))?;
                if !additional_groups.contains(&group) {
                    additional_groups.push(group);
                }
            }
        }
        let mut permission_sets: Vec<String> = Vec::new();
        if let Some(text) = annotation(PERMISSION_SETS_ANNOTATION) {
            for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                if !permission_sets.iter().any(|set| set == entry) {
                    permission_sets.push(entry.to_owned());
                }
            }
        }
        let mut tailnet_tags: Vec<String> = Vec::new();
        if let Some(text) = annotation(TAILNET_TAGS_ANNOTATION) {
            for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                // In lower case, as Tailscale reads tags, so that each is named once.
                let entry = entry.to_ascii_lowercase();
                let tag = if entry.starts_with("tag:") {
                    entry
                } else {
                    format!("tag:{entry}")
                };
                if !tailnet_tags.contains(&tag) {
                    tailnet_tags.push(tag);
                }
            }
        }
        let egress = match annotation(EGRESS_ANNOTATION) {
            Some(text) => Some(
                mondenkind_core::EgressName::new(text.as_str())
                    .map_err(|e| WorkloadError::Egress(text.clone(), e.to_string()))?,
            ),
            None => None,
        };
        let addresses = reported_addresses(&object.data)?;
        if addresses.is_empty() {
            return Err(WorkloadError::NoAddress);
        }
        Ok(Workload {
            namespace: metadata.namespace.clone().unwrap_or_default(),
            name: metadata.name.clone().unwrap_or_default(),
            environment,
            addresses,
            hostname: annotation(HOSTNAME_ANNOTATION),
            forwards,
            serve,
            owner,
            additional_groups,
            permission_sets,
            egress,
            tailnet_tags,
        })
    }

    /// Whether the workload asks for a tailnet node.
    fn wants_node(&self) -> bool {
        self.hostname.is_some() || !self.forwards.is_empty() || !self.tailnet_tags.is_empty()
    }
}

/// `22, 2222:8080` -> `[(22, 22), (2222, 8080)]`: ports outside, and the ports in the
/// workload they lead to. An entry that is not one is `bad`; a port outside said `twice`.
fn parse_ports(
    text: &str,
    bad: impl Fn(String) -> WorkloadError,
    twice: impl Fn(u16) -> WorkloadError,
) -> Result<Vec<(u16, u16)>, WorkloadError> {
    let mut ports: Vec<(u16, u16)> = Vec::new();
    for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let bad = || bad(entry.to_owned());
        let (outside, workload) = entry.split_once(':').unwrap_or((entry, entry));
        let port: u16 = outside.trim().parse().map_err(|_| bad())?;
        let to: u16 = workload.trim().parse().map_err(|_| bad())?;
        if port == 0 || to == 0 {
            return Err(bad());
        }
        if ports.iter().any(|(p, _)| *p == port) {
            return Err(twice(port));
        }
        ports.push((port, to));
    }
    Ok(ports)
}

/// The addresses `status.interfaces` reports, loopback and link-local ones left out.
fn reported_addresses(data: &serde_json::Value) -> Result<Vec<IpAddr>, WorkloadError> {
    let mut addresses: Vec<IpAddr> = Vec::new();
    let interfaces = data["status"]["interfaces"].as_array();
    for interface in interfaces.into_iter().flatten() {
        let listed: Vec<&str> = match interface["ipAddresses"].as_array() {
            Some(list) => list.iter().filter_map(|v| v.as_str()).collect(),
            None => interface["ipAddress"].as_str().into_iter().collect(),
        };
        for text in listed {
            let address: IpAddr = text
                .parse()
                .map_err(|_| WorkloadError::Address(text.to_owned()))?;
            let local = match address {
                IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
                IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
            };
            if !local && !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    Ok(addresses)
}

/// The `[environments.<name>]` table for `workload`, owned by `owner`, with the additional
/// groups, the sets and the tags the workload names.
pub fn environment_table(workload: &Workload, owner: &Principal) -> toml::Table {
    // Where ports of the workload are reached: its IPv4 address when it has one, which is
    // what the address book's answers lead to.
    let target = workload
        .addresses
        .iter()
        .find(|a| a.is_ipv4())
        .or(workload.addresses.first())
        .expect("a workload has an address");
    let leading = |ports: &[(u16, u16)]| {
        ports
            .iter()
            .map(|(port, to)| {
                let mut entry = toml::Table::new();
                entry.insert("port".into(), toml::Value::Integer(i64::from(*port)));
                entry.insert(
                    "to".into(),
                    toml::Value::String(SocketAddr::new(*target, *to).to_string()),
                );
                toml::Value::Table(entry)
            })
            .collect::<Vec<_>>()
    };
    let mut table = toml::Table::new();
    table.insert("owner".into(), toml::Value::String(owner.to_string()));
    if !workload.permission_sets.is_empty() {
        table.insert(
            "permission_sets".into(),
            toml::Value::Array(
                workload
                    .permission_sets
                    .iter()
                    .map(|set| toml::Value::String(set.clone()))
                    .collect(),
            ),
        );
    }
    if !workload.additional_groups.is_empty() {
        table.insert(
            "additional_groups".into(),
            toml::Value::Array(
                workload
                    .additional_groups
                    .iter()
                    .map(|group| toml::Value::String(group.to_string()))
                    .collect(),
            ),
        );
    }
    table.insert(
        "addresses".into(),
        toml::Value::Array(
            workload
                .addresses
                .iter()
                .map(|address| toml::Value::String(host_prefix(address)))
                .collect(),
        ),
    );
    if let Some(egress) = &workload.egress {
        table.insert("egress".into(), toml::Value::String(egress.to_string()));
    }
    if workload.wants_node() {
        let mut tailnet = toml::Table::new();
        let hostname = workload
            .hostname
            .clone()
            .unwrap_or_else(|| workload.environment.clone());
        tailnet.insert("hostname".into(), toml::Value::String(hostname));
        if !workload.forwards.is_empty() {
            tailnet.insert(
                "forward".into(),
                toml::Value::Array(leading(&workload.forwards)),
            );
        }
        if !workload.tailnet_tags.is_empty() {
            tailnet.insert(
                "tags".into(),
                toml::Value::Array(
                    workload
                        .tailnet_tags
                        .iter()
                        .map(|tag| toml::Value::String(tag.clone()))
                        .collect(),
                ),
            );
        }
        table.insert("tailnet".into(), toml::Value::Table(tailnet));
    }
    if !workload.serve.is_empty() {
        table.insert("serve".into(), toml::Value::Array(leading(&workload.serve)));
    }
    table
}

fn host_prefix(address: &IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MergeError {
    #[error("the definitions file is not valid TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("the definitions file's `environments` is not a table")]
    NotATable,
    #[error("the merged definitions could not be written as TOML: {0}")]
    Serialize(#[from] toml::ser::Error),
}

/// `base` with `[environments.<name>]` added for each of `environments`. A name the file
/// already has is the file's: that one is left out and returned.
pub fn merge(
    base: &str,
    environments: &[(String, toml::Table)],
) -> Result<(String, Vec<String>), MergeError> {
    let mut document: toml::Table = base.parse()?;
    let mut taken = Vec::new();
    let empty = {
        let existing = match document
            .entry("environments")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        {
            toml::Value::Table(table) => table,
            _ => return Err(MergeError::NotATable),
        };
        for (name, table) in environments {
            if existing.contains_key(name) {
                taken.push(name.clone());
                continue;
            }
            existing.insert(name.clone(), toml::Value::Table(table.clone()));
        }
        existing.is_empty()
    };
    if empty {
        document.remove("environments");
    }
    Ok((toml::to_string(&document)?, taken))
}

/// What `compile` makes of the file and the cluster.
#[derive(Debug)]
pub struct Compiled {
    /// The definitions to apply.
    pub text: String,
    /// The environments added, by name, and the workload each came from.
    pub added: Vec<(String, String)>,
    /// The workloads left out, and why.
    pub skipped: Vec<(String, String)>,
    /// What was left out of workloads that were added, and why: sets their owner may not
    /// choose, and tags their node is not given.
    pub warnings: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("the definitions file: {0}")]
    Definitions(#[from] DefinitionsError),
    #[error("the definitions file: {0}")]
    NodeTag(#[from] NodeTagError),
    #[error(transparent)]
    Merge(#[from] MergeError),
}

/// The definitions to apply: `base`, the operator's file, with an environment added for each
/// workload whose namespace a principal claims and whose addition validates. The others are
/// reported and left out; one workload never holds up the rest. Workloads are taken in the
/// order of their environment's name, so that the first of two claiming one name wins. A
/// node's tags are those `tags` gives, of the ones its workload names: with no `[tailscale]`
/// (`None`), none.
pub fn compile(
    base: &str,
    workloads: &[Workload],
    tags: Option<&EnvironmentTags>,
) -> Result<Compiled, CompileError> {
    let definitions = DefinitionsFile::parse(base)?.into_definitions()?;
    if let Some(tags) = tags {
        tags.check(&definitions.nodes)?;
    }
    let owners = &definitions.kubernetes_namespaces;
    let mut sorted: Vec<&Workload> = workloads.iter().collect();
    sorted.sort_by(|a, b| {
        (&a.environment, &a.namespace, &a.name).cmp(&(&b.environment, &b.namespace, &b.name))
    });
    let mut accepted: Vec<(String, toml::Table)> = Vec::new();
    let mut added = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut claimed: BTreeMap<&str, String> = BTreeMap::new();
    for workload in sorted {
        let id = workload.to_string();
        let Some(allowed) = owners.get(&workload.namespace) else {
            skipped.push((
                id,
                format!(
                    "namespace {} is claimed by no user or group",
                    workload.namespace
                ),
            ));
            continue;
        };
        let owner = match &workload.owner {
            Some(named) if allowed.contains(named) => named,
            Some(named) => {
                skipped.push((
                    id,
                    format!(
                        "{named} does not claim namespace {} ({OWNER_ANNOTATION})",
                        workload.namespace
                    ),
                ));
                continue;
            }
            None if allowed.len() == 1 => allowed.iter().next().expect("one principal"),
            None => {
                skipped.push((
                    id,
                    format!(
                        "namespace {} is claimed by {} principals; the owner must be named in the {OWNER_ANNOTATION} annotation",
                        workload.namespace,
                        allowed.len()
                    ),
                ));
                continue;
            }
        };
        if let Some(group) = workload
            .additional_groups
            .iter()
            .find(|group| !allowed.contains(&Principal::Group((*group).clone())))
        {
            skipped.push((
                id,
                format!(
                    "group:{group} does not claim namespace {} ({ADDITIONAL_GROUPS_ANNOTATION})",
                    workload.namespace
                ),
            ));
            continue;
        }
        if let Some(first) = claimed.get(workload.environment.as_str()) {
            skipped.push((
                id,
                format!("environment {} is already {first}'s", workload.environment),
            ));
            continue;
        }
        let selectable = definitions
            .attachments
            .get(owner)
            .map_or(&[][..], |attachment| &attachment.selectable[..]);
        let (chosen, mut left_out) = chosen_sets(&workload.permission_sets, owner, selectable);
        let (given, refused) = given_tags(&workload.tailnet_tags, tags);
        left_out.extend(refused);
        let table = environment_table(
            &Workload {
                permission_sets: chosen,
                // A node asked for by tags alone is asked for even when none is given.
                hostname: workload
                    .hostname
                    .clone()
                    .or_else(|| workload.wants_node().then(|| workload.environment.clone())),
                tailnet_tags: given,
                ..workload.clone()
            },
            owner,
        );
        let mut candidate = accepted.clone();
        candidate.push((workload.environment.clone(), table.clone()));
        let (text, taken) = merge(base, &candidate)?;
        if !taken.is_empty() {
            skipped.push((
                id,
                format!(
                    "environment {} is defined in the file",
                    workload.environment
                ),
            ));
            continue;
        }
        if let Err(error) =
            DefinitionsFile::parse(&text).and_then(DefinitionsFile::into_definitions)
        {
            skipped.push((id, error.to_string()));
            continue;
        }
        claimed.insert(&workload.environment, id.clone());
        accepted.push((workload.environment.clone(), table));
        warnings.extend(left_out.into_iter().map(|reason| (id.clone(), reason)));
        added.push((workload.environment.clone(), id));
    }
    let (text, _) = merge(base, &accepted)?;
    Ok(Compiled {
        text,
        added,
        skipped,
        warnings,
    })
}

/// Of the sets a workload `named`, the ones `owner` may choose (`selectable`), and why each
/// other one is left out.
fn chosen_sets(
    named: &[String],
    owner: &Principal,
    selectable: &[PermissionSetId],
) -> (Vec<String>, Vec<String>) {
    let mut chosen = Vec::new();
    let mut left_out = Vec::new();
    for name in named {
        match PermissionSetId::new(name) {
            Ok(id) if selectable.contains(&id) => chosen.push(name.clone()),
            Ok(_) => left_out.push(format!(
                "permission set {name} is not among {owner}'s selectable_permission_sets ({PERMISSION_SETS_ANNOTATION}); left out"
            )),
            Err(error) => left_out.push(format!(
                "{name:?} is not a permission set's name ({PERMISSION_SETS_ANNOTATION}): {error}; left out"
            )),
        }
    }
    (chosen, left_out)
}

/// Of the tags a workload `named` for its node, the ones `tags` gives, and why each other one
/// is left out. The node is asked for all the same.
fn given_tags(named: &[String], tags: Option<&EnvironmentTags>) -> (Vec<String>, Vec<String>) {
    let mut given = Vec::new();
    let mut left_out = Vec::new();
    for tag in named {
        let refused = match (mondenkind_tailnet::normalize_tag(tag), tags) {
            (Err(reason), _) => format!("{tag:?} is not a tag: {reason}"),
            (Ok(tag), None) => format!("tag {tag} is not given: there is no [tailscale] section"),
            (Ok(tag), Some(tags)) => match tags.refusal(&tag) {
                None => {
                    if !given.contains(&tag) {
                        given.push(tag);
                    }
                    continue;
                }
                Some(refused) => refused.to_string(),
            },
        };
        left_out.push(format!("{refused} ({TAILNET_TAGS_ANNOTATION}); left out"));
    }
    (given, left_out)
}

// ---- the cluster ----

fn vmi_resource() -> ApiResource {
    ApiResource {
        group: "kubevirt.io".into(),
        version: "v1".into(),
        api_version: "kubevirt.io/v1".into(),
        kind: "VirtualMachineInstance".into(),
        plural: "virtualmachineinstances".into(),
    }
}

fn vmi_api(client: &Client, namespace: &str) -> Api<DynamicObject> {
    Api::namespaced_with(client.clone(), namespace, &vmi_resource())
}

fn report_unusable(namespace: &str, name: &str, error: &WorkloadError) {
    match error {
        WorkloadError::NoAddress => debug!(namespace, name, "workload has no address yet"),
        other => warn!(
            namespace,
            name, "workload is not usable as an environment: {other}"
        ),
    }
}

/// The workloads among `objects` that can be environments; the others are reported.
fn workloads_of<'a>(objects: impl Iterator<Item = &'a DynamicObject>) -> Vec<Workload> {
    objects
        .filter_map(|object| match Workload::from_vmi(object) {
            Ok(workload) => Some(workload),
            Err(error) => {
                report_unusable(
                    object.metadata.namespace.as_deref().unwrap_or(""),
                    object.metadata.name.as_deref().unwrap_or(""),
                    &error,
                );
                None
            }
        })
        .collect()
}

/// The labelled VMIs of `namespaces`, as the cluster has them now.
pub async fn list_vmis(
    client: &Client,
    namespaces: &[String],
) -> Result<Vec<DynamicObject>, kube::Error> {
    let params = ListParams::default().labels(ENVIRONMENT_LABEL);
    let mut objects = Vec::new();
    for namespace in namespaces {
        objects.extend(vmi_api(client, namespace).list(&params).await?);
    }
    Ok(objects)
}

/// How the subcommand runs.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Apply once and return.
    pub once: bool,
    /// Print the definitions instead of applying them (and return).
    pub print: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum KubernetesError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("[kubernetes] definitions {0:?} names no file, whose name is the ConfigMap's key")]
    NoKey(PathBuf),
    #[error("reading ConfigMap {config_map}: {source}")]
    ReadConfigMap {
        config_map: String,
        #[source]
        source: kube::Error,
    },
    #[error("ConfigMap {config_map} is not there")]
    NoConfigMap { config_map: String },
    #[error("ConfigMap {config_map} has no key {key}")]
    NoDefinitions { config_map: String, key: String },
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error("kubernetes: {0}")]
    Kube(#[from] kube::Error),
    #[error(transparent)]
    Admin(#[from] AdminError),
    #[error("kubernetes: resync: {0}")]
    Resync(#[from] DurationError),
}

/// Keeps ProxyBox's definitions in step with the file and the cluster until it fails. `tags`
/// says which tags the environments' nodes may be given, as ProxyBox's `[tailscale]` does.
pub async fn run(
    config: &KubernetesConfig,
    admin: &AdminApi,
    tags: Option<&EnvironmentTags>,
    options: Options,
) -> Result<(), KubernetesError> {
    mondenkind_tailnet::ensure_crypto_provider();
    let resync = span_to_duration(config.resync)?.unsigned_abs();
    let client = Client::try_default().await?;
    let source = Source::new(config, &client)?;
    loop {
        let read = source.read().await?;
        let base = &read.text;
        let namespaces: Vec<String> = DefinitionsFile::parse(base)
            .and_then(DefinitionsFile::into_definitions)
            .map_err(CompileError::from)?
            .kubernetes_namespaces
            .into_keys()
            .collect();
        if namespaces.is_empty() {
            warn!("no user or group claims a kubernetes namespace; there is nothing to follow");
        }
        let listed = list_vmis(&client, &namespaces).await?;
        let compiled = compile(base, &workloads_of(listed.iter()), tags)?;
        report(&compiled);
        if options.print {
            print!("{}", compiled.text);
            return Ok(());
        }
        if options.once {
            apply(admin, &compiled).await?;
            return Ok(());
        }
        apply_patiently(admin, &compiled).await?;
        follow(
            cluster_events(&client, &namespaces),
            async |compiled: &Compiled| apply(admin, compiled).await,
            source.changed(&read),
            resync,
            Following {
                cluster: Cluster::listed(listed),
                reported: Reported::of(&compiled),
                answered: Some(compiled.text),
            },
            |workloads| compile(base, workloads, tags),
        )
        .await?;
    }
}

/// Where the definitions the environments are added to are read from.
// There is one, for as long as the subcommand runs; boxing the client would gain nothing.
#[allow(clippy::large_enum_variant)]
enum Source {
    /// The file, looked at every [`FILE_POLL`].
    File(PathBuf),
    /// The key of a ConfigMap, read and watched through the cluster's API.
    ConfigMap {
        api: Api<ConfigMap>,
        /// `namespace/name`, for the log.
        shown: String,
        name: String,
        key: String,
    },
}

/// The definitions as read, and what tells whether they changed since.
struct Read {
    text: String,
    /// The file's modification time; none for a ConfigMap, whose text is compared.
    modified: Option<SystemTime>,
}

impl Source {
    fn new(config: &KubernetesConfig, client: &Client) -> Result<Self, KubernetesError> {
        let Some(ConfigMapRef { namespace, name }) = &config.definitions_config_map else {
            return Ok(Source::File(config.definitions.clone()));
        };
        // The key the kubelet makes the file of.
        let key = config
            .definitions
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| KubernetesError::NoKey(config.definitions.clone()))?;
        let namespace = namespace.as_deref().unwrap_or(client.default_namespace());
        Ok(Source::ConfigMap {
            api: Api::namespaced(client.clone(), namespace),
            shown: format!("{namespace}/{name}"),
            name: name.clone(),
            key: key.to_owned(),
        })
    }

    async fn read(&self) -> Result<Read, KubernetesError> {
        match self {
            Source::File(path) => {
                let read = |source| KubernetesError::Read {
                    path: path.to_owned(),
                    source,
                };
                let text = std::fs::read_to_string(path).map_err(read)?;
                let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
                Ok(Read { text, modified })
            }
            Source::ConfigMap {
                api,
                shown,
                name,
                key,
            } => {
                let config_map =
                    api.get_opt(name)
                        .await
                        .map_err(|source| KubernetesError::ReadConfigMap {
                            config_map: shown.clone(),
                            source,
                        })?;
                let config_map = config_map.ok_or_else(|| KubernetesError::NoConfigMap {
                    config_map: shown.clone(),
                })?;
                let text = definitions_in(&config_map, key).ok_or_else(|| {
                    KubernetesError::NoDefinitions {
                        config_map: shown.clone(),
                        key: key.clone(),
                    }
                })?;
                Ok(Read {
                    text: text.to_owned(),
                    modified: None,
                })
            }
        }
    }

    /// Comes back once the definitions are no longer what `read` has. A ConfigMap that is
    /// gone counts as changed: reading it again says so.
    async fn changed(&self, read: &Read) {
        match self {
            Source::File(path) => {
                let mut poll = tokio::time::interval(FILE_POLL);
                poll.tick().await;
                loop {
                    poll.tick().await;
                    let now = std::fs::metadata(path).and_then(|m| m.modified()).ok();
                    if now != read.modified {
                        info!(file = %path.display(), "definitions file changed");
                        return;
                    }
                }
            }
            Source::ConfigMap {
                api,
                shown,
                name,
                key,
            } => {
                let events = watch_object(api.clone(), name).default_backoff();
                until_changed(events, shown, key, &read.text).await;
            }
        }
    }
}

/// The definitions a ConfigMap holds under `key`.
fn definitions_in<'a>(config_map: &'a ConfigMap, key: &str) -> Option<&'a str> {
    config_map.data.as_ref()?.get(key).map(String::as_str)
}

/// Waits until `events`, those of the ConfigMap `shown` ([`watch_object`]), say that its
/// `key` holds anything but `text`, or that it is gone. Its other keys are not looked at: a
/// change of `proxybox.toml` beside the definitions is for ProxyBox to be restarted with.
async fn until_changed(
    events: impl Stream<Item = Result<Option<ConfigMap>, watcher::Error>>,
    shown: &str,
    key: &str,
    text: &str,
) {
    let mut events = std::pin::pin!(events);
    while let Some(event) = events.next().await {
        match event {
            Ok(Some(config_map)) if definitions_in(&config_map, key) == Some(text) => {}
            Ok(Some(_)) => {
                info!(config_map = shown, key, "definitions changed");
                return;
            }
            Ok(None) => {
                warn!(config_map = shown, "the definitions' ConfigMap is gone");
                return;
            }
            Err(error) => {
                warn!(config_map = shown, %error, "watching the definitions' ConfigMap failed; trying again");
            }
        }
    }
    // A watcher's stream does not end; were it to, reading afresh is what is left.
}

/// What `report` says of compiled definitions: the workloads left out, and the warnings.
#[derive(Debug, PartialEq, Eq)]
struct Reported {
    skipped: Vec<(String, String)>,
    warnings: Vec<(String, String)>,
}

impl Reported {
    fn of(compiled: &Compiled) -> Self {
        Reported {
            skipped: compiled.skipped.clone(),
            warnings: compiled.warnings.clone(),
        }
    }
}

fn report(compiled: &Compiled) {
    for (workload, reason) in &compiled.skipped {
        warn!(workload, "left out: {reason}");
    }
    for (workload, reason) in &compiled.warnings {
        warn!(workload, "{reason}");
    }
    debug!(
        environments = ?compiled.added.iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>(),
        "definitions compiled"
    );
}

async fn apply(admin: &AdminApi, compiled: &Compiled) -> Result<(), AdminError> {
    let summary = put_definitions(admin, compiled.text.clone()).await?;
    info!(
        environments = summary.environments,
        from_cluster = compiled.added.len(),
        left_out = compiled.skipped.len(),
        "definitions applied"
    );
    Ok(())
}

/// Applies, waiting for ProxyBox when it does not answer yet (it may still be starting).
async fn apply_patiently(admin: &AdminApi, compiled: &Compiled) -> Result<(), AdminError> {
    loop {
        match apply(admin, compiled).await {
            Err(error) if error.is_transport() => {
                warn!(%error, "ProxyBox does not answer; trying again in {RETRY:?}");
                tokio::time::sleep(RETRY).await;
            }
            other => return other,
        }
    }
}

/// What the cluster says of a claimed namespace's labelled workloads, with the namespace.
type ClusterEvent = (String, Result<Event<DynamicObject>, watcher::Error>);

/// What the cluster says of the labelled workloads of `namespaces`, as it happens; nothing at
/// all, and at once, where there are none.
fn cluster_events(client: &Client, namespaces: &[String]) -> impl Stream<Item = ClusterEvent> {
    select_all(namespaces.iter().map(|namespace| {
        let stream = watch(
            vmi_api(client, namespace),
            watcher::Config::default().labels(ENVIRONMENT_LABEL),
        )
        .default_backoff();
        let namespace = namespace.clone();
        stream.map(move |event| (namespace.clone(), event)).boxed()
    }))
}

/// The labelled VMIs of the namespaces followed, as their watches have them.
#[derive(Debug)]
struct Cluster {
    objects: BTreeMap<(String, String), DynamicObject>,
    /// What a namespace's watch has listed so far, while it lists; its namespace's objects
    /// stay as they were until it is done.
    listing: BTreeMap<String, BTreeMap<(String, String), DynamicObject>>,
}

impl Cluster {
    /// The cluster as a listing of it found it.
    fn listed(objects: impl IntoIterator<Item = DynamicObject>) -> Self {
        Cluster {
            objects: objects
                .into_iter()
                .map(|object| (Self::key(&object), object))
                .collect(),
            listing: BTreeMap::new(),
        }
    }

    fn key(object: &DynamicObject) -> (String, String) {
        (
            object.metadata.namespace.clone().unwrap_or_default(),
            object.metadata.name.clone().unwrap_or_default(),
        )
    }

    /// Takes what `namespace`'s watch says; whether the objects may have changed with it.
    fn take(&mut self, namespace: &str, event: Event<DynamicObject>) -> bool {
        match event {
            Event::Init => {
                self.listing.insert(namespace.to_owned(), BTreeMap::new());
                false
            }
            Event::InitApply(object) => {
                self.listing
                    .entry(namespace.to_owned())
                    .or_default()
                    .insert(Self::key(&object), object);
                false
            }
            Event::InitDone => {
                let fresh = self.listing.remove(namespace).unwrap_or_default();
                self.objects.retain(|(ns, _), _| ns != namespace);
                self.objects.extend(fresh);
                // Whatever changed since the cluster was last listed is in this listing.
                true
            }
            Event::Apply(object) => {
                self.objects.insert(Self::key(&object), object);
                true
            }
            Event::Delete(object) => {
                self.objects.remove(&Self::key(&object));
                true
            }
        }
    }

    fn workloads(&self) -> Vec<Workload> {
        workloads_of(self.objects.values())
    }
}

/// What `follow` starts from, and keeps.
#[derive(Debug)]
struct Following {
    /// The cluster as it was listed, then as the watches have it.
    cluster: Cluster,
    /// What the log last said of the definitions compiled.
    reported: Reported,
    /// The definitions ProxyBox last took, or refused as wrong: asking it again for them
    /// would change nothing. `None` when what it has is not known, as when it did not answer.
    answered: Option<String>,
}

/// Follows the cluster through `events`, its watches, and has `apply` give ProxyBox the
/// definitions when what the changes make of them is new, until the definitions have changed
/// (`changed` has come back) or `resync` has passed; the caller then starts over from the
/// definitions. Changes are applied `SETTLE` after the first of them, together with those that
/// came since; when ProxyBox does not answer, or fails, the cluster as it is then is tried
/// `RETRY` later. What is left out, and the warnings, are said whenever they change, whether
/// ProxyBox is asked or not.
async fn follow(
    events: impl Stream<Item = ClusterEvent>,
    mut apply: impl AsyncFnMut(&Compiled) -> Result<(), AdminError>,
    changed: impl Future<Output = ()>,
    resync: Duration,
    mut state: Following,
    compile: impl Fn(&[Workload]) -> Result<Compiled, CompileError>,
) -> Result<(), KubernetesError> {
    let mut events = std::pin::pin!(events);
    // Until the cluster has nothing more to say: at once, where no namespace is claimed.
    let mut listening = true;
    let resync_at = tokio::time::sleep(resync);
    tokio::pin!(resync_at);
    tokio::pin!(changed);
    // When what has changed is to be applied; nothing is waiting while it is `None`.
    let mut due: Option<Instant> = None;
    loop {
        tokio::select! {
            next = events.next(), if listening => {
                let Some((namespace, event)) = next else {
                    // Only the definitions and the resync can change anything now. Starting
                    // over at once would read and apply them again and again, without pause.
                    listening = false;
                    continue;
                };
                match event {
                    Ok(event) => {
                        if state.cluster.take(&namespace, event) && due.is_none() {
                            due = Some(Instant::now() + SETTLE);
                        }
                    }
                    Err(error) => warn!(%namespace, %error, "watching the cluster failed; trying again"),
                }
            }
            () = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                due = None;
                let compiled = compile(&state.cluster.workloads())?;
                let reported = Reported::of(&compiled);
                if reported != state.reported {
                    report(&compiled);
                    state.reported = reported;
                }
                // Most changes of a VMI (its conditions, what the guest agent says) are none
                // of the definitions'.
                if state.answered.as_ref() == Some(&compiled.text) {
                    continue;
                }
                match apply(&compiled).await {
                    Ok(()) => state.answered = Some(compiled.text),
                    Err(error) if error.is_temporary() => {
                        warn!(%error, "definitions not applied; trying again in {RETRY:?}");
                        // It may have taken them all the same, and its answer been lost.
                        state.answered = None;
                        due = Some(Instant::now() + RETRY);
                    }
                    Err(error) => {
                        warn!(%error, "definitions not applied; keeping the previous ones");
                        state.answered = Some(compiled.text);
                    }
                }
            }
            _ = &mut resync_at => {
                debug!("resync");
                return Ok(());
            }
            () = &mut changed => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mondenkind_core::{EnvironmentDecision, EnvironmentDenied, EnvironmentId, UserId};

    fn vmi(
        namespace: &str,
        name: &str,
        labels: &[(&str, &str)],
        annotations: &[(&str, &str)],
        addresses: &[&str],
    ) -> DynamicObject {
        let map = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), serde_json::Value::String((*v).to_owned())))
                .collect::<serde_json::Map<_, _>>()
        };
        serde_json::from_value(serde_json::json!({
            "apiVersion": "kubevirt.io/v1",
            "kind": "VirtualMachineInstance",
            "metadata": {
                "namespace": namespace,
                "name": name,
                "labels": map(labels),
                "annotations": map(annotations),
            },
            "status": {
                "phase": "Running",
                "interfaces": [{
                    "name": "default",
                    "ipAddress": addresses.first().copied().unwrap_or(""),
                    "ipAddresses": addresses,
                }],
            },
        }))
        .unwrap()
    }

    const LABEL: (&str, &str) = (ENVIRONMENT_LABEL, "dev");

    #[test]
    fn a_vmi_is_read_from_its_label_annotations_and_addresses() {
        let object = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(FORWARD_ANNOTATION, "22, 2222:8080")],
            &["10.42.0.9", "fd7a::1", "fe80::1", "127.0.0.1"],
        );
        let workload = Workload::from_vmi(&object).unwrap();
        assert_eq!(workload.to_string(), "dev-env/vm-1");
        assert_eq!(workload.environment, "dev");
        assert_eq!(
            workload.addresses,
            [
                "10.42.0.9".parse::<IpAddr>().unwrap(),
                "fd7a::1".parse().unwrap()
            ]
        );
        assert_eq!(workload.hostname, None);
        assert_eq!(workload.forwards, [(22, 22), (2222, 8080)]);
        assert!(workload.serve.is_empty());

        // What it opens to other environments is written as the forwards are.
        let serving = |annotation: &str| {
            Workload::from_vmi(&vmi(
                "dev-env",
                "vm-1",
                &[LABEL],
                &[(SERVE_ANNOTATION, annotation)],
                &["10.0.0.1"],
            ))
        };
        let open = serving(" 9900, 80:8080 ,").unwrap();
        assert_eq!(open.serve, [(9900, 9900), (80, 8080)]);
        assert!(open.forwards.is_empty());
        assert!(!open.wants_node());
        assert!(matches!(serving("a2a"), Err(WorkloadError::Serve(e)) if e == "a2a"));
        assert!(matches!(serving("9900:0"), Err(WorkloadError::Serve(_))));
        assert!(matches!(
            serving("9900, 9900:8080"),
            Err(WorkloadError::DuplicateServe(9900))
        ));

        let named = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(HOSTNAME_ANNOTATION, " box ")],
            &["10.0.0.1"],
        );
        let named = Workload::from_vmi(&named).unwrap();
        assert_eq!(named.hostname.as_deref(), Some("box"));
        assert!(named.forwards.is_empty());
        assert_eq!(named.owner, None);
        assert!(named.additional_groups.is_empty());

        let owned = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[
                (OWNER_ANNOTATION, "user:bob"),
                (ADDITIONAL_GROUPS_ANNOTATION, "group:infra, data, infra"),
            ],
            &["10.0.0.1"],
        );
        let owned = Workload::from_vmi(&owned).unwrap();
        assert_eq!(owned.owner, Some("user:bob".parse().unwrap()));
        assert!(owned.permission_sets.is_empty());
        // Sets as named, once each; checked only when compiled.
        let choosing = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(
                PERMISSION_SETS_ANNOTATION,
                " tot, Bad Name,, tot ,builtin:github-read",
            )],
            &["10.0.0.1"],
        );
        assert_eq!(
            Workload::from_vmi(&choosing).unwrap().permission_sets,
            ["tot", "Bad Name", "builtin:github-read"]
        );
        assert_eq!(
            owned.additional_groups,
            [
                GroupId::new("infra").unwrap(),
                GroupId::new("data").unwrap()
            ]
        );
        assert_eq!(owned.egress, None);
        let going_out = |annotation: &str| {
            Workload::from_vmi(&vmi(
                "dev-env",
                "vm-1",
                &[LABEL],
                &[(EGRESS_ANNOTATION, annotation)],
                &["10.0.0.1"],
            ))
        };
        let jp = going_out(" jp ").unwrap();
        assert_eq!(jp.egress.as_ref().map(|e| e.as_str()), Some("jp"));
        let table = environment_table(&jp, &"user:bob".parse().unwrap());
        assert_eq!(table["egress"].as_str(), Some("jp"));
        assert!(matches!(going_out("JP"), Err(WorkloadError::Egress(..))));
        let bad_owner = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(OWNER_ANNOTATION, "bob")],
            &["10.0.0.1"],
        );
        assert!(matches!(
            Workload::from_vmi(&bad_owner),
            Err(WorkloadError::Owner(..))
        ));

        // Tags for its node, with or without tag: in front, in lower case as Tailscale reads
        // them, once each; they ask for a node.
        let tagging = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(
                TAILNET_TAGS_ANNOTATION,
                " team-a, tag:DB-Reader,, TAG:Team-A ",
            )],
            &["10.0.0.1"],
        );
        let tagging = Workload::from_vmi(&tagging).unwrap();
        assert_eq!(tagging.tailnet_tags, ["tag:team-a", "tag:db-reader"]);
        assert!(tagging.wants_node());
        assert!(named.tailnet_tags.is_empty());

        let unlabelled = vmi("dev-env", "vm-1", &[], &[], &["10.0.0.1"]);
        assert!(matches!(
            Workload::from_vmi(&unlabelled),
            Err(WorkloadError::Unlabelled)
        ));
        let unaddressed = vmi("dev-env", "vm-1", &[LABEL], &[], &[]);
        assert!(matches!(
            Workload::from_vmi(&unaddressed),
            Err(WorkloadError::NoAddress)
        ));
        let bad = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(FORWARD_ANNOTATION, "ssh")],
            &["10.0.0.1"],
        );
        assert!(matches!(Workload::from_vmi(&bad), Err(WorkloadError::Forward(e)) if e == "ssh"));
        let zero = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(FORWARD_ANNOTATION, "0:22")],
            &["10.0.0.1"],
        );
        assert!(matches!(
            Workload::from_vmi(&zero),
            Err(WorkloadError::Forward(_))
        ));
        let twice = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(FORWARD_ANNOTATION, "22,22:2222")],
            &["10.0.0.1"],
        );
        assert!(matches!(
            Workload::from_vmi(&twice),
            Err(WorkloadError::DuplicateForward(22))
        ));
    }

    const BASE: &str = "[users.alice]\nkubernetes_namespaces = [\"dev-env\"]\n\n\
                        [environments.fixed]\nowner = \"user:alice\"\naddresses = [\"10.0.0.9/32\"]\n\
                        tailnet = { hostname = \"fixed\" }\n";

    fn workload_at(namespace: &str, name: &str, environment: &str, addresses: &[&str]) -> Workload {
        Workload {
            namespace: namespace.into(),
            name: name.into(),
            environment: environment.into(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            hostname: None,
            forwards: vec![(22, 22), (2222, 8080)],
            serve: Vec::new(),
            owner: None,
            additional_groups: Vec::new(),
            permission_sets: Vec::new(),
            egress: None,
            tailnet_tags: Vec::new(),
        }
    }

    fn workload(namespace: &str, name: &str, environment: &str) -> Workload {
        workload_at(namespace, name, environment, &["10.42.0.9", "fd7a::1"])
    }

    #[test]
    fn environments_are_written_as_the_file_would_have_them() {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let table = environment_table(&workload("dev-env", "vm-1", "dev"), &alice);
        let (text, taken) = merge(BASE, &[("dev".to_owned(), table)]).unwrap();
        assert!(taken.is_empty());
        let definitions = DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let dev = definitions
            .environments
            .iter()
            .find(|e| e.id.as_str() == "dev")
            .unwrap();
        assert_eq!(dev.owner, alice);
        assert_eq!(
            dev.addresses
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>(),
            ["10.42.0.9/32", "fd7a::1/128"]
        );
        let node = &definitions.nodes[&EnvironmentId::new("dev").unwrap()];
        assert_eq!(node.hostname, "dev");
        assert_eq!(
            node.forwards
                .iter()
                .map(|f| (f.port, f.to.to_string()))
                .collect::<Vec<_>>(),
            [
                (22, "10.42.0.9:22".to_owned()),
                (2222, "10.42.0.9:8080".to_owned())
            ]
        );
        // The file's environments stay the file's.
        let fixed = environment_table(&workload("dev-env", "vm-2", "fixed"), &alice);
        let (text, taken) = merge(BASE, &[("fixed".to_owned(), fixed)]).unwrap();
        assert_eq!(taken, ["fixed"]);
        let definitions = DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        assert_eq!(definitions.environments.len(), 1);
        // No environments at all leaves the document as it was.
        let (text, _) = merge("[users.alice]\n", &[]).unwrap();
        assert!(!text.contains("environments"), "{text}");
    }

    const AGENTS: &str = "[permission_sets.ask-research]\n\
                          environments = [{ owner = \"group:research\", ports = [9900] }]\n\
                          [groups.hermes]\nkubernetes_namespaces = [\"hermes-env\"]\n\
                          permission_sets = [\"ask-research\"]\n\
                          [groups.research]\nkubernetes_namespaces = [\"research-env\"]\n\
                          [users.mallory]\nkubernetes_namespaces = [\"aaa-env\"]\n";

    /// A workload that opens `serve`, and asks for no node.
    fn agent(namespace: &str, name: &str, environment: &str, addresses: &[&str]) -> Workload {
        Workload {
            forwards: Vec::new(),
            ..workload_at(namespace, name, environment, addresses)
        }
    }

    fn reach(definitions: &mondenkind_store::Definitions, port: u16) -> EnvironmentDecision {
        definitions.policy().unwrap().environment_decision(
            &EnvironmentId::new("hermes").unwrap(),
            &EnvironmentId::new("researcher").unwrap(),
            port,
            jiff::Timestamp::now(),
        )
    }

    #[test]
    fn a_workload_opens_ports_to_other_environments_at_its_own_address() {
        let hermes = agent("hermes-env", "vm-h", "hermes", &["10.42.1.1"]);
        let mut researcher = agent(
            "research-env",
            "vm-r",
            "researcher",
            &["fd7a::2", "10.42.2.1"],
        );
        researcher.serve = vec![(9900, 9900), (80, 8080)];
        let compiled = compile(AGENTS, &[hermes.clone(), researcher.clone()], None).unwrap();
        assert!(compiled.skipped.is_empty(), "{:?}", compiled.skipped);
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let served = definitions
            .environments
            .iter()
            .find(|e| e.id.as_str() == "researcher")
            .unwrap();
        // At its IPv4 address, which is where an answer from the address book leads; no
        // node comes of it.
        assert_eq!(
            served
                .serve
                .iter()
                .map(|(port, to)| format!("{port} -> {to}"))
                .collect::<Vec<_>>(),
            ["80 -> 10.42.2.1:8080", "9900 -> 10.42.2.1:9900"]
        );
        assert!(definitions.nodes.is_empty());
        assert!(matches!(
            reach(&definitions, 9900),
            EnvironmentDecision::Allow { to, .. } if to == "10.42.2.1:9900".parse().unwrap()
        ));
        // The set has 9900; that the workload opens 80 as well gives nobody 80.
        assert_eq!(
            reach(&definitions, 80),
            EnvironmentDecision::Deny(EnvironmentDenied::PortNotGranted)
        );

        // A workload with an IPv6 address alone is served there.
        let mut six = agent("research-env", "vm-6", "researcher", &["fd7a::6"]);
        six.serve = vec![(9900, 9900)];
        let compiled = compile(AGENTS, &[hermes.clone(), six], None).unwrap();
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        assert!(matches!(
            reach(&definitions, 9900),
            EnvironmentDecision::Allow { to, .. } if to == "[fd7a::6]:9900".parse().unwrap()
        ));

        // A workload of someone else's that carries the name, and comes first by its
        // namespace, has the name: the set reaches group research's environments, and this
        // is none of them, whatever it opens.
        let mut taker = agent("aaa-env", "vm-x", "researcher", &["10.42.9.9"]);
        taker.serve = vec![(9900, 9900)];
        let compiled = compile(AGENTS, &[hermes, researcher, taker], None).unwrap();
        assert_eq!(
            compiled.skipped,
            [(
                "research-env/vm-r".to_owned(),
                "environment researcher is already aaa-env/vm-x's".to_owned()
            )]
        );
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        assert_eq!(
            reach(&definitions, 9900),
            EnvironmentDecision::Deny(EnvironmentDenied::NoMatchingGrant)
        );
    }

    #[test]
    fn compile_leaves_out_what_cannot_be_added_and_keeps_the_rest() {
        // Every workload at an address of its own: two environments never share one.
        let mut collides = workload_at("dev-env", "vm-3", "other", &["10.42.2.3"]);
        collides.hostname = Some("fixed".into());
        let workloads = [
            workload_at("dev-env", "vm-1", "dev", &["10.42.2.1"]),
            workload_at("elsewhere", "vm-x", "stranger", &["10.42.3.1"]),
            workload_at("dev-env", "vm-2", "fixed", &["10.42.2.2"]),
            collides,
            workload_at("dev-env", "vm-b", "dup", &["10.42.2.11"]),
            workload_at("dev-env", "vm-a", "dup", &["10.42.2.10"]),
        ];
        let compiled = compile(BASE, &workloads, None).unwrap();
        assert_eq!(
            compiled.added,
            [
                ("dev".to_owned(), "dev-env/vm-1".to_owned()),
                ("dup".to_owned(), "dev-env/vm-a".to_owned()),
            ]
        );
        let reasons: Vec<(&str, &str)> = compiled
            .skipped
            .iter()
            .map(|(w, r)| (w.as_str(), r.as_str()))
            .collect();
        assert_eq!(reasons.len(), 4, "{reasons:?}");
        assert!(reasons.contains(&("dev-env/vm-b", "environment dup is already dev-env/vm-a's")));
        assert!(reasons.contains(&("dev-env/vm-2", "environment fixed is defined in the file")));
        assert!(
            reasons
                .iter()
                .any(|(w, r)| *w == "elsewhere/vm-x" && r.contains("claimed by no user or group"))
        );
        assert!(
            reasons
                .iter()
                .any(|(w, r)| *w == "dev-env/vm-3" && r.contains("hostname")),
            "{reasons:?}"
        );
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let mut names: Vec<&str> = definitions
            .environments
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        names.sort();
        assert_eq!(names, ["dev", "dup", "fixed"]);
        // A file that does not validate is the operator's problem, not a workload's.
        let error = compile(
            "[users.alice]\nkubernetes_namespaces = [\"Dev\"]\n",
            &[],
            None,
        )
        .unwrap_err();
        assert!(matches!(error, CompileError::Definitions(_)), "{error}");
    }

    #[test]
    fn a_workload_chooses_among_its_owners_selectable_sets_and_the_rest_are_left_out() {
        const CHOOSING: &str = "[permission_sets.tot]\ndomains = [\"tot.example.com\"]\n\
                                [permission_sets.web]\ndomains = [\"web.example.com\"]\n\
                                [users.alice]\nkubernetes_namespaces = [\"dev-env\"]\n\
                                selectable_permission_sets = [\"tot\", \"builtin:github-read\"]\n\
                                [groups.infra]\nkubernetes_namespaces = [\"dev-env\"]\n\
                                members = [\"alice\"]\nselectable_permission_sets = [\"web\"]\n";
        let mut a = workload_at("dev-env", "vm-1", "a", &["10.42.2.1"]);
        a.owner = Some("user:alice".parse().unwrap());
        a.additional_groups = vec![GroupId::new("infra").unwrap()];
        a.permission_sets = ["tot", "web", "missing", "Bad Name", "builtin:github-read"]
            .map(str::to_owned)
            .to_vec();
        // Left out with the workload, its sets say nothing.
        let mut taken = workload_at("dev-env", "vm-2", "a", &["10.42.2.2"]);
        taken.owner = Some("user:alice".parse().unwrap());
        taken.permission_sets = vec!["web".into()];
        let compiled = compile(CHOOSING, &[a, taken], None).unwrap();
        assert_eq!(
            compiled.added,
            [("a".to_owned(), "dev-env/vm-1".to_owned())]
        );
        assert_eq!(compiled.skipped.len(), 1);
        let warnings: Vec<(&str, &str)> = compiled
            .warnings
            .iter()
            .map(|(w, r)| (w.as_str(), r.as_str()))
            .collect();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        // Not the owner's to choose, though an additional group's; nowhere; not a name.
        for (set, reason) in [
            ("web", "not among user:alice's selectable_permission_sets"),
            (
                "missing",
                "not among user:alice's selectable_permission_sets",
            ),
            ("\"Bad Name\"", "is not a permission set's name"),
        ] {
            assert!(
                warnings
                    .iter()
                    .any(|(w, r)| *w == "dev-env/vm-1" && r.contains(set) && r.contains(reason)),
                "{set}: {warnings:?}"
            );
        }
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        assert_eq!(
            definitions.environments[0].permission_sets,
            [
                PermissionSetId::new("tot").unwrap(),
                PermissionSetId::new("builtin:github-read").unwrap()
            ]
        );
    }

    #[test]
    fn a_workload_tags_its_node_with_the_tags_proxybox_gives_and_no_others() {
        let tags = EnvironmentTags::new(
            "tag:mondenkind-env",
            "tag:mondenkind",
            ["tag:team-a".to_owned(), "tag:db-reader".to_owned()],
        );
        // Tags alone ask for a node, named after the environment.
        let mut tagged = workload_at("dev-env", "vm-1", "dev", &["10.42.2.1"]);
        tagged.forwards = Vec::new();
        tagged.tailnet_tags = [
            "tag:team-a",
            "tag:team-b",
            "tag:MondenKind",
            "tag:Bad Tag",
            "tag:Team-A",
        ]
        .map(str::to_owned)
        .to_vec();
        let compiled = compile(BASE, std::slice::from_ref(&tagged), Some(&tags)).unwrap();
        assert_eq!(
            compiled.added,
            [("dev".to_owned(), "dev-env/vm-1".to_owned())]
        );
        let warnings: Vec<&str> = compiled.warnings.iter().map(|(_, r)| r.as_str()).collect();
        assert_eq!(
            warnings,
            [
                "tag tag:team-b is not among [tailscale] environment_extra_tags (mondenkind/tailnet-tags); left out",
                "tag tag:mondenkind is ProxyBox's own ([tailscale] tag), not an environment's (mondenkind/tailnet-tags); left out",
                "\"tag:Bad Tag\" is not a tag: the name after tag: may hold only letters, digits and dashes (mondenkind/tailnet-tags); left out",
            ]
        );
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let node = &definitions.nodes[&EnvironmentId::new("dev").unwrap()];
        assert_eq!(node.hostname, "dev");
        assert_eq!(
            node.tags,
            std::collections::BTreeSet::from(["tag:team-a".to_owned()])
        );
        assert!(tags.check(&definitions.nodes).is_ok());

        // Without [tailscale], no tag is given; the node is still asked for.
        let compiled = compile(BASE, std::slice::from_ref(&tagged), None).unwrap();
        assert_eq!(compiled.warnings.len(), 5, "{:?}", compiled.warnings);
        assert!(
            compiled.warnings[0]
                .1
                .contains("there is no [tailscale] section")
        );
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        assert!(
            definitions.nodes[&EnvironmentId::new("dev").unwrap()]
                .tags
                .is_empty()
        );

        // A file whose own environments name a tag not given is the operator's to mend.
        let error = compile(
            &format!("{BASE}[environments.tagged]\nowner = \"user:alice\"\naddresses = [\"10.0.0.8/32\"]\n\
                      tailnet = {{ hostname = \"tagged\", tags = [\"tag:team-b\"] }}\n"),
            &[],
            Some(&tags),
        )
        .unwrap_err();
        assert!(matches!(error, CompileError::NodeTag(_)), "{error}");
        assert_eq!(
            error.to_string(),
            "the definitions file: environment tagged: tag tag:team-b is not among [tailscale] environment_extra_tags"
        );
    }

    #[test]
    fn a_shared_namespace_takes_the_owner_and_groups_from_the_annotations() {
        const SHARED: &str = "[users.alice]\nkubernetes_namespaces = [\"dev-env\"]\n\
                              [users.bob]\n\
                              [groups.infra]\nkubernetes_namespaces = [\"dev-env\"]\nmembers = [\"alice\"]\n\
                              [groups.ops]\nkubernetes_namespaces = [\"dev-env\"]\nmembers = [\"alice\"]\n\
                              [groups.data]\nmembers = [\"bob\"]\n";
        let mut infras = workload_at("dev-env", "vm-1", "dev", &["10.42.2.1"]);
        infras.owner = Some("group:infra".parse().unwrap());
        infras.additional_groups = vec![GroupId::new("ops").unwrap()];
        let unnamed = workload_at("dev-env", "vm-2", "anon", &["10.42.2.2"]);
        let mut stranger = workload_at("dev-env", "vm-3", "stranger", &["10.42.2.3"]);
        stranger.owner = Some("user:bob".parse().unwrap());
        let mut wrong_group = workload_at("dev-env", "vm-4", "wrong", &["10.42.2.4"]);
        wrong_group.owner = Some("user:alice".parse().unwrap());
        wrong_group.additional_groups = vec![GroupId::new("data").unwrap()];
        let compiled = compile(SHARED, &[infras, unnamed, stranger, wrong_group], None).unwrap();
        assert_eq!(
            compiled.added,
            [("dev".to_owned(), "dev-env/vm-1".to_owned())]
        );
        let reasons: Vec<&str> = compiled.skipped.iter().map(|(_, r)| r.as_str()).collect();
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("claimed by 3 principals")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("user:bob does not claim")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("group:data does not claim")),
            "{reasons:?}"
        );
        let definitions = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let dev = definitions
            .environments
            .iter()
            .find(|e| e.id.as_str() == "dev")
            .unwrap();
        assert_eq!(dev.owner, "group:infra".parse().unwrap());
        assert!(
            dev.additional_groups
                .contains(&GroupId::new("ops").unwrap())
        );
    }

    #[test]
    fn groups_a_principal_draws_on_take_no_claim_and_no_annotation() {
        // notes claims no namespace. alice draws on it, and so does the agent's group.
        const DRAWN: &str = "[permission_sets.notes]\ndomains = [\"notes.example.com\"]\n\
                             [users.alice]\nkubernetes_namespaces = [\"dev-env\"]\nadditional_groups = [\"notes\"]\n\
                             [groups.agent-a]\nkubernetes_namespaces = [\"dev-env\"]\nmembers = [\"alice\"]\nadditional_groups = [\"notes\"]\n\
                             [groups.notes]\npermission_sets = [\"notes\"]\n";
        let mut mine = workload_at("dev-env", "vm-1", "dev", &["10.42.2.1"]);
        mine.owner = Some("user:alice".parse().unwrap());
        let mut agent = workload_at("dev-env", "vm-2", "agent", &["10.42.2.2"]);
        agent.owner = Some("group:agent-a".parse().unwrap());
        // What a VM names is its maker's word, and still takes the group's claim.
        let mut named = workload_at("dev-env", "vm-3", "named", &["10.42.2.3"]);
        named.owner = Some("user:alice".parse().unwrap());
        named.additional_groups = vec![GroupId::new("notes").unwrap()];
        let compiled = compile(DRAWN, &[mine, agent, named], None).unwrap();
        assert_eq!(
            compiled.added,
            [
                ("agent".to_owned(), "dev-env/vm-2".to_owned()),
                ("dev".to_owned(), "dev-env/vm-1".to_owned()),
            ]
        );
        assert_eq!(compiled.skipped.len(), 1, "{:?}", compiled.skipped);
        assert!(
            compiled.skipped[0]
                .1
                .contains("group:notes does not claim namespace dev-env"),
            "{:?}",
            compiled.skipped
        );

        let policy = DefinitionsFile::parse(&compiled.text)
            .unwrap()
            .into_definitions()
            .unwrap()
            .policy()
            .unwrap();
        let notes = GroupId::new("notes").unwrap();
        for id in ["dev", "agent"] {
            let environment = policy
                .environment(&EnvironmentId::new(id).unwrap())
                .unwrap();
            assert!(environment.additional_groups.is_empty(), "{id}");
            assert_eq!(
                policy.groups(environment),
                std::collections::BTreeSet::from([notes.clone()]),
                "{id}"
            );
            assert!(
                policy
                    .check_domain(
                        &environment.id,
                        &mondenkind_core::DomainName::parse("notes.example.com").unwrap(),
                        jiff::Timestamp::now(),
                    )
                    .is_allowed(),
                "{id}"
            );
        }
    }

    fn config_map(definitions: Option<&str>, configuration: &str) -> ConfigMap {
        let mut data = BTreeMap::from([("proxybox.toml".to_owned(), configuration.to_owned())]);
        if let Some(definitions) = definitions {
            data.insert("definitions.toml".to_owned(), definitions.to_owned());
        }
        ConfigMap {
            data: Some(data),
            ..ConfigMap::default()
        }
    }

    #[test]
    fn the_definitions_are_the_config_maps_key_of_the_files_name() {
        let both = config_map(Some("[users.alice]\n"), "[dns]\n");
        assert_eq!(
            definitions_in(&both, "definitions.toml"),
            Some("[users.alice]\n")
        );
        assert_eq!(definitions_in(&both, "other.toml"), None);
        assert_eq!(
            definitions_in(&config_map(None, "[dns]\n"), "definitions.toml"),
            None
        );
        assert_eq!(
            definitions_in(&ConfigMap::default(), "definitions.toml"),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_config_map_has_changed_once_its_definitions_have() {
        use futures_util::stream;

        // Whether `until_changed` is still waiting after the events, with nothing after them.
        let waits = |events: Vec<Result<Option<ConfigMap>, watcher::Error>>| async move {
            let events = stream::iter(events).chain(stream::pending());
            tokio::time::timeout(
                Duration::from_secs(600),
                until_changed(
                    events,
                    "mondenkind/proxybox-config",
                    "definitions.toml",
                    "A",
                ),
            )
            .await
            .is_err()
        };
        // The definitions as read, whatever changes beside them, and a watch that fails for a
        // while: nothing to start over for.
        assert!(
            waits(vec![
                Ok(Some(config_map(Some("A"), "x"))),
                Ok(Some(config_map(Some("A"), "y"))),
                Err(watcher::Error::NoResourceVersion),
                Ok(Some(config_map(Some("A"), "y"))),
            ])
            .await
        );
        // Other definitions, none, or no ConfigMap any more: the caller starts over, and
        // reading it again says what is wrong.
        assert!(
            !waits(vec![
                Ok(Some(config_map(Some("A"), "x"))),
                Ok(Some(config_map(Some("B"), "x"))),
            ])
            .await
        );
        assert!(!waits(vec![Ok(Some(config_map(None, "x")))]).await);
        assert!(!waits(vec![Ok(None)]).await);
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_namespace_to_follow_it_waits_for_the_definitions_or_the_resync() {
        use futures_util::stream;

        // Nothing is ever applied: no workload comes or goes.
        let apply = async |_: &Compiled| -> Result<(), AdminError> { panic!("nothing to apply") };
        let compile =
            |_: &[Workload]| -> Result<Compiled, CompileError> { panic!("nothing to compile") };
        let resync = Duration::from_secs(60);
        // No namespace claimed: the cluster says nothing, and is done at once. The definitions
        // are read again after the resync, not straight away and over and over.
        let started = tokio::time::Instant::now();
        follow(
            stream::empty::<ClusterEvent>(),
            apply,
            std::future::pending(),
            resync,
            listed(vec![]),
            compile,
        )
        .await
        .unwrap();
        assert_eq!(started.elapsed(), resync);
        // Or when they change, whenever that is.
        let started = tokio::time::Instant::now();
        follow(
            stream::empty::<ClusterEvent>(),
            apply,
            tokio::time::sleep(Duration::from_secs(5)),
            resync,
            listed(vec![]),
            compile,
        )
        .await
        .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    // ---- following the cluster ----

    /// `object` with `status.<field>` set to `value`.
    fn with_status(
        mut object: DynamicObject,
        field: &str,
        value: serde_json::Value,
    ) -> DynamicObject {
        object.data["status"][field] = value;
        object
    }

    #[test]
    fn a_namespace_listed_afresh_keeps_its_objects_until_the_listing_is_done() {
        let dev = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.1"]);
        let two = vmi(
            "dev-env",
            "vm-2",
            &[(ENVIRONMENT_LABEL, "two")],
            &[],
            &["10.42.0.2"],
        );
        let ops = vmi(
            "ops-env",
            "vm-1",
            &[(ENVIRONMENT_LABEL, "ops")],
            &[],
            &["10.42.1.1"],
        );
        let names = |cluster: &Cluster| {
            cluster
                .workloads()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        let mut cluster = Cluster::listed([dev, ops.clone()]);
        assert!(!cluster.take("dev-env", Event::Init));
        assert!(!cluster.take("dev-env", Event::InitApply(two.clone())));
        assert_eq!(names(&cluster), ["dev-env/vm-1", "ops-env/vm-1"]);
        // What the listing did not find is gone; the other namespace stays as it was.
        assert!(cluster.take("dev-env", Event::InitDone));
        assert_eq!(names(&cluster), ["dev-env/vm-2", "ops-env/vm-1"]);
        assert!(cluster.take("ops-env", Event::Delete(ops)));
        assert_eq!(names(&cluster), ["dev-env/vm-2"]);
        let moved = vmi(
            "dev-env",
            "vm-2",
            &[(ENVIRONMENT_LABEL, "two")],
            &[],
            &["10.42.0.3"],
        );
        assert!(cluster.take("dev-env", Event::Apply(moved)));
        assert_eq!(
            cluster.workloads()[0].addresses,
            ["10.42.0.3".parse::<IpAddr>().unwrap()]
        );
    }

    /// What `follow` starts from when `run` has listed `objects` and applied what they make of
    /// `BASE`.
    fn listed(objects: Vec<DynamicObject>) -> Following {
        let cluster = Cluster::listed(objects);
        let compiled = compile(BASE, &cluster.workloads(), None).unwrap();
        Following {
            cluster,
            reported: Reported::of(&compiled),
            answered: Some(compiled.text),
        }
    }

    fn transport_error() -> AdminError {
        AdminError::Transport {
            address: "127.0.0.1:1".parse().unwrap(),
            source: "connection refused".into(),
        }
    }

    fn failure() -> AdminError {
        AdminError::Failed {
            status: http::StatusCode::INTERNAL_SERVER_ERROR,
            message: "the definitions could not be saved".into(),
        }
    }

    /// Follows `dev-env` from `state` for `time`, its watch giving each of `events` that many
    /// milliseconds after the start. Returns what ProxyBox was given, and when; `answer` says
    /// how it answers the n-th time (from 0).
    async fn follow_events(
        state: Following,
        events: Vec<(u64, Event<DynamicObject>)>,
        time: Duration,
        answer: impl Fn(usize) -> Result<(), AdminError>,
    ) -> Vec<(Duration, String)> {
        let start = Instant::now();
        let events = futures_util::stream::iter(events)
            .then(move |(at, event)| async move {
                tokio::time::sleep_until(start + Duration::from_millis(at)).await;
                ("dev-env".to_owned(), Ok::<_, watcher::Error>(event))
            })
            .chain(futures_util::stream::pending())
            .boxed();
        let mut given = Vec::new();
        let following = follow(
            events,
            async |compiled: &Compiled| {
                given.push((start.elapsed(), compiled.text.clone()));
                answer(given.len() - 1)
            },
            std::future::pending(),
            Duration::from_secs(3600),
            state,
            |workloads| compile(BASE, workloads, None),
        );
        let outcome = tokio::time::timeout(time, following).await;
        assert!(outcome.is_err(), "follow ended: {outcome:?}");
        given
    }

    fn at(given: &[(Duration, String)]) -> Vec<Duration> {
        given.iter().map(|(at, _)| *at).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_is_applied_within_settle_however_many_follow() {
        let vm = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.9"]);
        // The VM comes up, then reports one change after another for three seconds.
        let mut events = vec![(0, Event::Apply(vm.clone()))];
        for n in 1..=30 {
            let news = serde_json::json!({ "id": "ubuntu", "kernelRelease": n });
            events.push((
                n * 100,
                Event::Apply(with_status(vm.clone(), "guestOSInfo", news)),
            ));
        }
        let given =
            follow_events(listed(vec![]), events, Duration::from_secs(10), |_| Ok(())).await;
        // Applied once, without waiting for the reports to stop: they change nothing of the
        // definitions, and are not sent again.
        assert_eq!(at(&given), [SETTLE], "{given:?}");
        assert!(given[0].1.contains("10.42.0.9/32"), "{}", given[0].1);
    }

    #[tokio::test(start_paused = true)]
    async fn what_changed_while_the_watch_listed_is_applied_and_nothing_else() {
        let vm = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.9"]);
        let listing = |vm: &DynamicObject| {
            vec![
                (0, Event::Init),
                (0, Event::InitApply(vm.clone())),
                (0, Event::InitDone),
            ]
        };
        // `run` listed no VM, and one came up before the watch listed the namespace.
        let given = follow_events(
            listed(vec![]),
            listing(&vm),
            Duration::from_secs(10),
            |_| Ok(()),
        )
        .await;
        assert_eq!(at(&given), [SETTLE], "{given:?}");
        assert!(given[0].1.contains("10.42.0.9/32"), "{}", given[0].1);
        // The watch finds what `run` found: ProxyBox has it already.
        let given = follow_events(
            listed(vec![vm.clone()]),
            listing(&vm),
            Duration::from_secs(10),
            |_| Ok(()),
        )
        .await;
        assert!(given.is_empty(), "{given:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn definitions_proxybox_did_not_answer_for_or_failed_to_take_are_tried_again() {
        let vm = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.9"]);
        for error in [transport_error, failure] {
            let given = follow_events(
                listed(vec![]),
                vec![(0, Event::Apply(vm.clone()))],
                Duration::from_secs(10),
                |n| if n == 0 { Err(error()) } else { Ok(()) },
            )
            .await;
            assert_eq!(at(&given), [SETTLE, SETTLE + RETRY], "{given:?}");
            assert_eq!(given[0].1, given[1].1);

            // ProxyBox may have taken what it did not answer for: the cluster as it is by the
            // next try is sent, even when it is what ProxyBox had before.
            let given = follow_events(
                listed(vec![]),
                vec![
                    (0, Event::Apply(vm.clone())),
                    (1000, Event::Delete(vm.clone())),
                ],
                Duration::from_secs(10),
                |n| if n == 0 { Err(error()) } else { Ok(()) },
            )
            .await;
            assert_eq!(at(&given), [SETTLE, SETTLE + RETRY], "{given:?}");
            assert!(given[0].1.contains("10.42.0.9/32"), "{}", given[0].1);
            assert_eq!(given[1].1, listed(vec![]).answered.unwrap());
        }

        // Definitions ProxyBox refused are not sent again before they change.
        let news = serde_json::json!({ "id": "ubuntu" });
        let given = follow_events(
            listed(vec![]),
            vec![
                (0, Event::Apply(vm.clone())),
                (1000, Event::Apply(with_status(vm, "guestOSInfo", news))),
            ],
            Duration::from_secs(10),
            |_| Err(AdminError::Refused("no".into())),
        )
        .await;
        assert_eq!(at(&given), [SETTLE], "{given:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_left_out_is_said_though_proxybox_is_not_asked() {
        // bob claims no namespace: the VM is left out, and the definitions stay as they were.
        let vm = vmi(
            "dev-env",
            "vm-1",
            &[LABEL],
            &[(OWNER_ANNOTATION, "user:bob")],
            &["10.42.0.9"],
        );
        let news = serde_json::json!({ "id": "ubuntu" });
        let log = crate::test_log::capture();
        let given = follow_events(
            listed(vec![]),
            vec![
                (0, Event::Apply(vm.clone())),
                (1000, Event::Apply(with_status(vm, "guestOSInfo", news))),
            ],
            Duration::from_secs(10),
            |_| Ok(()),
        )
        .await;
        let log = log.finish();
        assert!(given.is_empty(), "{given:?}");
        // Once: the VM's news changes nothing of it.
        assert_eq!(
            log.matches("left out: user:bob does not claim namespace dev-env")
                .count(),
            1,
            "{log}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_of_the_definitions_ends_following_though_the_cluster_waits() {
        let vm = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.9"]);
        let events = futures_util::stream::iter([(
            "dev-env".to_owned(),
            Ok::<_, watcher::Error>(Event::Apply(vm)),
        )])
        .chain(futures_util::stream::pending());
        let mut given = 0;
        let started = Instant::now();
        // The definitions (the ConfigMap, say) change before the VM's change is applied: the
        // caller starts over, and applies the cluster as it lists it then.
        follow(
            events,
            async |_: &Compiled| {
                given += 1;
                Ok(())
            },
            tokio::time::sleep(SETTLE / 2),
            Duration::from_secs(3600),
            listed(vec![]),
            |workloads| compile(BASE, workloads, None),
        )
        .await
        .unwrap();
        assert_eq!(started.elapsed(), SETTLE / 2);
        assert_eq!(given, 0);

        // When the watches end, what they said is still applied.
        let vm = vmi("dev-env", "vm-1", &[LABEL], &[], &["10.42.0.9"]);
        let events = futures_util::stream::iter([(
            "dev-env".to_owned(),
            Ok::<_, watcher::Error>(Event::Apply(vm)),
        )]);
        let mut texts = Vec::new();
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            follow(
                events,
                async |compiled: &Compiled| {
                    texts.push(compiled.text.clone());
                    Ok(())
                },
                std::future::pending(),
                Duration::from_secs(3600),
                listed(vec![]),
                |workloads| compile(BASE, workloads, None),
            ),
        )
        .await;
        assert!(outcome.is_err(), "follow ended: {outcome:?}");
        assert_eq!(texts.len(), 1);
        assert!(texts[0].contains("10.42.0.9/32"), "{}", texts[0]);
    }
}
