//! The one ProxyBox behind the local environments: its container, its configuration, and the
//! networks and links between it and them.
//!
//! Every environment has a network of its own that leads nowhere but to ProxyBox: `internal`,
//! so that Docker gives it no way out, and with its gateway `isolated`, so that the bridge has
//! no address on this machine through which an environment would reach what listens here.
//! ProxyBox joins each, and a network of its own with a way out.
//!
//! What an environment sends to the world does not take that network: on a machine that
//! filters its bridges (`net.bridge.bridge-nf-call-iptables`), Docker's rules for an `internal`
//! network drop every packet to an address outside it, on its way to ProxyBox too. So each
//! container has a link of its own to ProxyBox ([`link`]), a pair of interfaces with nothing
//! of this machine's in between, and its default route is there.
//!
//! What environments send to ports 80 and 443 and to the raw TCP range is redirected to
//! ProxyBox's transparent listeners. Links and rules are set from containers that then exit.
//! ProxyBox's ports for this machine (the admin API, and the ones leading to the environments'
//! SSH) are published on the loopback alone, and closed to the environments.
//!
//! A GitHub Enterprise Server (`github_enterprise`) is one of ProxyBox's upstreams: reached at
//! the address it has on this machine, which is often on a private network that ProxyBox
//! reaches no other way, and known by the certificates this machine trusts.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use sha2::Digest;

use super::config::{Config, SLOTS, Slot, Subnet};
use super::state::Environment;
use super::{LocalError, docker};
use crate::client::Client;

/// The label every container, network and volume of `local`'s carries. An environment's
/// containers have its name as the value ([`label_of`]).
pub const LABEL: &str = "dev.mondenkind.local";
/// The label of ProxyBox's container that says what it was started with.
const CONFIG_LABEL: &str = "dev.mondenkind.local.config";
pub const CONTAINER: &str = "mondenkind-local-proxybox";
/// ProxyBox's way out.
const EGRESS: &str = "mondenkind-local-egress";
/// The option of Docker's that gives a bridge network its MTU.
const MTU_OPTION: &str = "com.docker.network.driver.mtu";
/// Keeps ProxyBox's CA, the requests and the record of what was done.
pub const STATE_VOLUME: &str = "mondenkind-local-state";
/// The user of the definitions: whoever runs `mondenkind local`.
pub const USER: &str = "local";
/// Names an image of ProxyBox's to use instead of the release, for trying a build.
const IMAGE_ENV: &str = "MONDENKIND_LOCAL_IMAGE";
const ADMIN_PORT: u16 = 9090;
/// The interface of a container's that leads to ProxyBox.
const LINK: &str = "mondenkind0";
/// How long ProxyBox has to answer once started.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// Where ProxyBox has the certificates the GitHub Enterprise Server's is verified with, this
/// machine's; and its own, where this machine has no bundle of them.
const UPSTREAM_CA: &str = "/etc/mondenkind/github-enterprise-ca.pem";
const OWN_CA: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The label of every container made for the environment `name`, by which they are known from
/// others': no container without it is ever removed.
pub fn label_of(name: &str) -> String {
    format!("{LABEL}={name}")
}

/// The image the rules and links are set from, as the tag it is built under.
fn netfilter_image() -> Result<String, LocalError> {
    const DOCKERFILE: &str = include_str!("images/netfilter.Dockerfile");
    build("netfilter", DOCKERFILE, &[])
}

/// Builds `dockerfile` with `args`, unless it was built before: the tag is made of what it is
/// built from.
pub fn build(name: &str, dockerfile: &str, args: &[(&str, String)]) -> Result<String, LocalError> {
    let tag = image_tag(name, dockerfile, args);
    if docker::has_image(&tag) {
        return Ok(tag);
    }
    eprintln!("mondenkind: building the image {tag} (the first time only)");
    let mut command = vec![
        "build".to_owned(),
        "--tag".to_owned(),
        tag.clone(),
        "--label".to_owned(),
        LABEL.to_owned(),
    ];
    for (key, value) in args {
        command.extend(["--build-arg".to_owned(), format!("{key}={value}")]);
    }
    command.push("-".to_owned());
    docker::visibly(command, Some(dockerfile.as_bytes()))?;
    Ok(tag)
}

fn image_tag(name: &str, dockerfile: &str, args: &[(&str, String)]) -> String {
    let mut from = dockerfile.to_owned();
    for (key, value) in args {
        from.push_str(&format!("\n{key}={value}"));
    }
    format!("mondenkind-local-{name}:{}", &digest(&from)[..12])
}

fn digest(text: &str) -> String {
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Runs `script` as a shell in the network namespace of `container`, allowed to change it,
/// and is gone. `options` are further ones of `docker run`'s. Returns what it printed.
fn in_network_of(container: &str, options: &[&str], script: &str) -> Result<String, LocalError> {
    let image = netfilter_image()?;
    let network = format!("container:{container}");
    let mut command = vec![
        "run",
        "--rm",
        "--interactive",
        "--label",
        LABEL,
        "--network",
        &network,
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_ADMIN",
    ];
    command.extend(options);
    command.extend([&image, "sh", "-eu"]);
    docker::output_with(command, script.as_bytes())
}

/// A new SSH key pair, private and public half.
pub fn ssh_key(comment: &str) -> Result<(String, String), LocalError> {
    let image = netfilter_image()?;
    let both = docker::output([
        "run",
        "--rm",
        "--network",
        "none",
        &image,
        "sh",
        "-euc",
        "ssh-keygen -q -t ed25519 -N '' -C \"$1\" -f /tmp/key && cat /tmp/key /tmp/key.pub",
        "sh",
        comment,
    ])?;
    let (private, public) =
        both.trim_end()
            .rsplit_once('\n')
            .ok_or_else(|| LocalError::Docker {
                command: "ssh-keygen".to_owned(),
                detail: "it printed no key pair".to_owned(),
            })?;
    Ok((format!("{private}\n"), format!("{public}\n")))
}

/// ProxyBox's image: what the environment variable or the configuration names, else the
/// release of this CLI's version.
fn image(config: &Config) -> String {
    std::env::var(IMAGE_ENV)
        .ok()
        .filter(|image| !image.is_empty())
        .or_else(|| config.proxybox_image.clone())
        .unwrap_or_else(|| {
            format!(
                "ghcr.io/nomeaning777/mondenkind:{}",
                env!("CARGO_PKG_VERSION")
            )
        })
}

/// The GitHub Enterprise Server as ProxyBox reaches it.
#[derive(Debug, PartialEq, Eq)]
struct Upstream {
    /// Its host name, which the environments use.
    name: String,
    /// Its address on this machine, IPv4 where it has one.
    address: SocketAddr,
    /// The certificates this machine trusts, PEM; none where it has no bundle of them.
    ca: Option<String>,
}

/// The GitHub Enterprise Server of the configuration, as this machine resolves it now. None
/// where there is none, or it has no address here that ProxyBox can take.
fn upstream(config: &Config) -> Option<Upstream> {
    let host = config.github_enterprise.as_ref()?;
    let addresses: Vec<SocketAddr> = match (host.as_str(), 443).to_socket_addrs() {
        Ok(addresses) => addresses.collect(),
        Err(_) => Vec::new(),
    };
    let Some(address) = reachable(&addresses, config.subnet) else {
        let at = if addresses.is_empty() {
            "has no address here".to_owned()
        } else {
            let ips: Vec<String> = addresses.iter().map(|a| a.ip().to_string()).collect();
            format!(
                "is at {} here, which ProxyBox does not reach",
                ips.join(", ")
            )
        };
        eprintln!(
            "mondenkind: warning: {host}, the github_enterprise, {at}: the environments reach it once `mondenkind local up` is run where it has another address"
        );
        return None;
    };
    let ca = crate::ca::system_bundle().and_then(|path| std::fs::read_to_string(path).ok());
    Some(Upstream {
        name: host.clone(),
        address,
        ca,
    })
}

/// The address of `addresses` that ProxyBox is to reach the server at: the lowest IPv4, so that
/// the order a resolver gives them in does not make ProxyBox anew at every `up`, or the lowest
/// IPv6 where there is no IPv4. Not one ProxyBox refuses (unspecified) or does not reach from
/// its network: this machine's loopback, which is ProxyBox's own there, a multicast or broadcast
/// address, or one of the environments' subnet.
fn reachable(addresses: &[SocketAddr], subnet: Subnet) -> Option<SocketAddr> {
    let usable = addresses
        .iter()
        .copied()
        .filter(|address| match address.ip() {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || subnet.contains(ip))
            }
            IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()),
        });
    let (v4, v6): (Vec<SocketAddr>, Vec<SocketAddr>) = usable.partition(SocketAddr::is_ipv4);
    v4.into_iter().min().or_else(|| v6.into_iter().min())
}

/// `proxybox.toml`. Names are resolved by Docker's resolver, which asks this machine's.
fn configuration(config: &Config, upstream: Option<&Upstream>) -> String {
    let mut text = format!(
        "# Written by `mondenkind local`.\n\
         [dns]\nlisten = [\"0.0.0.0:53\"]\nupstream = [\"127.0.0.11:53\"]\n\n\
         [http]\nlisten = [\"0.0.0.0:3128\"]\n\
         transparent_tls_listen = [\"0.0.0.0:3443\"]\n\
         transparent_http_listen = [\"0.0.0.0:3080\"]\n\n\
         [tcp]\naddresses = \"198.18.0.0/16\"\ntransparent_listen = [\"0.0.0.0:3940\"]\n\n\
         [api]\nlisten = [\"0.0.0.0:8080\"]\nadmin_listen = [\"0.0.0.0:{ADMIN_PORT}\"]\n\n\
         [requests]\npending_timeout = \"30m\"\n\n\
         [state]\npath = \"/var/lib/mondenkind/proxybox.db\"\n",
    );
    for index in 0..SLOTS {
        text.push_str(&format!(
            "\n[[forward]]\nlisten = \"0.0.0.0:{}\"\nto = \"{}:22\"\n",
            config.port(index),
            config.slot(index).environment()
        ));
    }
    if let Some(upstream) = upstream {
        let ca = if upstream.ca.is_some() {
            UPSTREAM_CA
        } else {
            OWN_CA
        };
        text.push_str(&format!(
            "\n[upstreams.github-enterprise]\nname = \"{}\"\naddress = \"{}\"\nca_file = \"{ca}\"\n",
            upstream.name, upstream.address
        ));
    }
    text
}

/// The definitions: one user, who owns every environment and approves for it, and holds the
/// sets and secrets the configuration says. The sets of an environment's repository are chosen
/// for it alone, among those the user may choose; those it makes requestable are the user's.
pub fn definitions(config: &Config, environments: &[Environment]) -> String {
    use toml::{Table, Value};

    let list = |names: &[String]| Value::from(names.to_vec());
    let mut permission_sets = config.all_permission_sets();
    let mut selectable: Vec<String> = Vec::new();
    let mut requestable = config.requestable.clone();
    for environment in environments {
        let Some(applied) = &environment.repository else {
            continue;
        };
        // None has the name of one of the user's (`repository::check`).
        for (name, set) in applied.permission_sets(&environment.name) {
            permission_sets.entry(name).or_insert(set);
        }
        for (names, into) in [
            (applied.granted(&environment.name), &mut selectable),
            (applied.requestable(&environment.name), &mut requestable),
        ] {
            for name in names {
                if !into.contains(&name) {
                    into.push(name);
                }
            }
        }
    }
    let secrets: Table = config
        .all_secrets()
        .into_iter()
        .map(|(name, secret)| {
            let spec = Table::from_iter([
                ("kind".to_owned(), Value::from(secret.kind)),
                ("supplied".to_owned(), Value::from(true)),
            ]);
            (name, Value::from(spec))
        })
        .collect();
    let mut user = Table::from_iter([
        ("permission_sets".to_owned(), list(&config.all_granted())),
        ("requestable_permission_sets".to_owned(), list(&requestable)),
        ("secrets".to_owned(), Value::from(secrets)),
    ]);
    if !selectable.is_empty() {
        user.insert("selectable_permission_sets".to_owned(), list(&selectable));
    }
    let environments: Table = environments
        .iter()
        .map(|environment| {
            let addresses = config.slot(environment.slot).addresses();
            let mut spec = Table::from_iter([
                ("owner".to_owned(), Value::from(format!("user:{USER}"))),
                ("addresses".to_owned(), list(&addresses)),
            ]);
            if let Some(applied) = &environment.repository {
                spec.insert(
                    "permission_sets".to_owned(),
                    list(&applied.granted(&environment.name)),
                );
            }
            (environment.name.clone(), Value::from(spec))
        })
        .collect();
    Table::from_iter([
        ("permission_sets".to_owned(), Value::from(permission_sets)),
        (
            "users".to_owned(),
            Value::from(Table::from_iter([(USER.to_owned(), Value::from(user))])),
        ),
        ("environments".to_owned(), Value::from(environments)),
    ])
    .to_string()
}

/// The rules in ProxyBox's network namespace, the same however often they are set. For
/// connections from the environments' range: ports 80 and 443, the raw TCP range and Cloud
/// SQL's port are led to the transparent listeners; what ProxyBox serves environments is
/// open, and nothing else of it; nothing is forwarded, for anyone. The ports that lead to the
/// environments' SSH listen for every slot, so that ProxyBox need not start anew with each
/// environment: past them, ProxyBox gets to the SSH of those alone that are to answer it.
fn rules(config: &Config, environments: &[Environment]) -> String {
    let answering: String = environments
        .iter()
        .filter(|environment| environment.ssh)
        .map(|environment| {
            format!(
                "-A MONDENKIND-SSH -d {} -j RETURN\n",
                config.slot(environment.slot).environment()
            )
        })
        .collect();
    format!(
        "iptables-restore --noflush <<'RULES'\n\
         *nat\n\
         :MONDENKIND - [0:0]\n\
         -A MONDENKIND -p tcp --dport 443 -j REDIRECT --to-ports 3443\n\
         -A MONDENKIND -p tcp --dport 80 -j REDIRECT --to-ports 3080\n\
         -A MONDENKIND -d 198.18.0.0/16 -p tcp -j REDIRECT --to-ports 3940\n\
         -A MONDENKIND -p tcp --dport 3307 -j REDIRECT --to-ports 3940\n\
         COMMIT\n\
         *filter\n\
         :FORWARD DROP [0:0]\n\
         :MONDENKIND - [0:0]\n\
         :MONDENKIND-SSH - [0:0]\n\
         -A MONDENKIND -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n\
         -A MONDENKIND -p udp --dport 53 -j ACCEPT\n\
         -A MONDENKIND -p tcp -m multiport --dports 53,3080,3128,3443,3940,8080 -j ACCEPT\n\
         -A MONDENKIND -p icmp --icmp-type echo-request -j ACCEPT\n\
         -A MONDENKIND -j DROP\n\
         {answering}\
         -A MONDENKIND-SSH -p tcp -j REJECT --reject-with tcp-reset\n\
         COMMIT\n\
         RULES\n\
         iptables -t nat -C PREROUTING -s {subnet} -j MONDENKIND 2>/dev/null \
         || iptables -t nat -A PREROUTING -s {subnet} -j MONDENKIND\n\
         iptables -C INPUT -s {subnet} -j MONDENKIND 2>/dev/null \
         || iptables -I INPUT -s {subnet} -j MONDENKIND\n\
         iptables -C OUTPUT -d {subnet} -p tcp --dport 22 -j MONDENKIND-SSH 2>/dev/null \
         || iptables -I OUTPUT -d {subnet} -p tcp --dport 22 -j MONDENKIND-SSH\n",
        subnet = config.subnet
    )
}

/// Sets ProxyBox's rules, for the environments as they are now.
pub fn set_rules(config: &Config, environments: &[Environment]) -> Result<(), LocalError> {
    in_network_of(CONTAINER, &[], &rules(config, environments)).map(|_| ())
}

/// Links `container`, one of the environment's in slot `index`, to ProxyBox, and makes that its
/// way out. An earlier link of its is replaced; connections survive that. A container that
/// does not run has no address, and nothing to link.
pub fn link(config: &Config, index: u8, container: &str) -> Result<(), LocalError> {
    let Some(address) = docker::address(container, &network(index))? else {
        return Ok(());
    };
    let (theirs, ours) = link_scripts(container, address, config.slot(index).proxybox());
    // ProxyBox is process 1 of its container, which is how its namespace is named. Where the
    // engine gives every container a user namespace of its own (`userns-remap`), what works on
    // two containers' networks can be in neither's. Elsewhere, `host` is where it is anyway.
    in_network_of(
        container,
        &[
            "--pid",
            &format!("container:{CONTAINER}"),
            "--userns",
            "host",
        ],
        &theirs,
    )?;
    in_network_of(CONTAINER, &[], &ours).map(|_| ())
}

/// What links the container at `address`: first in its network namespace, with ProxyBox's
/// processes in sight, then in ProxyBox's.
///
/// Both ends have the address their side has on the environment's network already, and a route
/// to the other's, so that the two talk over the link alone, whatever the direction: answers
/// over the bridge would be dropped there as well. The route is not left to a peer address:
/// with `arp_ignore` set, which containers take over from the machine, an interface that has
/// one does not answer for its own.
///
/// ProxyBox's end gets its name there, and not before: the one an earlier container had may
/// still be there, since the kernel takes a namespace down some time after its container.
fn link_scripts(container: &str, address: Ipv4Addr, proxybox: Ipv4Addr) -> (String, String) {
    let unnamed = format!("new-{}", &digest(container)[..8]);
    let end = end_of(address);
    // iproute2 looks a process's namespace up in /proc, which takes a capability more than
    // the kernel asks for; BusyBox's `ip` leaves it to the kernel.
    let theirs = format!(
        "ip link delete {LINK} 2>/dev/null || :\n\
         ip link add {LINK} type veth peer name {unnamed}\n\
         busybox ip link set {unnamed} netns 1\n\
         ip link set {LINK} addrgenmode none\n\
         ip address add {address}/32 dev {LINK}\n\
         ip link set {LINK} up\n\
         ip route add {proxybox} dev {LINK} src {address}\n\
         ip route replace default via {proxybox} dev {LINK}\n"
    );
    let ours = format!(
        "ip link delete {end} 2>/dev/null || :\n\
         ip link set {unnamed} name {end}\n\
         ip link set {end} addrgenmode none\n\
         ip address add {proxybox}/32 dev {end}\n\
         ip link set {end} up\n\
         ip route add {address} dev {end} src {proxybox}\n"
    );
    (theirs, ours)
}

/// The name of ProxyBox's end of the link to the container at `address`. The range is a /24,
/// in which the last number tells the addresses apart.
fn end_of(address: Ipv4Addr) -> String {
    format!("env-{}", address.octets()[3])
}

/// Links the containers of `environments` that run and are not linked: every one of them when
/// ProxyBox was started anew, whose links went with the earlier one.
fn link_again(config: &Config, environments: &[Environment]) -> Result<(), LocalError> {
    let links = in_network_of(CONTAINER, &[], "ip -oneline link show up type veth\n")?;
    for environment in environments {
        for container in super::containers(environment)? {
            let address = docker::address(&container, &network(environment.slot))?;
            if address.is_some_and(|address| !has_link(&links, address)) {
                link(config, environment.slot, &container)?;
            }
        }
    }
    Ok(())
}

/// Whether `links`, as `ip -oneline link` lists them, has the one to the container at `address`.
fn has_link(links: &str, address: Ipv4Addr) -> bool {
    let end = end_of(address);
    links
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter_map(|name| name.split('@').next())
        .any(|name| name == end)
}

/// The network of an environment's.
pub fn network(index: u8) -> String {
    format!("mondenkind-local-{index}")
}

/// Makes the network of slot `index`, unless it is there, and has ProxyBox on it.
pub fn connect(config: &Config, index: u8) -> Result<(), LocalError> {
    let name = network(index);
    let slot = config.slot(index);
    if !docker::succeeds(["network", "inspect", &name]) {
        create_network(&name, slot)?;
    }
    if docker::address(CONTAINER, &name)?.is_none() {
        docker::output([
            "network",
            "connect",
            "--ip",
            &slot.proxybox().to_string(),
            &name,
            CONTAINER,
        ])
        .map_err(|error| match error {
            LocalError::Docker { detail, .. } if detail.contains("no configured subnet") => {
                LocalError::OtherSubnet
            }
            other => other,
        })?;
    }
    Ok(())
}

fn create_network(name: &str, slot: Slot) -> Result<(), LocalError> {
    docker::output([
        "network",
        "create",
        "--internal",
        "--ipv6=false",
        "--opt",
        "com.docker.network.bridge.gateway_mode_ipv4=isolated",
        "--subnet",
        &slot.network(),
        "--gateway",
        &slot.gateway().to_string(),
        "--ip-range",
        &slot.others(),
        "--label",
        LABEL,
        name,
    ])
    .map(|_| ())
    .map_err(|error| match error {
        LocalError::Docker { detail, .. } if detail.contains("overlaps") => LocalError::Subnet {
            network: slot.network(),
            detail,
        },
        other => other,
    })
}

/// Starts ProxyBox unless it runs with this configuration already, and sets its rules. An
/// earlier one with another configuration is replaced; its state is kept, and the
/// environments there are get connected to the new one.
pub fn start(config: &Config, environments: &[Environment]) -> Result<(), LocalError> {
    let image = image(config);
    if !docker::has_image(&image) {
        docker::visibly(["pull", &image], None)?;
    }
    let id = docker::output(["image", "inspect", "--format", "{{.Id}}", &image])?;
    let upstream = upstream(config);
    let text = configuration(config, upstream.as_ref());
    let ca = upstream.and_then(|upstream| upstream.ca);
    let started_with = digest(&format!("{id}\n{text}\n{}", ca.as_deref().unwrap_or("")));
    let label = docker::output([
        "container",
        "inspect",
        "--format",
        &format!("{{{{index .Config.Labels {CONFIG_LABEL:?}}}}}"),
        CONTAINER,
    ]);
    // While ProxyBox runs, its way out is there: an MTU that cannot be read is an error, which
    // leaves ProxyBox and the environments' connections as they are, and no reason to start it
    // anew.
    if label.ok().as_deref() != Some(&started_with)
        || !docker::is_running(CONTAINER)
        || egress_mtu()? != config.mtu.to_string()
    {
        create(config, &image, &text, ca.as_deref(), &started_with)?;
    }
    // Set again however ProxyBox came to run: a container started again has none of them.
    // Without them nothing is redirected, and an environment reaches only what ProxyBox serves
    // at its address on the network: the resolver, and the proxy for whoever names it, which
    // decide as ever. The rules are first, as they are what keeps an environment that is
    // connected to what ProxyBox serves environments.
    let connected = || {
        set_rules(config, environments)?;
        for environment in environments {
            connect(config, environment.slot)?;
        }
        link_again(config, environments)
    };
    // One that refuses its configuration is gone before its rules are set.
    connected().map_err(|error| ended().unwrap_or(error))
}

/// That ProxyBox was started and runs no more, with what it said last. None while it runs, and
/// where there is no container.
fn ended() -> Option<LocalError> {
    let state = docker::output([
        "container",
        "inspect",
        "--format",
        "{{.State.Running}} {{.Config.Image}}",
        CONTAINER,
    ])
    .ok()?;
    let image = state.strip_prefix("false ")?.to_owned();
    Some(LocalError::Ended {
        image,
        logs: logs(),
    })
}

fn logs() -> String {
    docker::command(["logs", "--tail", "20", CONTAINER])
        .output()
        .map(|output| {
            let text = [output.stdout, output.stderr].concat();
            String::from_utf8_lossy(&text).trim_end().to_owned()
        })
        .unwrap_or_default()
}

fn create(
    config: &Config,
    image: &str,
    configuration: &str,
    ca: Option<&str>,
    started_with: &str,
) -> Result<(), LocalError> {
    let _ = docker::output(["container", "rm", "--force", CONTAINER]);
    make_egress(config.mtu)?;
    docker::output(["volume", "create", "--label", LABEL, STATE_VOLUME])?;
    let last = config.port(SLOTS - 1);
    docker::output([
        "container",
        "create",
        "--name",
        CONTAINER,
        "--label",
        LABEL,
        "--label",
        &format!("{CONFIG_LABEL}={started_with}"),
        "--network",
        EGRESS,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--sysctl",
        "net.ipv4.ip_unprivileged_port_start=0",
        // Nothing is routed through this container, whether or not its rules are set.
        "--sysctl",
        "net.ipv4.ip_forward=0",
        "--volume",
        &format!("{STATE_VOLUME}:/var/lib/mondenkind"),
        "--publish",
        &format!("127.0.0.1::{ADMIN_PORT}"),
        "--publish",
        &format!("127.0.0.1:{0}-{last}:{0}-{last}", config.ssh_port),
        image,
    ])?;
    docker::write(CONTAINER, "/etc/mondenkind/proxybox.toml", configuration)?;
    if let Some(ca) = ca {
        docker::write(CONTAINER, UPSTREAM_CA, ca)?;
    }
    docker::output(["container", "start", CONTAINER])
        .map(|_| ())
        .map_err(|error| match error {
            LocalError::Docker { detail, .. }
                if detail.contains("already allocated") || detail.contains("already in use") =>
            {
                LocalError::Ports {
                    first: config.ssh_port,
                    last,
                    detail,
                }
            }
            other => other,
        })
}

/// The MTU ProxyBox's way out has, as Docker says it. An error where there is no such network,
/// and where Docker could not be asked.
fn egress_mtu() -> Result<String, LocalError> {
    docker::output([
        "network",
        "inspect",
        "--format",
        &format!("{{{{index .Options {MTU_OPTION:?}}}}}"),
        EGRESS,
    ])
}

/// Makes ProxyBox's way out with `mtu` ([`Config::mtu`]), unless it is there with it already.
/// One with another MTU is made anew, as Docker does not change a network's: ProxyBox, which is
/// all there is on it, has to be gone from it first.
fn make_egress(mtu: u16) -> Result<(), LocalError> {
    match egress_mtu() {
        Ok(theirs) if theirs == mtu.to_string() => return Ok(()),
        Ok(_) => {
            docker::output(["network", "rm", EGRESS])?;
        }
        // There is none, as a rule. Where there is one that could not be read, making it fails,
        // and an `up` later makes it once Docker answers.
        Err(_) => {}
    }
    docker::output(egress_options(mtu)).map(|_| ())
}

/// What `docker` makes ProxyBox's way out with. Below 1280 it has no IPv6, which takes 1280 at
/// least: Docker refuses to make it otherwise where its bridges have IPv6 by default.
fn egress_options(mtu: u16) -> Vec<String> {
    let mut options: Vec<String> = ["network", "create", "--label", LABEL, "--opt"]
        .map(str::to_owned)
        .into();
    options.push(format!("{MTU_OPTION}={mtu}"));
    if mtu < 1280 {
        options.push("--ipv6=false".to_owned());
    }
    options.push(EGRESS.to_owned());
    options
}

/// The admin API of the ProxyBox that runs, with its token. The token stays in ProxyBox's
/// volume, which takes Docker to read, and in the memory of whoever asked.
pub fn admin() -> Result<Client, LocalError> {
    if !docker::is_running(CONTAINER) {
        return Err(LocalError::NoProxyBox);
    }
    let token = docker::output([
        "container",
        "exec",
        CONTAINER,
        "cat",
        "/var/lib/mondenkind/admin.token",
    ])?;
    let address = docker::output(["container", "port", CONTAINER, &ADMIN_PORT.to_string()])?;
    let address = address.lines().next().unwrap_or_default();
    let endpoint = format!("http://{address}")
        .parse()
        .map_err(|_| LocalError::Docker {
            command: "docker container port".to_owned(),
            detail: format!("{address:?} is no address"),
        })?;
    Ok(Client::new(endpoint).with_token(&token)?)
}

/// Waits for ProxyBox to answer, and returns its admin API.
pub async fn ready() -> Result<Client, LocalError> {
    let started = Instant::now();
    loop {
        let error = match admin() {
            Ok(client) => match client.approvers_requests(Some("pending")).await {
                Ok(_) => return Ok(client),
                Err(error) => LocalError::from(error),
            },
            Err(error) => error,
        };
        if let Some(ended) = ended() {
            return Err(ended);
        }
        if !docker::is_running(CONTAINER) || started.elapsed() > START_TIMEOUT {
            return Err(LocalError::NotReady {
                detail: error.to_string(),
                logs: logs(),
            });
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Removes ProxyBox and its network; its state with it when `volumes`.
pub fn stop(volumes: bool) -> Result<(), LocalError> {
    let _ = docker::output(["container", "rm", "--force", CONTAINER]);
    let _ = docker::output(["network", "rm", EGRESS]);
    if volumes {
        docker::output(["volume", "rm", "--force", STATE_VOLUME])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_is_built_again_when_what_it_is_built_from_changed() {
        let tag = |dockerfile, uid: &str| image_tag("x", dockerfile, &[("UID", uid.to_owned())]);
        assert_eq!(tag("FROM a", "1000"), tag("FROM a", "1000"));
        assert_ne!(tag("FROM a", "1000"), tag("FROM a", "1001"));
        assert_ne!(tag("FROM a", "1000"), tag("FROM b", "1000"));
        assert!(tag("FROM a", "1000").starts_with("mondenkind-local-x:"));
    }

    #[test]
    fn every_slot_has_a_port_that_leads_to_its_ssh() {
        let text = configuration(&Config::default(), None);
        let parsed: toml::Table = text.parse().unwrap();
        let forwards = parsed["forward"].as_array().unwrap();
        assert_eq!(forwards.len(), usize::from(SLOTS));
        assert_eq!(forwards[1]["listen"].as_str(), Some("0.0.0.0:2201"));
        assert_eq!(forwards[1]["to"].as_str(), Some("10.213.0.19:22"));
    }

    #[test]
    fn a_github_enterprise_server_is_an_upstream_at_its_address_here() {
        let upstream = Upstream {
            name: "ghe.example.com".to_owned(),
            address: "10.1.2.3:443".parse().unwrap(),
            ca: Some("PEM".to_owned()),
        };
        let parsed: toml::Table = configuration(&Config::default(), Some(&upstream))
            .parse()
            .unwrap();
        let declared = &parsed["upstreams"]["github-enterprise"];
        assert_eq!(declared["name"].as_str(), Some("ghe.example.com"));
        assert_eq!(declared["address"].as_str(), Some("10.1.2.3:443"));
        assert_eq!(declared["ca_file"].as_str(), Some(UPSTREAM_CA));
        // With no bundle here, ProxyBox's own authorities.
        let upstream = Upstream {
            ca: None,
            ..upstream
        };
        let parsed: toml::Table = configuration(&Config::default(), Some(&upstream))
            .parse()
            .unwrap();
        assert_eq!(
            parsed["upstreams"]["github-enterprise"]["ca_file"].as_str(),
            Some(OWN_CA)
        );
        let parsed: toml::Table = configuration(&Config::default(), None).parse().unwrap();
        assert!(!parsed.contains_key("upstreams"));
    }

    #[test]
    fn the_server_is_at_the_lowest_address_proxybox_reaches() {
        let subnet = Config::default().subnet;
        let at = |addresses: &[&str]| {
            let addresses: Vec<SocketAddr> = addresses.iter().map(|a| a.parse().unwrap()).collect();
            reachable(&addresses, subnet).map(|a| a.to_string())
        };
        // The lowest IPv4, in whatever order they come.
        let lowest = Some("10.0.0.5:443".to_owned());
        assert_eq!(at(&["10.0.0.9:443", "10.0.0.5:443"]), lowest);
        assert_eq!(at(&["10.0.0.5:443", "10.0.0.9:443"]), lowest);
        assert_eq!(
            at(&["[fd00::1]:443", "10.0.0.9:443"]).as_deref(),
            Some("10.0.0.9:443")
        );
        assert_eq!(
            at(&["[fd00::9]:443", "[fd00::1]:443"]).as_deref(),
            Some("[fd00::1]:443")
        );
        // None that ProxyBox refuses or does not reach.
        for nowhere in [
            "0.0.0.0:443",
            "127.0.0.1:443",
            "127.8.9.1:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "10.213.0.3:443",
            "10.213.0.200:443",
            "[::]:443",
            "[::1]:443",
            "[ff02::1]:443",
        ] {
            assert_eq!(at(&[nowhere]), None, "{nowhere}");
            assert_eq!(
                at(&[nowhere, "10.0.0.9:443"]).as_deref(),
                Some("10.0.0.9:443")
            );
        }
        assert_eq!(at(&[]), None);
        // Next to the environments' subnet is not in it.
        assert_eq!(at(&["10.213.1.3:443"]).as_deref(), Some("10.213.1.3:443"));
    }

    #[test]
    fn the_definitions_grant_the_github_enterprise_server() {
        let config: Config = toml::from_str("github_enterprise = \"ghe.example.com\"\n").unwrap();
        let definitions: toml::Table = definitions(&config, &[]).parse().unwrap();
        let user = &definitions["users"][USER];
        let granted = user["permission_sets"].as_array().unwrap();
        assert_eq!(
            granted.last().and_then(|set| set.as_str()),
            Some("github-enterprise")
        );
        assert_eq!(
            user["secrets"]["github-enterprise"]["kind"].as_str(),
            Some("github-token")
        );
        assert!(definitions["permission_sets"]["github-enterprise"]["includes"].is_array());
    }

    #[test]
    fn the_definitions_have_one_user_whose_environments_are_the_containers() {
        let config: Config = toml::from_str(
            "granted = [\"builtin:github\", \"mine\"]\nrequestable = []\n\
             [permission_sets.mine]\ndomains = [\"example.com\"]\n",
        )
        .unwrap();
        let environments = [Environment::new("app", 0, "/src/app".into())];
        let definitions: toml::Table = definitions(&config, &environments).parse().unwrap();
        let user = &definitions["users"][USER];
        assert_eq!(user["permission_sets"][1].as_str(), Some("mine"));
        assert_eq!(user["secrets"]["github"]["supplied"].as_bool(), Some(true));
        let app = &definitions["environments"]["app"];
        assert_eq!(app["owner"].as_str(), Some("user:local"));
        assert_eq!(app["addresses"][0].as_str(), Some("10.213.0.3/32"));
        assert_eq!(
            definitions["permission_sets"]["mine"]["domains"][0].as_str(),
            Some("example.com")
        );
    }

    #[test]
    fn a_repositorys_sets_are_its_environments_alone() {
        let config: Config = toml::from_str(
            "granted = [\"builtin:github\"]\nrequestable = [\"builtin:rust\"]\n\
             [permission_sets.mine]\ndomains = [\"example.com\"]\n",
        )
        .unwrap();
        let mut app = Environment::new("app", 0, "/src/app".into());
        app.repository = Some(super::super::repository::Applied {
            version: "k7qm2xbd".to_owned(),
            repository: super::super::repository::Repository::parse(
                "granted = [\"docs\", \"builtin:bazel\"]\nrequestable = [\"deploy\", \"builtin:rust\"]\n\
                 [permission_sets.docs]\ndomains = [\"docs.example.com\"]\n\
                 [permission_sets.deploy]\nincludes = [\"docs\"]\n",
            )
            .unwrap(),
        });
        let web = Environment::new("web", 1, "/src/web".into());
        let without: toml::Table = definitions(&config, std::slice::from_ref(&web))
            .parse()
            .unwrap();
        assert!(
            without["users"][USER]
                .get("selectable_permission_sets")
                .is_none()
        );
        let definitions: toml::Table = definitions(&config, &[app, web]).parse().unwrap();
        let user = &definitions["users"][USER];
        let names = |value: &toml::Value| -> Vec<String> {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|name| name.as_str().unwrap().to_owned())
                .collect()
        };
        // What every environment holds is the user's alone.
        assert_eq!(names(&user["permission_sets"]), ["builtin:github"]);
        assert_eq!(
            names(&user["selectable_permission_sets"]),
            ["app--k7qm2xbd--docs", "builtin:bazel"]
        );
        assert_eq!(
            names(&user["requestable_permission_sets"]),
            ["builtin:rust", "app--k7qm2xbd--deploy"]
        );
        let environments = &definitions["environments"];
        assert_eq!(
            names(&environments["app"]["permission_sets"]),
            ["app--k7qm2xbd--docs", "builtin:bazel"]
        );
        assert!(environments["web"].get("permission_sets").is_none());
        let sets = &definitions["permission_sets"];
        assert_eq!(sets["mine"]["domains"][0].as_str(), Some("example.com"));
        assert_eq!(
            sets["app--k7qm2xbd--docs"]["domains"][0].as_str(),
            Some("docs.example.com")
        );
        assert_eq!(
            sets["app--k7qm2xbd--deploy"]["includes"][0].as_str(),
            Some("app--k7qm2xbd--docs")
        );
        assert!(sets.get("docs").is_none());
    }

    #[test]
    fn the_rules_name_the_environments_range() {
        let config: Config = toml::from_str("subnet = \"10.9.8.0/24\"").unwrap();
        let rules = rules(&config, &[]);
        assert!(rules.contains("-A PREROUTING -s 10.9.8.0/24 -j MONDENKIND"));
        assert!(rules.contains("-I INPUT -s 10.9.8.0/24 -j MONDENKIND"));
    }

    #[test]
    fn both_ends_of_a_link_lead_to_the_other_side_alone() {
        let slot = Config::default().slot(1);
        let (theirs, ours) = link_scripts("0123abcd", slot.environment(), slot.proxybox());
        assert!(
            theirs.contains("ip route add 10.213.0.18 dev mondenkind0 src 10.213.0.19\n")
                && theirs.ends_with("ip route replace default via 10.213.0.18 dev mondenkind0\n"),
            "{theirs}"
        );
        assert!(
            ours.ends_with("ip route add 10.213.0.19 dev env-19 src 10.213.0.18\n"),
            "{ours}"
        );
        // The end that is moved has a name no other container's has, and that fits the kernel.
        let (others, _) = link_scripts("4567abcd", slot.environment(), slot.proxybox());
        let moved = |script: &str| {
            let (_, rest) = script.split_once("peer name ").unwrap();
            rest.lines().next().unwrap().to_owned()
        };
        assert_ne!(moved(&theirs), moved(&others));
        assert!(moved(&theirs).len() <= 15);
        assert!(ours.contains(&format!("ip link set {} name env-19\n", moved(&theirs))));
    }

    #[test]
    fn proxybox_goes_out_without_ipv6_below_its_least_mtu() {
        let ipv6 = |mtu| !egress_options(mtu).contains(&"--ipv6=false".to_owned());
        assert!(!ipv6(576));
        assert!(!ipv6(1279));
        // As Docker has it: with IPv6 where its bridges have it by default.
        assert!(ipv6(1280));
        assert!(ipv6(1500));
        assert_eq!(
            egress_options(1200),
            [
                "network",
                "create",
                "--label",
                LABEL,
                "--opt",
                "com.docker.network.driver.mtu=1200",
                "--ipv6=false",
                EGRESS,
            ]
        );
    }

    #[test]
    fn a_link_is_known_by_its_whole_name() {
        let links = "2: eth0@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1280 qdisc noqueue\n\
                     9: env-19@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue\n";
        let config = Config::default();
        assert!(has_link(links, config.slot(1).environment()));
        assert!(!has_link(links, config.slot(0).environment()));
        assert!(!has_link(links, Ipv4Addr::new(10, 213, 0, 1)));
    }

    #[test]
    fn proxybox_gets_to_the_ssh_of_those_alone_that_answer_it() {
        let mut environments = [
            Environment::new("app", 0, "/src/app".into()),
            Environment::new("web", 1, "/src/web".into()),
        ];
        environments[1].ssh = true;
        let rules = rules(&Config::default(), &environments);
        assert!(
            rules.contains(
                "-A MONDENKIND -j DROP\n\
                 -A MONDENKIND-SSH -d 10.213.0.19 -j RETURN\n\
                 -A MONDENKIND-SSH -p tcp -j REJECT --reject-with tcp-reset\n"
            ),
            "{rules}"
        );
        assert!(!rules.contains("10.213.0.3 "), "{rules}");
    }
}
