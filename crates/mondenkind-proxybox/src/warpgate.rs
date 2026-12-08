//! Warpgate, the bastion environments are to log in through over SSH (`[warpgate]`).
//!
//! ProxyBox is to keep a user there for each environment that holds a role (`warpgate` in
//! permission sets), and to take a role away when what gave it ends. What follows from that
//! is Warpgate's to do, so before anything is kept there it is asked which release it is
//! and what the token may do:
//!
//! - From 0.30.2 Warpgate ends the sessions a role let in when the role is taken away or
//!   runs out. Before, they stay open, and access would outlast what gave it.
//! - From 0.30.4 Warpgate keeps a token from changing users who hold admin permissions the
//!   token does not. Before, whoever may edit users may give the administrator a password,
//!   and ProxyBox would hold an administrator's token in all but name.
//! - The token has to hold what the calls need, and is best held to that.
//!
//! None of this stops ProxyBox. A Warpgate that falls short, or does not answer, is one no
//! users are kept at, while the DNS server and the proxies serve as they would without it:
//! a token of Warpgate's always has an end, and a gateway that would not start again once
//! it has passed would take every environment's network with it.
//!
//! Warpgate is called from the host's network, or from ProxyBox's own tailnet node where
//! the section says so (`via_tailnet`): [`FromNode`].

use std::net::IpAddr;
use std::sync::Arc;

use mondenkind_tailnet::{Node, Target};
use mondenkind_warpgate::{Api, ApiError, Dial, Dialed, Dialing, Permissions, Version};

/// Why no users are kept at a Warpgate that answered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unfit {
    /// The token is none it knows: mistyped, taken away, or past its end. Or it is one
    /// Warpgate knows, presented from an address Warpgate has blocked: it blocks an address
    /// for a while after logins from there failed too often, the environments' logins
    /// come from ProxyBox's address as its own calls do, and Warpgate answers a blocked
    /// address as it answers a token it does not know, so that the two cannot be told
    /// apart from here.
    #[error(
        "Warpgate does not take the token: `token_file` has to hold an API token it knows, and one past its end is none. A token it knows is not taken either from an address it has blocked, which it does for a while after logins from that address failed too often: Warpgate's login protection lists the addresses it blocks"
    )]
    Token,
    #[error(
        "Warpgate is {0}, and users are kept only at 0.30.4 or later: older ones leave a session open when its role is taken away, or let the token give an administrator a password"
    )]
    Release(Version),
    /// It says no release at all, as one built outside its repository does (`unknown`).
    #[error(
        "Warpgate calls itself {0:?}, which names no release, and users are kept only at 0.30.4 or later"
    )]
    Nameless(String),
    #[error(
        "the token lacks {}: the admin role of its user at Warpgate has to hold them",
        .0.join(", ")
    )]
    Lacks(Vec<&'static str>),
}

/// A Warpgate users can be kept at, as it answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fit {
    pub version: Version,
    /// What the token may do beyond what is needed of it, by Warpgate's names: nothing
    /// ProxyBox uses, and so nothing whoever gets hold of the token should gain.
    pub beyond: Vec<String>,
    /// Whose the token is: the name of the user at Warpgate that made it, which ProxyBox
    /// is never to remove. None for the token Warpgate was started with, which is no
    /// user's; and from [`judge`], which is not told.
    pub own: Option<String>,
}

/// What asking a Warpgate came to.
#[derive(Debug)]
pub enum Standing {
    Fit(Fit),
    Unfit(Unfit),
    /// Nothing to go by: it was not reached, or what came back was not Warpgate speaking to
    /// a token. No verdict on it, and worth asking again.
    Silent(ApiError),
}

/// Whether a Warpgate of that release, with a token that may do that much, is one to keep
/// users at. The release comes first: an older one is none to keep users at whatever the
/// token may do.
pub fn judge(version: Version, permissions: &Permissions) -> Result<Fit, Unfit> {
    if !(version.ends_sessions_with_their_role() && version.guards_administrators()) {
        return Err(Unfit::Release(version));
    }
    let missing = permissions.missing();
    if !missing.is_empty() {
        return Err(Unfit::Lacks(missing));
    }
    Ok(Fit {
        version,
        beyond: permissions
            .beyond()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        own: None,
    })
}

/// Asks the Warpgate behind `api` which release it is, what the token may do there and
/// whose it is, in one call, and says what that makes of it.
pub async fn ask(api: &Api) -> Standing {
    match api.told().await {
        Ok(told) => match judge(told.version, &told.permissions) {
            Ok(fit) => Standing::Fit(Fit {
                own: told.username,
                ..fit
            }),
            Err(unfit) => Standing::Unfit(unfit),
        },
        Err(ApiError::Unauthorized) => Standing::Unfit(Unfit::Token),
        Err(ApiError::Release(name)) => Standing::Unfit(Unfit::Nameless(name)),
        Err(error) => Standing::Silent(error),
    }
}

/// Opens the connections to Warpgate from a tailnet node, which resolves the name on the
/// tailnet: a MagicDNS name, or one under the tailnet's split DNS. An address is connected
/// to as it is. Whether the node may reach Warpgate there is the tailnet's ACL to say.
pub struct FromNode(Arc<dyn Node>);

impl FromNode {
    pub fn new(node: Arc<dyn Node>) -> Self {
        Self(node)
    }
}

impl Dial for FromNode {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> Dialing<'a> {
        Box::pin(async move {
            let target = match host.parse::<IpAddr>() {
                Ok(address) => Target::Address(address),
                Err(_) => Target::Name(host.to_owned()),
            };
            let stream = self.0.connect(&target, port).await.map_err(|error| {
                std::io::Error::other(format!(
                    "from the tailnet node {}: {error}",
                    self.0.hostname()
                ))
            })?;
            Ok(Box::pin(stream) as Dialed)
        })
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;

    use super::*;

    /// Admin permissions as Warpgate names them: the ones the calls need, and others.
    const OTHERS: [&str; 3] = ["config_edit", "sessions_view", "targets_edit"];

    fn holding<'a>(names: impl IntoIterator<Item = &'a str>) -> Permissions {
        Permissions::new(names)
    }

    #[test]
    fn a_warpgate_is_judged_by_its_release_first_and_then_by_its_token() {
        let exact = holding(Permissions::NEEDED);
        // 0.30.4 is the first to keep users at, and what the messages name: the release
        // before it does not guard its administrators, the ones before 0.30.2 leave
        // sessions open besides.
        let fit = judge(Version::new(0, 30, 4), &exact).unwrap();
        assert_eq!(
            fit,
            Fit {
                version: Version::new(0, 30, 4),
                beyond: Vec::new(),
                own: None,
            }
        );
        assert!(judge(Version::new(0, 31, 0), &exact).is_ok());
        assert!(judge(Version::new(1, 0, 0), &exact).is_ok());
        for old in [(0, 30, 3), (0, 30, 2), (0, 30, 1), (0, 30, 0), (0, 29, 1)] {
            let old = Version::new(old.0, old.1, old.2);
            assert_eq!(judge(old, &exact), Err(Unfit::Release(old)));
        }
        assert_eq!(
            Unfit::Release(Version::new(0, 29, 1)).to_string(),
            "Warpgate is 0.29.1, and users are kept only at 0.30.4 or later: older ones leave a session open when its role is taken away, or let the token give an administrator a password"
        );

        // A token that lacks something: named, in the order the needs are listed.
        let reader = holding(["sessions_view", "users_edit"]);
        let lacks = judge(Version::new(0, 30, 4), &reader).unwrap_err();
        assert_eq!(
            lacks,
            Unfit::Lacks(vec!["users_create", "access_roles_assign", "users_delete"])
        );
        assert_eq!(
            lacks.to_string(),
            "the token lacks users_create, access_roles_assign, users_delete: the admin role of its user at Warpgate has to hold them"
        );
        // An old release is said first, whatever its token lacks.
        let old = Version::new(0, 29, 1);
        assert_eq!(judge(old, &reader), Err(Unfit::Release(old)));

        // A token that may do more is still one to keep users with, and what it holds
        // beyond is named.
        let everything = holding(Permissions::NEEDED.into_iter().chain(OTHERS));
        let fit = judge(Version::new(0, 30, 4), &everything).unwrap();
        assert_eq!(fit.beyond, OTHERS);
    }

    /// A Warpgate that calls itself `said` to the tokens it knows: `exact` holds what the
    /// calls need, `everything` more, `reader` less. To any other it says nothing of
    /// itself, as the real one does.
    async fn warpgate(said: &'static str) -> String {
        let info = move |headers: HeaderMap| async move {
            let token = headers
                .get("x-warpgate-token")
                .and_then(|token| token.to_str().ok())
                .unwrap_or_default();
            let held: Option<Vec<&str>> = match token {
                "exact" => Some(Permissions::NEEDED.to_vec()),
                "everything" => Some(Permissions::NEEDED.into_iter().chain(OTHERS).collect()),
                "reader" => Some(vec!["sessions_view", "users_edit"]),
                _ => None,
            };
            let permissions = held.as_ref().map(|held| {
                Permissions::NEEDED
                    .into_iter()
                    .chain(OTHERS)
                    .map(|name| (name, held.contains(&name)))
                    .collect::<std::collections::BTreeMap<_, _>>()
            });
            // `exact` is a token of the user `mondenkind`'s; the others are nobody's, as
            // the one Warpgate is started with.
            let username = (token == "exact").then_some("mondenkind");
            axum::Json(serde_json::json!({
                "version": held.map(|_| said),
                "username": username,
                "admin_permissions": permissions,
                "ports": {},
            }))
        };
        serve(Router::new().route("/@warpgate/api/info", get(info))).await
    }

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{address}")
    }

    async fn asked(base: &str, token: &str) -> Standing {
        ask(&Api::new(base, token).unwrap()).await
    }

    /// A Warpgate that lives on the tailnet is called from the node, by the name it has
    /// there, which the host's network knows nothing of.
    #[tokio::test]
    async fn a_warpgate_on_the_tailnet_is_called_from_the_node() {
        use mondenkind_tailnet::fake::FakeTailnet;
        use mondenkind_tailnet::{NodeConfig, Tailnet};

        let base = warpgate("v0.30.4").await;
        let served: std::net::SocketAddr = base.trim_start_matches("http://").parse().unwrap();
        let tailnet = FakeTailnet::new();
        tailnet.add_service("warpgate.tail1234.ts.net", 8888, served);
        let peer = tailnet.add_peer("warpgate", &["tag:bastion"]);
        tailnet.add_service("warpgate", 443, served);
        let node = tailnet
            .join(
                NodeConfig {
                    hostname: "proxybox".into(),
                    tags: vec![],
                    ephemeral: true,
                    control_url: None,
                    udp_port: None,
                    static_endpoints: Vec::new(),
                    exit_node: None,
                    exact_tags: false,
                },
                None,
            )
            .await
            .unwrap();
        let through = |base: String| {
            Api::new(base, "exact")
                .unwrap()
                .through(Arc::new(FromNode::new(node.clone())))
        };

        // By its MagicDNS name, and by its tailnet address.
        let at_the_name = through("http://warpgate.tail1234.ts.net:8888".to_owned());
        let at_the_address = through(format!("http://[{}]:443", peer.ipv6));
        for api in [at_the_name, at_the_address] {
            let standing = ask(&api).await;
            assert!(
                matches!(&standing, Standing::Fit(fit) if fit.own.as_deref() == Some("mondenkind")),
                "{standing:?}"
            );
        }

        // A name the tailnet does not know is no verdict, and the node says why.
        let standing = ask(&through("http://elsewhere.tail1234.ts.net:8888".to_owned())).await;
        let Standing::Silent(error) = standing else {
            panic!("{standing:?}");
        };
        let said = error.to_string();
        assert!(
            said.contains("from the tailnet node proxybox") && said.contains("elsewhere"),
            "{said}"
        );
    }

    #[tokio::test]
    async fn asking_says_whether_users_can_be_kept_there() {
        let base = warpgate("v0.30.4").await;
        // With whose the token is, where it is a user's: that user is ProxyBox's way in.
        let standing = asked(&base, "exact").await;
        let exact = Fit {
            version: Version::new(0, 30, 4),
            beyond: Vec::new(),
            own: Some("mondenkind".to_owned()),
        };
        assert!(
            matches!(&standing, Standing::Fit(fit) if *fit == exact),
            "{standing:?}"
        );
        let standing = asked(&base, "everything").await;
        assert!(
            matches!(&standing, Standing::Fit(fit) if fit.beyond == OTHERS && fit.own.is_none()),
            "{standing:?}"
        );
        let standing = asked(&base, "reader").await;
        assert!(
            matches!(&standing, Standing::Unfit(Unfit::Lacks(lacks)) if lacks == &["users_create", "access_roles_assign", "users_delete"]),
            "{standing:?}"
        );
        // A token it does not know is a verdict too: it answered.
        let standing = asked(&base, "mistyped").await;
        assert!(
            matches!(standing, Standing::Unfit(Unfit::Token)),
            "{standing:?}"
        );

        // A release from before, and a build between two releases, which counts
        // as the one it is named after.
        for (said, release) in [
            ("v0.29.1", (0, 29, 1)),
            ("v0.30.3-53-g5b247cbb", (0, 30, 3)),
        ] {
            let standing = asked(&warpgate(said).await, "exact").await;
            let release = Version::new(release.0, release.1, release.2);
            assert!(
                matches!(&standing, Standing::Unfit(Unfit::Release(found)) if *found == release),
                "{said}: {standing:?}"
            );
        }
        // One that does not say which release it is.
        let standing = asked(&warpgate("unknown").await, "exact").await;
        assert!(
            matches!(&standing, Standing::Unfit(Unfit::Nameless(name)) if name == "unknown"),
            "{standing:?}"
        );
        // To a token it does not know it says the same of itself as any other: nothing.
        let standing = asked(&warpgate("unknown").await, "mistyped").await;
        assert!(
            matches!(standing, Standing::Unfit(Unfit::Token)),
            "{standing:?}"
        );
    }

    #[tokio::test]
    async fn no_answer_to_go_by_is_no_verdict() {
        // Nobody listens.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let standing = asked(&format!("http://{address}"), "exact").await;
        assert!(
            matches!(&standing, Standing::Silent(ApiError::Transport(_))),
            "{standing:?}"
        );

        // Something answers that is not Warpgate, or Warpgate is not well.
        let pages = Router::new().route("/@warpgate/api/info", get(|| async { "<html>" }));
        let standing = asked(&serve(pages).await, "exact").await;
        assert!(
            matches!(&standing, Standing::Silent(ApiError::Answer(_))),
            "{standing:?}"
        );
        for status in [StatusCode::BAD_GATEWAY, StatusCode::NOT_FOUND] {
            let failing =
                Router::new().route("/@warpgate/api/info", get(move || async move { status }));
            let standing = asked(&serve(failing).await, "exact").await;
            assert!(
                matches!(&standing, Standing::Silent(ApiError::Refused { status: said, .. }) if *said == status.as_u16()),
                "{standing:?}"
            );
        }
        // 401 is what Warpgate's administrators' API says to a token it does not take.
        let refusing = Router::new().route(
            "/@warpgate/api/info",
            get(|| async { StatusCode::UNAUTHORIZED }),
        );
        let standing = asked(&serve(refusing).await, "exact").await;
        assert!(
            matches!(standing, Standing::Unfit(Unfit::Token)),
            "{standing:?}"
        );
    }
}
