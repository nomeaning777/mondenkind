//! End to end: an environment reaching a declared upstream through ProxyBox's forward proxy,
//! from the client's TLS, which ProxyBox's authority verifies, to an origin whose certificate
//! a private authority signed, at the address the configuration says.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::rr::RecordType;
use http::{Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use mondenkind_http::HttpProxy;
use mondenkind_tls::Authority;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

use crate::env_log::{EnvLog, Outcome, What};
use crate::http::{Dial, PolicyConnectHandler};
use crate::resolve::tests::{FakeResolver, a, answer};
use crate::upstreams::Upstreams;

pub(crate) const IO: Duration = Duration::from_secs(10);
pub(crate) const KUBE: &str = "kubernetes.mondenkind.internal";
/// Where the configuration says the API server is: a private address, which nothing but
/// the declaration reaches.
pub(crate) const KUBE_AT: &str = "10.43.0.1:6443";

pub(crate) type Body = BoxBody<Bytes, Infallible>;

pub(crate) fn full(text: impl Into<Bytes>) -> Body {
    Full::new(text.into()).boxed()
}

/// What the origin saw of a request.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) sni: Option<String>,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) authorization: Option<String>,
    /// What the request asked to switch to.
    pub(crate) upgrade: Option<String>,
}

/// How the origin answers a request, given what it saw of it.
pub(crate) type Answer = Arc<dyn Fn(Request<Incoming>) -> Response<Body> + Send + Sync>;

pub(crate) struct Origin {
    pub(crate) address: SocketAddr,
    pub(crate) seen: Arc<Mutex<Vec<Seen>>>,
}

/// An origin over HTTPS and HTTP/1.1, whose certificate `authority` signs for whatever name
/// the client sends; answering with `answer`, or `hello <path>`.
pub(crate) async fn origin(authority: &Arc<Authority>, answer: Option<Answer>) -> Origin {
    origin_presenting((*authority.server_config().unwrap()).clone(), answer).await
}

/// As [`origin`], presenting what `tls` does.
pub(crate) async fn origin_presenting(
    mut tls: rustls::ServerConfig,
    answer: Option<Answer>,
) -> Origin {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_by = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen, answer) = (acceptor.clone(), seen_by.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let sni = stream.get_ref().1.server_name().map(str::to_owned);
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    seen.lock().unwrap().push(Seen {
                        sni: sni.clone(),
                        method: request.method().to_string(),
                        path: request.uri().path().to_owned(),
                        authorization: request
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                        upgrade: request
                            .headers()
                            .get(http::header::UPGRADE)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                    });
                    let response = match &answer {
                        Some(answer) => answer(request),
                        None => Response::new(full(format!("hello {}", request.uri().path()))),
                    };
                    async move { Ok::<_, Infallible>(response) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    Origin { address, seen }
}

/// Connects every address at `to`, noting the ones asked for.
pub(crate) struct To {
    to: SocketAddr,
    dialed: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Dial for To {
    async fn dial(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        self.dialed.lock().unwrap().push(address);
        TcpStream::connect(self.to).await
    }
}

pub(crate) struct Proxy {
    pub(crate) address: SocketAddr,
    /// ProxyBox's authority, which the client trusts.
    pub(crate) authority: Arc<Authority>,
    /// Where ProxyBox connected, as it asked to.
    pub(crate) dialed: Arc<Mutex<Vec<SocketAddr>>>,
    pub(crate) log: Arc<EnvLog>,
}

/// ProxyBox's forward proxy, on the policy of `definitions`, with `upstreams` declared; every
/// connection it makes goes to `origin`, and every public name resolves to a public address.
/// The environment is this machine, 127.0.0.1. `with` adds to the handler.
pub(crate) async fn proxy_with(
    definitions: &str,
    upstreams: Upstreams,
    origin: SocketAddr,
    with: impl FnOnce(
        PolicyConnectHandler<FakeResolver, To>,
        crate::SharedPolicy,
    ) -> PolicyConnectHandler<FakeResolver, To>,
) -> Proxy {
    let definitions = crate::definitions::DefinitionsFile::parse(definitions)
        .unwrap()
        .into_definitions()
        .unwrap();
    let policy = crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
    let resolver = FakeResolver::new([(
        RecordType::A,
        Ok(answer(vec![a(
            "anything.",
            Ipv4Addr::new(93, 184, 216, 34),
        )])),
    )]);
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let dial = To {
        to: origin,
        dialed: dialed.clone(),
    };
    let authority = Arc::new(Authority::ephemeral().unwrap());
    let log = Arc::new(EnvLog::new());
    let handler = PolicyConnectHandler::with_dial(policy.clone(), resolver, dial)
        .with_upstreams(Arc::new(upstreams))
        .with_env_log(log.clone());
    let handler = with(handler, policy).with_tls(
        authority.server_config().unwrap(),
        Arc::new(crate::github::tests::test_minter()),
    );
    let proxy = HttpProxy::new(handler, mondenkind_http::upstream_tls_config().unwrap());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { proxy.serve(listener).await });
    Proxy {
        address,
        authority,
        dialed,
        log,
    }
}

pub(crate) async fn proxy(definitions: &str, upstreams: Upstreams, origin: SocketAddr) -> Proxy {
    proxy_with(definitions, upstreams, origin, |handler, _| handler).await
}

/// `kubernetes` at [`KUBE`], the API server at [`KUBE_AT`], known by the certificate of
/// `ca` (a file) for `kubernetes.default.svc`; and more sections, as written.
pub(crate) fn upstreams(ca: &std::path::Path, more: &str) -> Upstreams {
    let config = crate::config::Config::parse(&format!(
        "[upstreams.kubernetes]\nname = \"{KUBE}\"\naddress = \"{KUBE_AT}\"\nca_file = {ca:?}\nserver_name = \"kubernetes.default.svc\"\n{more}"
    ))
    .unwrap();
    config.check_upstreams().unwrap();
    Upstreams::load(&config.upstreams, |_| None).unwrap()
}

/// The head of a response, up to the blank line.
pub(crate) async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        match timeout(IO, stream.read(&mut byte)).await.unwrap() {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// A `CONNECT` to `host:port`: the stream once the proxy said yes, or what it said.
pub(crate) async fn tunnel(proxy: &Proxy, host: &str, port: u16) -> Result<TcpStream, String> {
    tunnel_from(proxy, Ipv4Addr::LOCALHOST, host, port).await
}

/// As [`tunnel`], from `from`: another environment's address on this machine's loopback.
pub(crate) async fn tunnel_from(
    proxy: &Proxy,
    from: Ipv4Addr,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((from, 0))).unwrap();
    let mut stream = socket.connect(proxy.address).await.unwrap();
    stream
        .write_all(
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    if head.starts_with("HTTP/1.1 200") {
        Ok(stream)
    } else {
        Err(head)
    }
}

/// TLS to `host` through a tunnel, trusting ProxyBox's authority alone, offering `alpn`.
pub(crate) async fn through(
    proxy: &Proxy,
    host: &str,
    alpn: &[&[u8]],
) -> Result<TlsStream<TcpStream>, String> {
    through_from(proxy, Ipv4Addr::LOCALHOST, host, alpn).await
}

/// As [`through`], from `from`.
pub(crate) async fn through_from(
    proxy: &Proxy,
    from: Ipv4Addr,
    host: &str,
    alpn: &[&[u8]],
) -> Result<TlsStream<TcpStream>, String> {
    let stream = tunnel_from(proxy, from, host, 443).await?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(proxy.authority.certificate_pem().as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    timeout(
        IO,
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(host.to_owned()).unwrap(), stream),
    )
    .await
    .unwrap()
    .map_err(|error| error.to_string())
}

/// Sends `request` over HTTP/1.1 on `stream`: the status, and the body read whole.
pub(crate) async fn send(
    stream: TlsStream<TcpStream>,
    request: Request<Full<Bytes>>,
) -> (StatusCode, String) {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let response = timeout(IO, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    let status = response.status();
    let body = timeout(IO, response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

pub(crate) fn dev() -> mondenkind_core::EnvironmentId {
    mondenkind_core::EnvironmentId::new("dev").unwrap()
}

pub(crate) fn get(host: &str, path: &str) -> Request<Full<Bytes>> {
    Request::get(path)
        .header(http::header::HOST, host)
        .body(Full::default())
        .unwrap()
}

/// `dev`, this machine, owned by alice, who holds `sets` of the sets written before.
pub(crate) fn definitions(sets: &str, held: &str) -> String {
    format!(
        "{sets}\n[users.alice]\npermission_sets = [{held}]\n\
         [environments.dev]\nowner = \"user:alice\"\naddresses = [\"127.0.0.1/32\"]\n"
    )
}

#[tokio::test]
async fn an_upstream_is_looked_into_and_reached_at_its_address_verified_by_its_own_authority() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, None).await;
    // A grant of the whole host, which elsewhere is a tunnel.
    let proxy = proxy(
        &definitions(
            &format!("[permission_sets.kube]\ndomains = [\"{KUBE}\"]\n"),
            "\"kube\"",
        ),
        upstreams(&ca, ""),
        origin.address,
    )
    .await;

    // The client is answered with ProxyBox's certificate, which its authority verifies: the
    // connection is looked into. A tunnel would have handed it the cluster's.
    let stream = through(&proxy, KUBE, &[b"http/1.1"]).await.unwrap();
    let (status, body) = send(stream, get(KUBE, "/api")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "hello /api");
    // ProxyBox connected to the address the configuration says, and to nothing else: no
    // name was resolved for it. Its TLS asked for the server name, and the certificate
    // the cluster's authority signed for it was taken.
    assert_eq!(
        *proxy.dialed.lock().unwrap(),
        [KUBE_AT.parse::<SocketAddr>().unwrap()]
    );
    let seen = origin.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some("kubernetes.default.svc"));
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/api")
    );
    assert_eq!(seen[0].authorization, None);
    // The environment's log has the connection, under the name it knows.
    let entries = proxy.log.entries(&dev(), None);
    assert!(
        entries.iter().any(|entry| entry.outcome == Outcome::Allowed
            && entry.what == What::Connect
            && entry.target == format!("{KUBE}:443")),
        "{entries:?}"
    );
}

#[tokio::test]
async fn an_upstreams_authority_verifies_no_other_host_and_no_other_authority_verifies_it() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let (_, other_ca) = crate::upstreams::tests::authority_file();
    // Every connection ProxyBox makes reaches this origin, whose certificate the cluster's
    // authority signs, whatever the name.
    let origin = origin(&cluster, None).await;
    let proxy = proxy(
        &definitions(
            "[permission_sets.web]\nhttp = [{ domain = \"api.example.com\", methods = [\"GET\"] }, { domain = \"other.internal.example\" }]\n",
            "\"web\"",
        ),
        upstreams(
            &ca,
            &format!(
                "[upstreams.other]\nname = \"other.internal.example\"\naddress = \"10.0.0.9:443\"\nca_file = {other_ca:?}\n"
            ),
        ),
        origin.address,
    )
    .await;

    // A public host, looked into, verified as public hosts are: the cluster's authority is
    // not among the authorities that verify it.
    let stream = through(&proxy, "api.example.com", &[b"http/1.1"])
        .await
        .unwrap();
    let (status, body) = send(stream, get("api.example.com", "/v1")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("TLS to api.example.com failed"), "{body}");
    // Another upstream, known by another authority: the cluster's does not verify it either.
    let stream = through(&proxy, "other.internal.example", &[b"http/1.1"])
        .await
        .unwrap();
    let (status, body) = send(stream, get("other.internal.example", "/")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("failed"), "{body}");
    assert!(origin.seen.lock().unwrap().is_empty());
    let dialed = proxy.dialed.lock().unwrap().clone();
    assert!(
        dialed.contains(&"10.0.0.9:443".parse().unwrap()),
        "{dialed:?}"
    );
    assert!(
        !dialed.contains(&KUBE_AT.parse().unwrap()),
        "the cluster was never asked for: {dialed:?}"
    );
}

/// Presents one certificate, whatever the client names.
#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[tokio::test]
async fn why_tls_with_an_upstream_failed_stays_in_proxyboxs_log() {
    let log = crate::test_log::capture();
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    // The API server's certificate is the cluster's authority's, for a name of the cluster's
    // own network, and not for the name ProxyBox asks for.
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Fixed(
        cluster.certificate_for("node-7.cluster.internal").unwrap(),
    )));
    let origin = origin_presenting(tls, None).await;
    let proxy = proxy(
        &definitions(
            &format!("[permission_sets.kube]\ndomains = [\"{KUBE}\"]\n"),
            "\"kube\"",
        ),
        upstreams(&ca, ""),
        origin.address,
    )
    .await;
    let stream = through(&proxy, KUBE, &[b"http/1.1"]).await.unwrap();
    let (status, body) = send(stream, get(KUBE, "/api")).await;
    // The environment hears that it failed, and nothing of what the certificate says.
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains(&format!("TLS to {KUBE} failed")), "{body}");
    assert!(!body.contains("node-7"), "{body}");
    assert!(!body.contains("valid for"), "{body}");
    let entries = proxy.log.entries(&dev(), None);
    assert!(
        entries.iter().all(|entry| !entry.reason.contains("node-7")),
        "{entries:?}"
    );
    assert!(origin.seen.lock().unwrap().is_empty());
    // ProxyBox's own log has why.
    let logged = log.finish();
    assert!(logged.contains("TLS to the origin failed"), "{logged}");
    assert!(logged.contains("node-7.cluster.internal"), "{logged}");
}

#[tokio::test]
async fn an_upstream_is_reached_over_https_on_443_and_by_its_grantees_alone() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, None).await;
    let sets = format!(
        "[permission_sets.kube]\ndomains = [\"{KUBE}\"]\ntcp = [{{ domain = \"{KUBE}\", ports = [6443, 22] }}]\n\
         [permission_sets.other]\ndomains = [\"www.example.com\"]\n"
    );
    let granted = proxy(
        &definitions(&sets, "\"kube\""),
        upstreams(&ca, ""),
        origin.address,
    )
    .await;
    // No tunnel to any other port, whatever `tcp` grants.
    for port in [6443, 22] {
        let refused = tunnel(&granted, KUBE, port).await.unwrap_err();
        assert!(refused.starts_with("HTTP/1.1 403"), "{port}: {refused}");
    }
    // No plain HTTP.
    let mut stream = TcpStream::connect(granted.address).await.unwrap();
    stream
        .write_all(format!("GET http://{KUBE}/api HTTP/1.1\r\nHost: {KUBE}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");

    // An environment the name is not granted to is refused it, before anything is dialled.
    let other = proxy(
        &definitions(&sets, "\"other\""),
        upstreams(&ca, ""),
        origin.address,
    )
    .await;
    let refused = tunnel(&other, KUBE, 443).await.unwrap_err();
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    assert!(granted.dialed.lock().unwrap().is_empty());
    assert!(other.dialed.lock().unwrap().is_empty());
    assert!(origin.seen.lock().unwrap().is_empty());
}

/// A request to the API server from the environment at `from`, with `authorization`: what the
/// API server saw of it, if it got there, and the status the client got.
async fn kube_get(
    proxy: &Proxy,
    origin: &Origin,
    from: Ipv4Addr,
    authorization: Option<&str>,
) -> (StatusCode, Option<Option<String>>) {
    let before = origin.seen.lock().unwrap().len();
    let stream = through_from(proxy, from, KUBE, &[b"http/1.1"])
        .await
        .unwrap();
    let mut request = get(KUBE, "/api/v1/namespaces/agents/pods");
    if let Some(authorization) = authorization {
        request
            .headers_mut()
            .insert(http::header::AUTHORIZATION, authorization.parse().unwrap());
    }
    let (status, _) = send(stream, request).await;
    let seen = origin.seen.lock().unwrap();
    (
        status,
        seen.get(before).map(|seen| seen.authorization.clone()),
    )
}

#[tokio::test]
async fn each_owner_reaches_the_api_server_as_their_own_service_account_and_who_holds_none_as_nobody()
 {
    use crate::service_accounts::ServiceAccounts;
    use crate::service_accounts::tests::FakeIssuer;

    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, None).await;
    let account = |name: &str| {
        format!(
            "kind = \"kubernetes-service-account\"\nnamespace = \"agents\"\nservice_account = \"{name}\"\n"
        )
    };
    let definitions = format!(
        "[permission_sets.kube]\ndomains = [\"{KUBE}\"]\nsecrets = [\"kube\"]\n\
         inject = [{{ secret = \"kube\", domain = \"{KUBE}\", header = \"Authorization\", format = \"Bearer {{value}}\" }}]\n\
         [permission_sets.kube-anonymous]\ndomains = [\"{KUBE}\"]\n\
         [users.alice]\npermission_sets = [\"kube\"]\n[users.alice.secrets.kube]\n{alice}\
         [users.bob]\npermission_sets = [\"kube\"]\n[users.bob.secrets.kube]\n{bob}\
         [users.carol]\npermission_sets = [\"kube-anonymous\"]\n\
         [environments.alice-dev]\nowner = \"user:alice\"\naddresses = [\"127.0.0.1/32\"]\n\
         [environments.bob-dev]\nowner = \"user:bob\"\naddresses = [\"127.0.0.2/32\"]\n\
         [environments.carol-dev]\nowner = \"user:carol\"\naddresses = [\"127.0.0.3/32\"]\n",
        alice = account("alice"),
        bob = account("bob"),
    );
    let issuer = Arc::new(FakeIssuer::new());
    let accounts = Arc::new(ServiceAccounts::new(issuer.clone()));
    let proxy = proxy_with(
        &definitions,
        upstreams(&ca, ""),
        origin.address,
        |handler, _| handler.with_service_accounts(accounts),
    )
    .await;
    let (alice, bob, carol) = (
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 0, 0, 2),
        Ipv4Addr::new(127, 0, 0, 3),
    );
    let placeholder = Some("Bearer mondenkind-injected");

    // The placeholder is replaced by a token of the owner's own account, kept for the next
    // request; another owner's environment gets a token of theirs.
    let alice_token = Some(Some("Bearer agents/alice#1".to_owned()));
    assert_eq!(
        kube_get(&proxy, &origin, alice, placeholder).await,
        (StatusCode::OK, alice_token.clone())
    );
    assert_eq!(
        kube_get(&proxy, &origin, bob, placeholder).await,
        (StatusCode::OK, Some(Some("Bearer agents/bob#2".to_owned())))
    );
    assert_eq!(
        kube_get(&proxy, &origin, alice, placeholder).await,
        (StatusCode::OK, alice_token)
    );
    assert_eq!(issuer.issued.load(std::sync::atomic::Ordering::SeqCst), 2);
    // Asked for by nothing, nothing is put in.
    assert_eq!(
        kube_get(&proxy, &origin, alice, None).await,
        (StatusCode::OK, Some(None))
    );
    // A token of the environment's own is refused where ProxyBox puts one in: it would reach
    // the cluster as someone the grant was not given for.
    assert_eq!(
        kube_get(&proxy, &origin, alice, Some("Bearer eyJhbGciOi.stolen")).await,
        (StatusCode::FORBIDDEN, None)
    );
    // An environment whose owner holds no account reaches the API server as nobody, and the
    // placeholder does not go on as a token.
    assert_eq!(
        kube_get(&proxy, &origin, carol, None).await,
        (StatusCode::OK, Some(None))
    );
    assert_eq!(
        kube_get(&proxy, &origin, carol, placeholder).await,
        (StatusCode::FORBIDDEN, None)
    );
    // Where ProxyBox puts nothing in, a credential of the environment's own goes on as it
    // is, as on any host: the API server decides what it is worth. An environment that is
    // not to use the API at all is not granted the name.
    assert_eq!(
        kube_get(&proxy, &origin, carol, Some("Bearer eyJhbGciOi.carols-own")).await,
        (
            StatusCode::OK,
            Some(Some("Bearer eyJhbGciOi.carols-own".to_owned()))
        )
    );
}

#[tokio::test]
async fn a_service_account_the_cluster_refuses_leaves_the_request_unsent() {
    use crate::service_accounts::ServiceAccounts;
    use crate::service_accounts::tests::FakeIssuer;

    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, None).await;
    let refused = mondenkind_store::KubernetesServiceAccount::new("agents", "alice").unwrap();
    let accounts = Arc::new(ServiceAccounts::new(Arc::new(FakeIssuer {
        refused: vec![refused],
        ..FakeIssuer::new()
    })));
    let proxy = proxy_with(
        &definitions(
            &format!(
                "[permission_sets.kube]\ndomains = [\"{KUBE}\"]\nsecrets = [\"kube\"]\n\
                 inject = [{{ secret = \"kube\", domain = \"{KUBE}\", header = \"Authorization\", format = \"Bearer {{value}}\" }}]\n\
                 [users.alice.secrets.kube]\nkind = \"kubernetes-service-account\"\nnamespace = \"agents\"\nservice_account = \"alice\"\n"
            ),
            "\"kube\"",
        ),
        upstreams(&ca, ""),
        origin.address,
        |handler, _| handler.with_service_accounts(accounts),
    )
    .await;
    let (status, seen) = kube_get(
        &proxy,
        &origin,
        Ipv4Addr::LOCALHOST,
        Some("Bearer mondenkind-injected"),
    )
    .await;
    assert_eq!((status, seen), (StatusCode::BAD_GATEWAY, None));
    // The environment is told which secret it was, in words of its own.
    let entries = proxy.log.entries(&dev(), None);
    assert!(
        entries.iter().any(|entry| entry.outcome == Outcome::Failed
            && entry.what == What::Secret
            && entry.target == "user:alice/kube"),
        "{entries:?}"
    );
}

/// The API server's side of `exec`: a request that asks to switch to WebSocket or SPDY/3.1 is
/// switched, the protocol of the channel answered as Kubernetes does, and what comes after
/// echoed; one that asks for nothing is told it must, as the API server tells it.
fn exec_endpoint() -> Answer {
    Arc::new(|mut request: Request<Incoming>| {
        let asked = request
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let Some(protocol) = asked else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full("Upgrade request required"))
                .unwrap();
        };
        let switched = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let mut io = TokioIo::new(switched.await.unwrap());
            let mut buffer = [0; 1024];
            loop {
                match io.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if io.write_all(&buffer[..n]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, &protocol);
        let response = if protocol.eq_ignore_ascii_case("websocket") {
            response
                .header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                .header("Sec-WebSocket-Protocol", "v5.channel.k8s.io")
        } else {
            response.header("X-Stream-Protocol-Version", "v4.channel.k8s.io")
        };
        response.body(full("")).unwrap()
    })
}

/// The service account `alice` of `agents` for alice, and the set that puts its token in.
fn kube_with_account() -> String {
    definitions(
        &format!(
            "[permission_sets.kube]\ndomains = [\"{KUBE}\"]\nsecrets = [\"kube\"]\n\
             inject = [{{ secret = \"kube\", domain = \"{KUBE}\", header = \"Authorization\", format = \"Bearer {{value}}\" }}]\n\
             [users.alice.secrets.kube]\nkind = \"kubernetes-service-account\"\nnamespace = \"agents\"\nservice_account = \"alice\"\n"
        ),
        "\"kube\"",
    )
}

async fn kube_proxy(origin: &Origin, ca: &std::path::Path, more: &str) -> Proxy {
    use crate::service_accounts::ServiceAccounts;
    use crate::service_accounts::tests::FakeIssuer;

    let accounts = Arc::new(ServiceAccounts::new(Arc::new(FakeIssuer::new())));
    proxy_with(
        &kube_with_account(),
        upstreams(ca, more),
        origin.address,
        |handler, _| handler.with_service_accounts(accounts),
    )
    .await
}

/// Sends `exec`'s request asking to switch to `protocol` over HTTP/1.1, as kubectl does: the
/// head of the answer, and the stream after it.
async fn exec(proxy: &Proxy, protocol: &str) -> (String, TlsStream<TcpStream>) {
    let mut stream = through(proxy, KUBE, &[b"http/1.1"]).await.unwrap();
    let extra = if protocol == "websocket" {
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n"
    } else {
        "X-Stream-Protocol-Version: v4.channel.k8s.io\r\n"
    };
    let head = format!(
        "GET /api/v1/namespaces/agents/pods/p/exec?command=sh&stdin=true&stdout=true HTTP/1.1\r\n\
         Host: {KUBE}\r\nAuthorization: Bearer mondenkind-injected\r\n\
         Connection: Upgrade\r\nUpgrade: {protocol}\r\n{extra}\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        match timeout(IO, stream.read(&mut byte)).await.unwrap() {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    (String::from_utf8_lossy(&head).into_owned(), stream)
}

#[tokio::test]
async fn exec_switches_to_websocket_or_spdy_with_the_owners_token_and_is_relayed_both_ways() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, Some(exec_endpoint())).await;
    let proxy = kube_proxy(&origin, &ca, "upgrade = true\n").await;
    for (protocol, says) in [
        ("websocket", "sec-websocket-protocol: v5.channel.k8s.io"),
        ("SPDY/3.1", "x-stream-protocol-version: v4.channel.k8s.io"),
    ] {
        let (head, mut stream) = exec(&proxy, protocol).await;
        let lower = head.to_ascii_lowercase();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(
            lower.contains(&format!("upgrade: {}", protocol.to_ascii_lowercase())),
            "{head}"
        );
        assert!(lower.contains("connection: upgrade"), "{head}");
        assert!(lower.contains(says), "{head}");
        // The request was decided and written to as any: the owner's token went in, the
        // placeholder did not, and the API server was asked to switch.
        let seen = origin.seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(seen.authorization.as_deref(), Some("Bearer agents/alice#1"));
        assert_eq!(seen.upgrade.as_deref(), Some(protocol));
        assert_eq!(seen.path, "/api/v1/namespaces/agents/pods/p/exec");
        // Then the bytes go both ways as they are, as long as either side keeps at it.
        for round in ["ls\n", "a longer line, with a pause before it\n"] {
            tokio::time::sleep(Duration::from_millis(300)).await;
            stream.write_all(round.as_bytes()).await.unwrap();
            let mut echoed = vec![0; round.len()];
            timeout(IO, stream.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, round.as_bytes());
        }
    }
    // The environment's log has each switch, on the API server's name.
    let entries = proxy.log.entries(&dev(), None);
    let switched = entries
        .iter()
        .find(|entry| entry.what == What::Upgrade && entry.target == KUBE)
        .unwrap_or_else(|| panic!("{entries:?}"));
    assert_eq!((switched.outcome, switched.count), (Outcome::Allowed, 2));
}

#[tokio::test]
async fn a_switched_connection_is_cut_once_a_request_rule_comes_to_apply_to_its_host() {
    use crate::service_accounts::ServiceAccounts;
    use crate::service_accounts::tests::FakeIssuer;

    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, Some(exec_endpoint())).await;
    let accounts = Arc::new(ServiceAccounts::new(Arc::new(FakeIssuer::new())));
    let shared = Arc::new(Mutex::new(None));
    let proxy = proxy_with(
        &kube_with_account(),
        upstreams(&ca, "upgrade = true\n"),
        origin.address,
        |handler, policy| {
            let tunnels = Arc::new(crate::request_rules::Tunnels::default());
            tokio::spawn(crate::request_rules::cut_tunnels_as_rules_change(
                policy.clone(),
                tunnels.clone(),
            ));
            *shared.lock().unwrap() = Some(policy);
            handler
                .with_service_accounts(accounts)
                .with_tunnels(tunnels)
        },
    )
    .await;
    let policy = shared.lock().unwrap().take().unwrap();
    let (head, mut stream) = exec(&proxy, "websocket").await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    stream.write_all(b"ls\n").await.unwrap();
    let mut echoed = [0; 3];
    timeout(IO, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();

    // A rule comes to look into the API server's requests: what was switched before is
    // nothing it sees, and goes.
    let ruled = format!(
        "{}\n[[request_rules]]\nname = \"kube\"\nhosts = [\"{KUBE}\"]\ninspect = \"builtin:openai\"\nmode = \"observe\"\nowners = [\"user:alice\"]\n",
        kube_with_account()
    );
    let definitions = crate::definitions::DefinitionsFile::parse(&ruled)
        .unwrap()
        .into_definitions()
        .unwrap();
    crate::state::write(&policy)
        .replace_definitions(definitions, mondenkind_store::Via::AdminApi, None)
        .unwrap();
    let mut rest = Vec::new();
    let ended = timeout(IO, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the switched connection was not cut");
}

#[tokio::test]
async fn without_upgrade_a_request_to_switch_goes_on_as_an_ordinary_one() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, Some(exec_endpoint())).await;
    let proxy = kube_proxy(&origin, &ca, "").await;
    let (head, _) = exec(&proxy, "websocket").await;
    // The API server is not asked to switch, and says it must be.
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    let seen = origin.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(seen.upgrade, None);
    assert_eq!(seen.authorization.as_deref(), Some("Bearer agents/alice#1"));
    assert!(
        !proxy
            .log
            .entries(&dev(), None)
            .iter()
            .any(|entry| entry.what == What::Upgrade)
    );

    // Where upgrades are relayed, HTTP/2 in the clear is still not one: it would carry
    // requests nobody decides.
    let proxy = kube_proxy(&origin, &ca, "upgrade = true\n").await;
    let (head, _) = exec(&proxy, "h2c").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    assert_eq!(origin.seen.lock().unwrap().last().unwrap().upgrade, None);
}

#[tokio::test]
async fn a_request_to_switch_is_decided_by_the_sets_http_rules_first() {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let origin = origin(&cluster, Some(exec_endpoint())).await;
    // Pods may be read, and nothing else: exec is not among it.
    let proxy = proxy(
        &definitions(
            &format!(
                "[permission_sets.kube]\nhttp = [{{ domain = \"{KUBE}\", methods = [\"GET\"], paths = [\"/api/v1/namespaces/agents/pods\"] }}]\n"
            ),
            "\"kube\"",
        ),
        upstreams(&ca, "upgrade = true\n"),
        origin.address,
    )
    .await;
    let (head, _) = exec(&proxy, "websocket").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(origin.seen.lock().unwrap().is_empty());
    let entries = proxy.log.entries(&dev(), None);
    assert!(
        entries
            .iter()
            .any(|entry| entry.what == What::Http && entry.outcome == Outcome::Refused),
        "{entries:?}"
    );
    assert!(!entries.iter().any(|entry| entry.what == What::Upgrade));
}

/// A response the test writes as it goes, as `kubectl logs -f` and `--watch` get them: each
/// chunk sent when the test says.
fn streaming(chunks: tokio::sync::mpsc::Receiver<Bytes>) -> Answer {
    let chunks = Mutex::new(Some(chunks));
    Arc::new(move |_request| {
        let chunks = chunks.lock().unwrap().take().expect("one request");
        let stream = futures_util::stream::unfold(chunks, |mut chunks| async move {
            let chunk = chunks.recv().await?;
            Some((Ok::<_, Infallible>(hyper::body::Frame::data(chunk)), chunks))
        });
        Response::new(http_body_util::StreamBody::new(stream).boxed())
    })
}

/// Watches through ProxyBox over `alpn`: each chunk reaches the client as soon as the API
/// server sends it, however long it waits before the next.
async fn watch_through(alpn: &[u8], pause: Duration) {
    let (cluster, ca) = crate::upstreams::tests::authority_file();
    let (send, chunks) = tokio::sync::mpsc::channel(4);
    let origin = origin(&cluster, Some(streaming(chunks))).await;
    let proxy = kube_proxy(&origin, &ca, "").await;
    let stream = through(&proxy, KUBE, &[alpn]).await.unwrap();
    let path = "/api/v1/namespaces/agents/pods?watch=true";
    let mut response = if alpn == b"h2" {
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        let request = Request::get(format!("https://{KUBE}{path}"))
            .header(http::header::AUTHORIZATION, "Bearer mondenkind-injected")
            .body(Full::<Bytes>::default())
            .unwrap();
        timeout(IO, sender.send_request(request))
            .await
            .unwrap()
            .unwrap()
    } else {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let mut request = get(KUBE, path);
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        timeout(IO, sender.send_request(request))
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(response.status(), StatusCode::OK);
    let expected = if alpn == b"h2" {
        http::Version::HTTP_2
    } else {
        http::Version::HTTP_11
    };
    assert_eq!(response.version(), expected);
    for event in ["{\"type\":\"ADDED\"}\n", "{\"type\":\"MODIFIED\"}\n"] {
        send.send(Bytes::from(event)).await.unwrap();
        // Nothing more is sent until this one is in: a proxy that held the answer back
        // until it ended would never hand it over.
        let frame = timeout(IO, response.body_mut().frame())
            .await
            .unwrap_or_else(|_| panic!("{event} did not come through while the answer went on"))
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), event.as_bytes());
        tokio::time::sleep(pause).await;
    }
    // The API server ends it, and so does the client's answer, with nothing more in it.
    drop(send);
    let rest = timeout(IO, response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    assert!(rest.is_empty(), "{rest:?}");
    let seen = origin.seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(seen.authorization.as_deref(), Some("Bearer agents/alice#1"));
}

#[tokio::test]
async fn a_watch_streams_through_over_http1_and_http2() {
    watch_through(b"http/1.1", Duration::from_secs(2)).await;
    watch_through(b"h2", Duration::from_secs(2)).await;
}

/// The same, quiet for longer than a minute between events: nothing on the way gives up on
/// an answer that goes on. Slow, so run by hand (`cargo test -- --ignored`).
#[tokio::test]
#[ignore]
async fn a_watch_quiet_for_minutes_is_not_cut() {
    watch_through(b"http/1.1", Duration::from_secs(150)).await;
    watch_through(b"h2", Duration::from_secs(150)).await;
}
