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
