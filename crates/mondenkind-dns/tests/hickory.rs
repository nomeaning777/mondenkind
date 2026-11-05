//! End-to-end tests of `HickoryServer` and `HickoryResolver` over loopback sockets.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, OpCode};
use hickory_proto::rr::rdata::{A, CNAME, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use mondenkind_dns::{
    HickoryResolver, HickoryServer, Query, QueryHandler, QueryRequest, QueryResponse, Record,
    Resolver, ResponseCode, ServerOptions, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct FnHandler<F>(F);

impl<F, Fut> QueryHandler for FnHandler<F>
where
    F: Fn(QueryRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = QueryResponse> + Send,
{
    async fn handle(&self, request: QueryRequest) -> QueryResponse {
        (self.0)(request).await
    }
}

struct TestServer<H: QueryHandler> {
    udp: SocketAddr,
    tcp: SocketAddr,
    _server: HickoryServer<H>,
}

async fn start_with<H: QueryHandler>(handler: H, options: ServerOptions) -> TestServer<H> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let udp = socket.local_addr().unwrap();
    let tcp = listener.local_addr().unwrap();
    let mut server = HickoryServer::new(handler, options);
    server.register_udp_socket(socket);
    server.register_tcp_listener(listener);
    TestServer {
        udp,
        tcp,
        _server: server,
    }
}

/// Starts a server whose handler is the closure `f`.
async fn start<F, Fut>(f: F) -> TestServer<FnHandler<F>>
where
    F: Fn(QueryRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = QueryResponse> + Send,
{
    start_with(FnHandler(f), ServerOptions::default()).await
}

fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}

fn a_record(owner: &str, ip: [u8; 4]) -> Record {
    let [a, b, c, d] = ip;
    Record::from_rdata(name(owner), 60, RData::A(A::new(a, b, c, d)))
}

fn cname_record(owner: &str, target: &str) -> Record {
    Record::from_rdata(name(owner), 60, RData::CNAME(CNAME(name(target))))
}

fn soa_record(owner: &str) -> Record {
    let soa = SOA::new(
        name("ns.example.com."),
        name("admin.example.com."),
        1,
        60,
        60,
        60,
        60,
    );
    Record::from_rdata(name(owner), 60, RData::SOA(soa))
}

fn response(rcode: ResponseCode) -> QueryResponse {
    QueryResponse {
        rcode,
        ..Default::default()
    }
}

fn answer(records: Vec<Record>) -> QueryResponse {
    QueryResponse {
        answers: records,
        ..Default::default()
    }
}

fn query_message(id: u16, owner: &str) -> Message {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name(owner), RecordType::A));
    message
}

async fn send_udp(server: SocketAddr, message: &Message) -> (Message, SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket
        .send_to(&message.to_vec().unwrap(), server)
        .await
        .unwrap();
    let mut buf = vec![0; 65535];
    let (len, _) = timeout(IO_TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("no UDP response")
        .unwrap();
    (
        Message::from_vec(&buf[..len]).unwrap(),
        socket.local_addr().unwrap(),
    )
}

async fn send_tcp(server: SocketAddr, message: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let bytes = message.to_vec().unwrap();
    stream
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();

    let read = async {
        let len = stream.read_u16().await.unwrap();
        let mut buf = vec![0; usize::from(len)];
        stream.read_exact(&mut buf).await.unwrap();
        buf
    };
    let buf = timeout(IO_TIMEOUT, read).await.expect("no TCP response");
    Message::from_vec(&buf).unwrap()
}

fn resolver_for<H: QueryHandler>(upstream: &TestServer<H>) -> HickoryResolver {
    HickoryResolver::from_name_servers(vec![name_server(upstream)]).unwrap()
}

fn name_server<H: QueryHandler>(upstream: &TestServer<H>) -> NameServerConfig {
    let mut udp = ConnectionConfig::udp();
    udp.port = upstream.udp.port();
    let mut tcp = ConnectionConfig::tcp();
    tcp.port = upstream.tcp.port();
    NameServerConfig::new(upstream.udp.ip(), true, vec![udp, tcp])
}

/// Upstream that records the queries it receives and always gives the same answer.
async fn recording_upstream(
    reply: QueryResponse,
) -> (TestServer<impl QueryHandler>, Arc<Mutex<Vec<QueryRequest>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = seen.clone();
    let server = start(move |request: QueryRequest| {
        recorder.lock().unwrap().push(request);
        let reply = reply.clone();
        async move { reply }
    })
    .await;
    (server, seen)
}

#[tokio::test]
async fn udp_query_invokes_handler_and_frames_response() {
    let (server, seen) =
        recording_upstream(answer(vec![a_record("www.example.com.", [192, 0, 2, 1])])).await;

    let (reply, client) = send_udp(server.udp, &query_message(1234, "www.example.com.")).await;

    assert_eq!(reply.metadata.id, 1234);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(reply.metadata.recursion_desired);
    assert!(reply.metadata.recursion_available);
    assert!(!reply.metadata.authoritative);
    assert_eq!(reply.queries[0].name, name("www.example.com."));
    assert_eq!(
        reply.answers,
        vec![a_record("www.example.com.", [192, 0, 2, 1])]
    );

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].query.name, name("www.example.com."));
    assert_eq!(seen[0].query.query_type, RecordType::A);
    assert_eq!(seen[0].peer, client);
    assert_eq!(seen[0].transport, Transport::Udp);
}

#[tokio::test]
async fn tcp_query_invokes_handler_with_tcp_transport() {
    let (server, seen) =
        recording_upstream(answer(vec![a_record("www.example.com.", [192, 0, 2, 1])])).await;

    let reply = send_tcp(server.tcp, &query_message(7, "www.example.com.")).await;

    assert_eq!(reply.metadata.id, 7);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(seen.lock().unwrap()[0].transport, Transport::Tcp);
}

#[tokio::test]
async fn handler_rcode_and_authority_are_returned() {
    let (server, _) = recording_upstream(QueryResponse {
        rcode: ResponseCode::NXDomain,
        answers: Vec::new(),
        authority: vec![soa_record("example.com.")],
    })
    .await;

    let (reply, _) = send_udp(server.udp, &query_message(1, "nx.example.com.")).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(reply.authorities, vec![soa_record("example.com.")]);
}

#[tokio::test]
async fn multiple_questions_are_rejected_before_the_handler() {
    let (server, seen) = recording_upstream(response(ResponseCode::NoError)).await;
    let mut message = query_message(1, "a.example.com.");
    message.add_query(Query::query(name("b.example.com."), RecordType::A));

    let (reply, _) = send_udp(server.udp, &message).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn non_query_opcode_is_rejected_before_the_handler() {
    let (server, seen) = recording_upstream(response(ResponseCode::NoError)).await;
    let mut message = query_message(1, "a.example.com.");
    message.metadata.op_code = OpCode::Status;

    let (reply, _) = send_udp(server.udp, &message).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn edns_is_answered_and_unknown_version_is_rejected() {
    let (server, seen) = recording_upstream(response(ResponseCode::NoError)).await;

    let mut with_edns = query_message(1, "a.example.com.");
    with_edns.set_edns(Edns::new());
    let (reply, _) = send_udp(server.udp, &with_edns).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert!(reply.edns.is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);

    let (reply, _) = send_udp(server.udp, &query_message(2, "a.example.com.")).await;
    assert!(reply.edns.is_none());

    let mut edns = Edns::new();
    edns.set_version(1);
    let mut unknown_version = query_message(3, "a.example.com.");
    unknown_version.set_edns(edns);
    let (reply, _) = send_udp(server.udp, &unknown_version).await;
    // BADVERS shares the value 16 with BADSIG, which is what hickory decodes it to.
    assert_eq!(u16::from(reply.metadata.response_code), 16);
    assert!(reply.edns.is_some());
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn oversized_udp_response_is_truncated_but_complete_over_tcp() {
    let records: Vec<_> = (0..200)
        .map(|i| a_record("big.example.com.", [192, 0, 2, i]))
        .collect();
    let (server, _) = recording_upstream(answer(records.clone())).await;

    let (udp, _) = send_udp(server.udp, &query_message(1, "big.example.com.")).await;
    assert!(udp.metadata.truncation);
    assert!(udp.answers.len() < records.len());

    let mut huge_buffer = query_message(2, "big.example.com.");
    let mut edns = Edns::new();
    edns.set_max_payload(u16::MAX);
    huge_buffer.set_edns(edns);
    let (udp, _) = send_udp(server.udp, &huge_buffer).await;
    assert!(
        udp.metadata.truncation,
        "payload must be capped at 1232 bytes"
    );

    let tcp = send_tcp(server.tcp, &query_message(3, "big.example.com.")).await;
    assert!(!tcp.metadata.truncation);
    assert_eq!(tcp.answers.len(), records.len());
}

#[tokio::test]
async fn panicking_handler_results_in_servfail() {
    let server = start(|_: QueryRequest| async { panic!("handler bug") }).await;

    let (reply, _) = send_udp(server.udp, &query_message(1, "a.example.com.")).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
}

/// Sets the flag when dropped, which shows that the handler future was cancelled.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn slow_handler_results_in_servfail_and_is_cancelled() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let handler = FnHandler(move |_: QueryRequest| {
        let guard = SetOnDrop(flag.clone());
        async move {
            let _guard = guard;
            std::future::pending().await
        }
    });
    let options = ServerOptions {
        query_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let server = start_with(handler, options).await;

    let (reply, _) = send_udp(server.udp, &query_message(1, "a.example.com.")).await;

    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    timeout(IO_TIMEOUT, async {
        while !cancelled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("handler was not cancelled");
}

#[tokio::test]
async fn queries_over_the_concurrency_limit_get_servfail() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (on_entry, on_release) = (entered.clone(), release.clone());
    let handler = FnHandler(move |_: QueryRequest| {
        let on_entry = on_entry.clone();
        let on_release = on_release.clone();
        async move {
            on_entry.notify_one();
            on_release.notified().await;
            QueryResponse::default()
        }
    });
    let options = ServerOptions {
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let server = start_with(handler, options).await;

    let udp = server.udp;
    let first = tokio::spawn(async move { send_udp(udp, &query_message(1, "a.example.")).await });
    timeout(IO_TIMEOUT, entered.notified()).await.unwrap();

    let (rejected, _) = send_udp(server.udp, &query_message(2, "b.example.")).await;
    assert_eq!(rejected.metadata.response_code, ResponseCode::ServFail);

    release.notify_one();
    let (accepted, _) = first.await.unwrap();
    assert_eq!(accepted.metadata.response_code, ResponseCode::NoError);

    // The permit of the finished query is available again.
    let udp = server.udp;
    let third = tokio::spawn(async move { send_udp(udp, &query_message(3, "c.example.")).await });
    timeout(IO_TIMEOUT, entered.notified()).await.unwrap();
    release.notify_one();
    let (accepted, _) = third.await.unwrap();
    assert_eq!(accepted.metadata.response_code, ResponseCode::NoError);
}

#[tokio::test]
async fn shutdown_stops_the_server() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let handler = FnHandler(|_: QueryRequest| async { QueryResponse::default() });
    let mut server = HickoryServer::new(handler, ServerOptions::default());
    server.register_udp_socket(socket);
    server.register_tcp_listener(listener);

    timeout(IO_TIMEOUT, server.shutdown_gracefully())
        .await
        .expect("shutdown did not finish")
        .unwrap();
}

#[tokio::test]
async fn resolver_returns_answers() {
    let (upstream, _) =
        recording_upstream(answer(vec![a_record("www.example.com.", [192, 0, 2, 1])])).await;

    let result = resolver_for(&upstream)
        .resolve(&Query::query(name("www.example.com."), RecordType::A))
        .await
        .unwrap();

    assert_eq!(result.rcode, ResponseCode::NoError);
    assert_eq!(result.answers.len(), 1);
    assert_eq!(result.answers[0].data, a_record("x.", [192, 0, 2, 1]).data);
}

#[tokio::test]
async fn resolver_preserves_the_cname_chain() {
    let (upstream, _) = recording_upstream(answer(vec![
        cname_record("www.example.com.", "edge.example.net."),
        a_record("edge.example.net.", [192, 0, 2, 9]),
    ]))
    .await;

    let result = resolver_for(&upstream)
        .resolve(&Query::query(name("www.example.com."), RecordType::A))
        .await
        .unwrap();

    let owners: Vec<_> = result.answers.iter().map(|r| r.name.clone()).collect();
    assert_eq!(
        owners,
        vec![name("www.example.com."), name("edge.example.net.")]
    );
    assert_eq!(result.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(result.answers[1].record_type(), RecordType::A);
}

#[tokio::test]
async fn resolver_reports_nxdomain_as_a_response_also_when_cached() {
    let (upstream, seen) = recording_upstream(QueryResponse {
        rcode: ResponseCode::NXDomain,
        answers: Vec::new(),
        authority: vec![soa_record("example.com.")],
    })
    .await;
    let resolver = resolver_for(&upstream);
    let query = Query::query(name("nx.example.com."), RecordType::A);

    for _ in 0..2 {
        let result = resolver.resolve(&query).await.unwrap();
        assert_eq!(result.rcode, ResponseCode::NXDomain);
        assert!(result.answers.is_empty());
        let soa: Vec<_> = result
            .authority
            .iter()
            .filter(|record| record.record_type() == RecordType::SOA)
            .collect();
        assert_eq!(soa.len(), 1);
        assert_eq!(soa[0].name, name("example.com."));
    }
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "second lookup must be cached"
    );
}

#[tokio::test]
async fn resolver_reports_no_data_as_a_response() {
    let (upstream, _) = recording_upstream(QueryResponse {
        rcode: ResponseCode::NoError,
        answers: Vec::new(),
        authority: vec![soa_record("example.com.")],
    })
    .await;

    let result = resolver_for(&upstream)
        .resolve(&Query::query(name("www.example.com."), RecordType::AAAA))
        .await
        .unwrap();

    assert_eq!(result.rcode, ResponseCode::NoError);
    assert!(result.answers.is_empty());
    assert_eq!(result.authority[0].record_type(), RecordType::SOA);
}

/// `hickory-resolver` does not keep the CNAME chain of a negative answer.
#[tokio::test]
async fn resolver_preserves_nxdomain_but_not_cname_of_a_negative_answer() {
    let (upstream, _) = recording_upstream(QueryResponse {
        rcode: ResponseCode::NXDomain,
        answers: vec![cname_record("www.example.com.", "gone.example.net.")],
        authority: vec![soa_record("example.net.")],
    })
    .await;

    let result = resolver_for(&upstream)
        .resolve(&Query::query(name("www.example.com."), RecordType::A))
        .await
        .unwrap();

    assert_eq!(result.rcode, ResponseCode::NXDomain);
    assert!(result.answers.is_empty());
    assert_eq!(result.authority[0].record_type(), RecordType::SOA);
}

#[tokio::test]
async fn resolver_returns_an_error_when_upstream_fails() {
    let (upstream, _) = recording_upstream(response(ResponseCode::ServFail)).await;

    let result = resolver_for(&upstream)
        .resolve(&Query::query(name("www.example.com."), RecordType::A))
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn resolver_does_not_query_upstream_for_non_in_class() {
    let (upstream, seen) = recording_upstream(response(ResponseCode::NoError)).await;
    let mut query = Query::query(name("version.bind."), RecordType::TXT);
    query.set_query_class(DNSClass::CH);

    let result = resolver_for(&upstream).resolve(&query).await.unwrap();

    assert_eq!(result.rcode, ResponseCode::NotImp);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn resolver_does_not_apply_search_domains() {
    let (upstream, seen) =
        recording_upstream(answer(vec![a_record("host.", [192, 0, 2, 1])])).await;
    let config = ResolverConfig::from_parts(
        None,
        vec![name("corp.example.")],
        vec![name_server(&upstream)],
    );
    let inner = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .build()
        .unwrap();

    let result = HickoryResolver::new(inner)
        .resolve(&Query::query(name("host"), RecordType::A))
        .await
        .unwrap();

    assert_eq!(result.answers.len(), 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].query.name, name("host."));
}

#[tokio::test]
async fn server_and_resolver_work_together() {
    let (upstream, _) = recording_upstream(QueryResponse {
        rcode: ResponseCode::NXDomain,
        answers: Vec::new(),
        authority: vec![soa_record("example.com.")],
    })
    .await;
    let resolver = resolver_for(&upstream);
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let gateway = start(move |request: QueryRequest| {
        counter.fetch_add(1, Ordering::SeqCst);
        let resolver = resolver.clone();
        async move {
            resolver
                .resolve(&request.query)
                .await
                .unwrap_or_else(|_| response(ResponseCode::ServFail))
        }
    })
    .await;

    let (reply, _) = send_udp(gateway.udp, &query_message(42, "nx.example.com.")).await;

    assert_eq!(reply.metadata.id, 42);
    assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(reply.authorities[0].record_type(), RecordType::SOA);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}
