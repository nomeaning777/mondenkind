package tailnetd

import (
	"context"
	"log/slog"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
)

// startDNSServer answers A queries for db.internal with 10.9.8.7 and NXDOMAIN for
// everything else, over UDP on loopback.
func startDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer := answerDNS(buf[:n]); answer != nil {
				_, _ = pc.WriteTo(answer, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func answerDNS(query []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	header.Response = true
	header.Authoritative = true
	if question.Name.String() != "db.internal." {
		header.RCode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.EnableCompression()
	_ = builder.StartQuestions()
	_ = builder.Question(question)
	_ = builder.StartAnswers()
	if header.RCode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeA {
		_ = builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{10, 9, 8, 7}})
	}
	out, err := builder.Finish()
	if err != nil {
		return nil
	}
	return out
}

func TestNodesLookUpPeersAndNames(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	dnsServer := startDNSServer(t)
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap: derpMap,
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
			Routes: map[string][]*dnstype.Resolver{
				"internal": {{Addr: dnsServer}},
			},
		},
		MagicDNSDomain: "tail-scale.ts.net",
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	controlURL := control.HTTPTestServer.URL

	dir := t.TempDir()
	proxybox := startFakeProxyBox(t, filepath.Join(dir, "inbound.sock"))
	nodes := NewNodes(filepath.Join(dir, "state"), filepath.Join(dir, "inbound.sock"), slog.Default())
	t.Cleanup(nodes.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	alpha, err := nodes.Join(ctx, "alpha", JoinRequest{Ephemeral: true, ControlURL: controlURL})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := nodes.Join(ctx, "beta", JoinRequest{Ephemeral: true, ControlURL: controlURL})
	if err != nil {
		t.Fatal(err)
	}

	suffixes, err := nodes.DNSSuffixes(ctx, "alpha")
	if err != nil || len(suffixes) != 1 || suffixes[0] != "internal" {
		t.Fatalf("dns suffixes: %v %v", suffixes, err)
	}
	if status, err := nodes.Status(ctx, "alpha"); err != nil || len(status.DNSSuffixes) != 1 {
		t.Fatalf("status carries the suffixes: %+v %v", status, err)
	}

	resolved, err := nodes.Resolve(ctx, "alpha", "db.internal")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !resolved.Routed || len(resolved.Addresses) != 1 || resolved.Addresses[0] != "10.9.8.7" || len(resolved.Resolvers) != 1 || resolved.Resolvers[0] != dnsServer {
		t.Fatalf("resolve: %+v", resolved)
	}
	resolved, err = nodes.Resolve(ctx, "alpha", "nothing.internal.")
	if err != nil || len(resolved.Addresses) != 0 || !resolved.Routed {
		t.Fatalf("a name that does not exist: %+v %v", resolved, err)
	}
	if _, err := nodes.Resolve(ctx, "alpha", "bad name"); err == nil {
		t.Fatal("a name with a space should be refused")
	}

	// Who is at beta's address, as alpha sees it: beta, owned by the test user.
	who, err := nodes.WhoIs(ctx, "alpha", beta.IPv4)
	if err != nil {
		t.Fatalf("whois: %v", err)
	}
	if who.Node.Hostname != "beta" || who.Node.IPv4 != beta.IPv4 || who.Node.FQDN != "beta.tail-scale.ts.net" || who.User == nil || who.User.Login == "" {
		t.Fatalf("whois: %+v %+v", who.Node, who.User)
	}
	if _, err := nodes.WhoIs(ctx, "alpha", "100.127.255.254"); err == nil {
		t.Fatal("nobody should be at an unused address")
	} else if e, ok := err.(*Error); !ok || e.Code != CodeUnknownPeer {
		t.Fatalf("expected unknown_peer, got %v", err)
	}
	if _, err := nodes.WhoIs(ctx, "alpha", "not-an-address"); err == nil {
		t.Fatal("a bad address should be refused")
	}

	// A connection's peer address, as handed over, names the dialing node.
	if err := nodes.Listen(ctx, "alpha", 8080); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := nodes.Dial(ctx, "beta", net.JoinHostPort(alpha.IPv4, "8080"))
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("beta could not reach alpha: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	select {
	case header := <-proxybox.headers:
		who, err := nodes.WhoIs(ctx, "alpha", header.Peer)
		if err != nil || who.Node.Hostname != "beta" {
			t.Fatalf("whois of the peer %s: %+v %v", header.Peer, who, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no connection handed over")
	}
}

func TestAnswersAreRead(t *testing.T) {
	header := dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeServerFailure}
	builder := dnsmessage.NewBuilder(nil, header)
	out, _ := builder.Finish()
	if _, err := addressesIn(out); err == nil {
		t.Fatal("a server failure should be an error")
	}
	if _, err := addressesIn([]byte("junk")); err == nil {
		t.Fatal("junk should be an error")
	}
	if !underAny("a.b.internal", []string{"internal"}) || underAny("internalx", []string{"internal"}) || !underAny("Internal.", []string{"internal"}) {
		t.Fatal("suffix matching")
	}
}
