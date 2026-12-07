package tailnetd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// startControl runs an in-memory coordination server with its own DERP and STUN, the way
// tsnet's own tests do. It says every device is online, and lets devices take tag:exit.
func startControl(t *testing.T) (string, *testcontrol.Server) {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "tail-scale.ts.net",
		AllOnline:      true,
		TagOwners:      map[string][]string{"tag:exit": nil},
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL, control
}

func TestANodeJoinsComesBackAndLeaves(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL, _ := startControl(t)
	stateDir := t.TempDir()
	nodes := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	t.Cleanup(nodes.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	status, err := nodes.Join(ctx, "alpha", JoinRequest{
		Ephemeral:       true,
		ControlURL:      controlURL,
		StaticEndpoints: []string{"203.0.113.5:41700"},
	})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if status.State != "Running" || status.IPv4 == "" || status.FQDN != "alpha.tail-scale.ts.net" {
		t.Fatalf("status after join: %+v", status)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "alpha")); err != nil {
		t.Fatalf("state directory: %v", err)
	}

	again, err := nodes.Join(ctx, "alpha", JoinRequest{Ephemeral: true, ControlURL: controlURL})
	if err != nil {
		t.Fatalf("second join: %v", err)
	}
	if again.IPv4 != status.IPv4 {
		t.Fatalf("a second join changed the node: %+v vs %+v", again, status)
	}

	list, err := nodes.List(ctx)
	if err != nil || len(list) != 1 || list[0].Hostname != "alpha" {
		t.Fatalf("list: %v %+v", err, list)
	}

	if err := nodes.Leave(ctx, "alpha"); err != nil {
		t.Fatalf("leave: %v", err)
	}
	if _, err := nodes.Status(ctx, "alpha"); err == nil {
		t.Fatal("status after leave should fail")
	}
	if _, err := os.Stat(filepath.Join(stateDir, "alpha")); !os.IsNotExist(err) {
		t.Fatalf("state directory after leave: %v", err)
	}
}

func TestANodeThatComesBackWithOtherTagsIsLoggedOut(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL, _ := startControl(t)
	stateDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Registered without tags, then stopped as when the daemon exits: its keys stay. Not
	// ephemeral, so that the test's coordination server keeps it while it is away.
	first := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	status, err := first.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	first.Close()

	// Asked for no tags, it comes back as itself.
	second := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	again, err := second.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL})
	if err != nil {
		t.Fatalf("join again: %v", err)
	}
	if again.IPv4 != status.IPv4 {
		t.Fatalf("the node did not come back as itself: %+v vs %+v", again, status)
	}
	second.Close()

	// Asked for a tag it does not carry, it is logged out and its keys go: a key is needed.
	third := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	t.Cleanup(third.Close)
	_, err = third.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL, Tags: []string{"tag:exit"}})
	if e, ok := err.(*Error); !ok || e.Code != CodeNotAuthorized {
		t.Fatalf("expected not_authorized, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "alpha")); !os.IsNotExist(err) {
		t.Fatalf("state directory after a comeback with other tags: %v", err)
	}
	if _, err := third.Status(ctx, "alpha"); err == nil {
		t.Fatal("the node should not be running")
	}
}

func TestANodeThatIsUpWithOtherTagsIsNotTakenForOneThatIsToCarryThem(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL, _ := startControl(t)
	stateDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	nodes := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	t.Cleanup(nodes.Close)
	status, err := nodes.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	// Up without tags, it is not the node that is to carry one: it has to leave first.
	_, err = nodes.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL, Tags: []string{"tag:exit"}})
	if e, ok := err.(*Error); !ok || e.Code != CodeBadRequest {
		t.Fatalf("expected bad_request, got %v", err)
	}
	// Nothing else happens to it: it is up as before, keys and all.
	if _, err := os.Stat(filepath.Join(stateDir, "alpha")); err != nil {
		t.Fatalf("state directory: %v", err)
	}
	again, err := nodes.Join(ctx, "alpha", JoinRequest{ControlURL: controlURL})
	if err != nil {
		t.Fatalf("join without tags: %v", err)
	}
	if again.IPv4 != status.IPv4 {
		t.Fatalf("the node is not the one that was up: %+v vs %+v", again, status)
	}
}

func TestTagsAreTheSameInAnyOrderAndCase(t *testing.T) {
	for _, c := range []struct {
		a, b []string
		same bool
	}{
		{nil, nil, true},
		{[]string{"tag:a", "tag:b"}, []string{"tag:b", "tag:a", "tag:a"}, true},
		{[]string{"tag:team-a"}, []string{"tag:Team-A"}, true},
		{[]string{"tag:a"}, []string{"tag:a", "tag:b"}, false},
		{nil, []string{"tag:a"}, false},
	} {
		if got := sameTags(c.a, c.b); got != c.same {
			t.Errorf("sameTags(%v, %v) = %v", c.a, c.b, got)
		}
	}
}

func TestBadStaticEndpointsAreRefusedBeforeStarting(t *testing.T) {
	nodes := NewNodes(t.TempDir(), "", slog.Default())
	_, err := nodes.Join(context.Background(), "alpha", JoinRequest{StaticEndpoints: []string{"203.0.113.5"}})
	if e, ok := err.(*Error); !ok || e.Code != CodeBadRequest {
		t.Fatalf("expected bad_request, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(nodes.stateDir, "alpha")); !os.IsNotExist(err) {
		t.Fatalf("no directory should have been made: %v", err)
	}
}

// exitNodeFor runs a device that offers to be an exit node, with its routes approved. tsnet
// does not pass what it gets as an exit node on to the internet, so the device answers for
// the internet itself: a connection to echoAt is echoed, and where it came from noted.
func exitNodeFor(t *testing.T, ctx context.Context, controlURL string, control *testcontrol.Server, hostname string, echoAt netip.AddrPort, tags ...string) (*atomic.Value, func(bool)) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), hostname)
	srv := &tsnet.Server{
		Dir: dir, ControlURL: controlURL, Hostname: hostname, Store: new(mem.Store),
		Ephemeral: true, AdvertiseTags: tags, Logf: logger.Discard,
	}
	t.Cleanup(func() { srv.Close() })
	st, err := srv.Up(ctx)
	if err != nil {
		t.Fatalf("exit node: %v", err)
	}
	var from atomic.Value
	srv.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if dst != echoAt {
			return nil, true
		}
		from.Store(src)
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }, true
	})
	lc, err := srv.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: tsaddr.ExitRoutes()}, AdvertiseRoutesSet: true}); err != nil {
		t.Fatal(err)
	}
	key := st.Self.PublicKey
	approve := func(approved bool) {
		if approved {
			control.SetSubnetRoutes(key, tsaddr.ExitRoutes())
		} else {
			control.SetSubnetRoutes(key, nil)
		}
	}
	approve(true)
	return &from, approve
}

// eventually waits for f to hold, for up to d.
func eventually(t *testing.T, d time.Duration, what string, f func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func errorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestAnEgressNodeGoesOutThroughItsExitNodeAndNoOtherWay(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL, control := startControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// A public address standing for the internet past the exit node.
	internet := netip.MustParseAddrPort("93.184.216.34:8080")
	from, approve := exitNodeFor(t, ctx, controlURL, control, "jp-exit", internet, "tag:exit")

	stateDir := t.TempDir()
	nodes := NewNodes(stateDir, filepath.Join(stateDir, "inbound.sock"), slog.Default())
	t.Cleanup(nodes.Close)
	const egress = "mondenkind-egress-jp"
	if _, err := nodes.Join(ctx, egress, JoinRequest{
		Ephemeral:  true,
		ControlURL: controlURL,
		ExitNode:   &ExitNodeRequest{Name: "jp-exit", Tag: "tag:exit"},
	}); err != nil {
		t.Fatalf("join: %v", err)
	}
	var self NodeStatus
	eventually(t, 30*time.Second, "the exit node up", func() error {
		st, err := nodes.Status(ctx, egress)
		if err != nil {
			return err
		}
		if st.ExitNode == nil || !st.ExitNode.Up {
			return fmt.Errorf("%+v", st.ExitNode)
		}
		self = st
		return nil
	})
	if self.ExitNode.FQDN != "jp-exit.tail-scale.ts.net" || self.ExitNode.IPv4 == "" {
		t.Fatalf("exit node status: %+v", self.ExitNode)
	}

	// Through the exit node: it gets the connection from the egress node.
	conn, err := nodes.Dial(ctx, egress, internet.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := io.WriteString(conn, "hello"); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 5)
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("echo: %q %v", echo, err)
	}
	conn.Close()
	if src, _ := from.Load().(netip.AddrPort); src.Addr().String() != self.IPv4 {
		t.Fatalf("the exit node saw %v, not the egress node %s", src, self.IPv4)
	}

	// Names are resolved by the node, through the exit node, and dialed as addresses.
	resolved, err := nodes.Resolve(ctx, egress, "jp-exit.tail-scale.ts.net")
	if err != nil || len(resolved.Addresses) == 0 {
		t.Fatalf("resolve: %+v %v", resolved, err)
	}
	if _, err := nodes.Dial(ctx, egress, "example.com:443"); errorCode(err) != CodeBadRequest {
		t.Fatalf("dialing a name: %v", err)
	}
	if _, err := nodes.Dial(ctx, egress, "10.0.0.1:443"); errorCode(err) != CodeBadRequest {
		t.Fatalf("dialing a private address: %v", err)
	}

	// The exit routes withdrawn: nothing goes out and nothing is looked up, rather than
	// going by the host's network.
	approve(false)
	eventually(t, 30*time.Second, "the exit node down", func() error {
		st, err := nodes.Status(ctx, egress)
		if err != nil {
			return err
		}
		if st.ExitNode.Up {
			return errors.New("still up")
		}
		self = st
		return nil
	})
	if self.ExitNode.Reason != "jp-exit does not offer to be an exit node, or its exit routes are not approved" {
		t.Fatalf("reason: %q", self.ExitNode.Reason)
	}
	if _, err := nodes.Dial(ctx, egress, internet.String()); errorCode(err) != CodeExitNodeNotUp {
		t.Fatalf("dial without the exit node: %v", err)
	}
	if _, err := nodes.Resolve(ctx, egress, "example.com"); errorCode(err) != CodeExitNodeNotUp {
		t.Fatalf("resolve without the exit node: %v", err)
	}

	// Approved again, it is followed back up.
	approve(true)
	eventually(t, 30*time.Second, "the exit node back up", func() error {
		st, err := nodes.Status(ctx, egress)
		if err != nil {
			return err
		}
		if !st.ExitNode.Up {
			return errors.New(st.ExitNode.Reason)
		}
		return nil
	})

	// A node is an egress node or not from when it is first brought up.
	if _, err := nodes.Join(ctx, egress, JoinRequest{Ephemeral: true, ControlURL: controlURL}); errorCode(err) != CodeBadRequest {
		t.Fatalf("joining an egress node without its exit node: %v", err)
	}
}
