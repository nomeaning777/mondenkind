package tailnetd

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// startControl runs an in-memory coordination server with its own DERP and STUN, the way
// tsnet's own tests do.
func startControl(t *testing.T) string {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: "tail-scale.ts.net",
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL
}

func TestANodeJoinsComesBackAndLeaves(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL := startControl(t)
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
