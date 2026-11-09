package tailnetd

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeBackend remembers joins and answers from a table.
type fakeBackend struct {
	joined map[string]JoinRequest
	// unauthorized nodes are refused until a join carries a key.
	unauthorized map[string]bool
	listening    []uint16
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{joined: map[string]JoinRequest{}, unauthorized: map[string]bool{}}
}

func (f *fakeBackend) Join(_ context.Context, hostname string, req JoinRequest) (NodeStatus, error) {
	if f.unauthorized[hostname] && req.AuthKey == "" {
		return NodeStatus{}, NotAuthorized(hostname, "https://login.example/a/123")
	}
	f.joined[hostname] = req
	return NodeStatus{Hostname: hostname, State: "Running", IPv4: "100.64.0.1"}, nil
}

func (f *fakeBackend) Status(_ context.Context, hostname string) (NodeStatus, error) {
	if _, ok := f.joined[hostname]; !ok {
		return NodeStatus{}, UnknownNode(hostname)
	}
	return NodeStatus{Hostname: hostname, State: "Running", IPv4: "100.64.0.1"}, nil
}

func (f *fakeBackend) Leave(_ context.Context, hostname string) error {
	delete(f.joined, hostname)
	return nil
}

func (f *fakeBackend) Listen(_ context.Context, hostname string, port uint16) error {
	if _, ok := f.joined[hostname]; !ok {
		return UnknownNode(hostname)
	}
	f.listening = append(f.listening, port)
	return nil
}

func (f *fakeBackend) Unlisten(_ context.Context, hostname string, port uint16) error {
	return nil
}

func (f *fakeBackend) WhoIs(_ context.Context, hostname, address string) (PeerInfo, error) {
	if _, ok := f.joined[hostname]; !ok {
		return PeerInfo{}, UnknownNode(hostname)
	}
	if address != "100.64.0.2" {
		return PeerInfo{}, &Error{Status: 404, Code: CodeUnknownPeer, Message: "nobody"}
	}
	return PeerInfo{Node: PeerNode{Hostname: "laptop", IPv4: address}, User: &PeerUser{Login: "alice@example.com"}}, nil
}

func (f *fakeBackend) Resolve(_ context.Context, hostname, name string) (ResolveResponse, error) {
	return ResolveResponse{Name: name, Addresses: []string{"10.0.0.5"}, Routed: true}, nil
}

func (f *fakeBackend) DNSSuffixes(_ context.Context, hostname string) ([]string, error) {
	return []string{"internal"}, nil
}

func (f *fakeBackend) List(context.Context) ([]NodeStatus, error) {
	var out []NodeStatus
	for hostname := range f.joined {
		out = append(out, NodeStatus{Hostname: hostname, State: "Running"})
	}
	return out, nil
}

func do(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var decoded map[string]any
	if rec.Body.Len() > 0 && rec.Body.Bytes()[0] == '{' {
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("%s %s: body %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code, decoded
}

func TestNodesAreJoinedAskedAboutAndLeft(t *testing.T) {
	backend := newFakeBackend()
	h := NewHandler(backend, slog.Default())

	code, body := do(t, h, "GET", "/health", "")
	if code != 200 || body["ok"] != true {
		t.Fatalf("health: %d %v", code, body)
	}

	code, body = do(t, h, "GET", "/nodes/alpha", "")
	if code != 404 || body["error"] != CodeUnknownNode {
		t.Fatalf("unknown node: %d %v", code, body)
	}

	code, body = do(t, h, "PUT", "/nodes/alpha", `{"ephemeral":true,"udp_port":41700,"static_endpoints":["203.0.113.5:41700"]}`)
	if code != 200 || body["state"] != "Running" || body["ipv4"] != "100.64.0.1" {
		t.Fatalf("join: %d %v", code, body)
	}
	if got := backend.joined["alpha"]; got.UDPPort != 41700 || len(got.StaticEndpoints) != 1 || !got.Ephemeral {
		t.Fatalf("request not passed through: %+v", got)
	}

	code, body = do(t, h, "GET", "/nodes/alpha", "")
	if code != 200 || body["hostname"] != "alpha" {
		t.Fatalf("status: %d %v", code, body)
	}

	code, _ = do(t, h, "PUT", "/nodes/alpha/listen/22", "")
	if code != 204 || len(backend.listening) != 1 || backend.listening[0] != 22 {
		t.Fatalf("listen: %d %v", code, backend.listening)
	}
	code, body = do(t, h, "PUT", "/nodes/alpha/listen/0", "")
	if code != 400 || body["error"] != CodeBadRequest {
		t.Fatalf("listen on port 0: %d %v", code, body)
	}
	code, body = do(t, h, "PUT", "/nodes/nobody/listen/22", "")
	if code != 404 || body["error"] != CodeUnknownNode {
		t.Fatalf("listen on an unknown node: %d %v", code, body)
	}
	code, _ = do(t, h, "DELETE", "/nodes/alpha/listen/22", "")
	if code != 204 {
		t.Fatalf("unlisten: %d", code)
	}

	code, body = do(t, h, "GET", "/nodes/alpha/whois?addr=100.64.0.2", "")
	if code != 200 || body["user"].(map[string]any)["login"] != "alice@example.com" {
		t.Fatalf("whois: %d %v", code, body)
	}
	code, body = do(t, h, "GET", "/nodes/alpha/whois?addr=100.64.0.9", "")
	if code != 404 || body["error"] != CodeUnknownPeer {
		t.Fatalf("whois nobody: %d %v", code, body)
	}
	code, body = do(t, h, "GET", "/nodes/alpha/whois", "")
	if code != 400 {
		t.Fatalf("whois without addr: %d %v", code, body)
	}
	code, body = do(t, h, "GET", "/nodes/alpha/resolve?name=db.internal", "")
	if code != 200 || body["routed"] != true || body["addresses"].([]any)[0] != "10.0.0.5" {
		t.Fatalf("resolve: %d %v", code, body)
	}
	code, body = do(t, h, "GET", "/nodes/alpha/dns", "")
	if code != 200 || body["suffixes"].([]any)[0] != "internal" {
		t.Fatalf("dns: %d %v", code, body)
	}

	code, _ = do(t, h, "DELETE", "/nodes/alpha", "")
	if code != 204 {
		t.Fatalf("leave: %d", code)
	}
	code, _ = do(t, h, "GET", "/nodes/alpha", "")
	if code != 404 {
		t.Fatalf("after leave: %d", code)
	}
}

func TestAnUnauthorizedNodeSaysSoWithTheURL(t *testing.T) {
	backend := newFakeBackend()
	backend.unauthorized["beta"] = true
	h := NewHandler(backend, slog.Default())

	code, body := do(t, h, "PUT", "/nodes/beta", `{}`)
	if code != 403 || body["error"] != CodeNotAuthorized || body["auth_url"] != "https://login.example/a/123" {
		t.Fatalf("without a key: %d %v", code, body)
	}
	code, body = do(t, h, "PUT", "/nodes/beta", `{"auth_key":"tskey-auth-test"}`)
	if code != 200 || body["state"] != "Running" {
		t.Fatalf("with a key: %d %v", code, body)
	}
}

func TestHostnamesAreLabels(t *testing.T) {
	h := NewHandler(newFakeBackend(), slog.Default())
	for _, bad := range []string{"Alpha", "a_b", "-a", "a.b", strings.Repeat("a", 64)} {
		code, body := do(t, h, "PUT", "/nodes/"+bad, `{}`)
		if code != 400 || body["error"] != CodeBadRequest {
			t.Errorf("%q: %d %v", bad, code, body)
		}
	}
	for _, good := range []string{"a", "dev-1", strings.Repeat("a", 63)} {
		if code, body := do(t, h, "PUT", "/nodes/"+good, `{}`); code != 200 {
			t.Errorf("%q: %d %v", good, code, body)
		}
	}
	if code, body := do(t, h, "PUT", "/nodes/alpha", `{"ephemeral":`); code != 400 || body["error"] != CodeBadRequest {
		t.Errorf("malformed body: %d %v", code, body)
	}
}
