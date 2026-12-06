package tailnetd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProxyBox takes the connections nodes hand over: it records each header, refuses
// port 8081, and otherwise echoes what it reads in upper case until EOF.
type fakeProxyBox struct {
	headers chan InboundHeader
}

func startFakeProxyBox(t *testing.T, path string) *fakeProxyBox {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeProxyBox{headers: make(chan InboundHeader, 16)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeProxyBox) serve(conn net.Conn) {
	defer conn.Close()
	reader := newHeaderReader(conn)
	var header InboundHeader
	if err := readHeader(conn, reader, &header); err != nil {
		return
	}
	f.headers <- header
	if header.Port == 8081 {
		_ = writeHeader(conn, StreamReply{Code: "refused", Message: "not for you"})
		return
	}
	if err := writeHeader(conn, StreamReply{OK: true}); err != nil {
		return
	}
	buf := make([]byte, 1024)
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			if _, err := conn.Write(bytes.ToUpper(buf[:n])); err != nil {
				return
			}
		}
		if err != nil {
			break
		}
	}
	_ = conn.(*net.UnixConn).CloseWrite()
	// Drain until the other side is done too, so that it sees our half-close first.
	_, _ = io.Copy(io.Discard, reader)
}

// dial asks the dial server for a connection; the reply and the reader to go on with.
func dial(t *testing.T, path string, header DialHeader) (net.Conn, *headerReader, StreamReply) {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeHeader(conn, header); err != nil {
		t.Fatal(err)
	}
	reader := newHeaderReader(conn)
	var reply StreamReply
	if err := readHeader(conn, reader, &reply); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return conn, reader, reply
}

func TestConnectionsFlowBothWaysBetweenNodes(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a coordination server")
	}
	controlURL, _ := startControl(t)
	dir := t.TempDir()
	inboundPath := filepath.Join(dir, "inbound.sock")
	proxybox := startFakeProxyBox(t, inboundPath)
	nodes := NewNodes(filepath.Join(dir, "state"), inboundPath, slog.Default())
	t.Cleanup(nodes.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	alpha, err := nodes.Join(ctx, "alpha", JoinRequest{Ephemeral: true, ControlURL: controlURL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodes.Join(ctx, "beta", JoinRequest{Ephemeral: true, ControlURL: controlURL}); err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{8080, 8081} {
		if err := nodes.Listen(ctx, "alpha", port); err != nil {
			t.Fatalf("listen %d: %v", port, err)
		}
	}
	if err := nodes.Listen(ctx, "alpha", 8080); err != nil {
		t.Fatalf("listening twice: %v", err)
	}
	status, err := nodes.Status(ctx, "alpha")
	if err != nil || len(status.Listening) != 2 || status.Listening[0] != 8080 || status.Listening[1] != 8081 {
		t.Fatalf("status: %v %+v", err, status)
	}

	dialPath := filepath.Join(dir, "dial.sock")
	dialLn, err := net.Listen("unix", dialPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialLn.Close() })
	go NewDialServer(nodes, slog.Default()).Serve(dialLn)

	// The first connection between fresh nodes may be tried before they have found each
	// other; keep asking for a little while.
	var conn net.Conn
	var reader *headerReader
	deadline := time.Now().Add(30 * time.Second)
	for {
		var reply StreamReply
		conn, reader, reply = dial(t, dialPath, DialHeader{Node: "beta", Target: net.JoinHostPort(alpha.IPv4, "8080")})
		if reply.OK {
			break
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatalf("beta could not reach alpha: %+v", reply)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if _, err := conn.Write([]byte("hello, alpha")); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len("hello, alpha"))
	if _, err := io.ReadFull(reader, echoed); err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if string(echoed) != "HELLO, ALPHA" {
		t.Fatalf("echo: %q", echoed)
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if rest, err := io.ReadAll(reader); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q %v", rest, err)
	}
	conn.Close()
	select {
	case header := <-proxybox.headers:
		if header.Node != "alpha" || header.Port != 8080 || !strings.Contains(header.Peer, ":") {
			t.Fatalf("inbound header: %+v", header)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ProxyBox saw no connection")
	}

	// By name: the tailnet's resolver knows alpha's MagicDNS name.
	conn, reader, reply := dial(t, dialPath, DialHeader{Node: "beta", Target: "alpha.tail-scale.ts.net:8080"})
	if !reply.OK {
		t.Fatalf("dial by name: %+v", reply)
	}
	if _, err := conn.Write([]byte("by name")); err != nil {
		t.Fatal(err)
	}
	echoed = make([]byte, len("by name"))
	if _, err := io.ReadFull(reader, echoed); err != nil || string(echoed) != "BY NAME" {
		t.Fatalf("echo by name: %q %v", echoed, err)
	}
	conn.Close()
	<-proxybox.headers
	conn, _, reply = dial(t, dialPath, DialHeader{Node: "beta", Target: "nothing.tail-scale.ts.net:8080"})
	conn.Close()
	if reply.OK || reply.Code != CodeDialFailed {
		t.Fatalf("dial of a name that does not exist: %+v", reply)
	}

	// A connection ProxyBox refuses is accepted on the tailnet, then closed with nothing.
	conn, reader, reply = dial(t, dialPath, DialHeader{Node: "beta", Target: net.JoinHostPort(alpha.IPv4, "8081")})
	if !reply.OK {
		t.Fatalf("dial to the refusing port: %+v", reply)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if rest, err := io.ReadAll(reader); err != nil || len(rest) != 0 {
		t.Fatalf("refused connection: %q %v", rest, err)
	}
	conn.Close()
	<-proxybox.headers

	// Once alpha stops listening, dialing the port fails.
	if err := nodes.Unlisten(ctx, "alpha", 8081); err != nil {
		t.Fatal(err)
	}
	conn, _, reply = dial(t, dialPath, DialHeader{Node: "beta", Target: net.JoinHostPort(alpha.IPv4, "8081")})
	conn.Close()
	if reply.OK || reply.Code != CodeDialFailed {
		t.Fatalf("dial to a closed port: %+v", reply)
	}

	// Headers that cannot be served are answered before anything is dialed.
	for _, bad := range []struct {
		header DialHeader
		code   string
	}{
		{DialHeader{Node: "nobody", Target: "100.64.0.1:80"}, CodeUnknownNode},
		{DialHeader{Node: "beta", Target: "100.64.0.1"}, CodeBadRequest},
		{DialHeader{Node: "beta", Target: ":80"}, CodeBadRequest},
		{DialHeader{Node: "Beta", Target: "100.64.0.1:80"}, CodeBadRequest},
	} {
		conn, _, reply := dial(t, dialPath, bad.header)
		conn.Close()
		if reply.OK || reply.Code != bad.code {
			t.Errorf("%+v: %+v", bad.header, reply)
		}
	}
}

func TestHeadersAreOneLineAndBounded(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = writeHeader(b, DialHeader{Node: "n", Target: "h:1"})
		_, _ = b.Write([]byte("payload"))
	}()
	reader := newHeaderReader(a)
	var header DialHeader
	if err := readHeader(a, reader, &header); err != nil || header.Node != "n" || header.Target != "h:1" {
		t.Fatalf("%+v %v", header, err)
	}
	rest := make([]byte, 7)
	if _, err := io.ReadFull(reader, rest); err != nil || string(rest) != "payload" {
		t.Fatalf("what follows the header: %q %v", rest, err)
	}

	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	go func() { _, _ = d.Write(bytes.Repeat([]byte("x"), maxHeader+1)) }()
	if err := readHeader(c, newHeaderReader(c), &header); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("an overlong header should be refused: %v", err)
	}
}
