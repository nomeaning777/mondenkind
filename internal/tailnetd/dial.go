package tailnetd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"time"
)

// Dialer opens connections from nodes; Nodes is the real one.
type Dialer interface {
	// Dial connects from the node to target (host:port) over the tailnet.
	Dial(ctx context.Context, hostname, target string) (net.Conn, error)
}

// Error codes of dial replies, besides the control API's.
const (
	CodeNotRunning = "not_running"
	CodeDialFailed = "dial_failed"
)

// How long a dial may take before it is given up.
const dialTimeout = 60 * time.Second

// DialServer serves dial.sock: a connection per dial, headed by a DialHeader.
type DialServer struct {
	dialer Dialer
	log    *slog.Logger
}

// NewDialServer serves dials through a dialer.
func NewDialServer(dialer Dialer, log *slog.Logger) *DialServer {
	return &DialServer{dialer: dialer, log: log}
}

// Serve accepts dials on the listener until it is closed.
func (s *DialServer) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serve(conn)
	}
}

func (s *DialServer) serve(client net.Conn) {
	reader := newHeaderReader(client)
	var header DialHeader
	if err := readHeader(client, reader, &header); err != nil {
		s.log.Debug("dial: bad header", "error", err)
		_ = writeHeader(client, StreamReply{Code: CodeBadRequest, Message: err.Error()})
		client.Close()
		return
	}
	if err := checkTarget(header.Target); err != nil {
		_ = writeHeader(client, StreamReply{Code: CodeBadRequest, Message: err.Error()})
		client.Close()
		return
	}
	if !ValidHostname(header.Node) {
		_ = writeHeader(client, StreamReply{Code: CodeBadRequest, Message: "node " + strconv.Quote(header.Node) + " is not a DNS label"})
		client.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	upstream, err := s.dialer.Dial(ctx, header.Node, header.Target)
	cancel()
	if err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = &Error{Code: CodeDialFailed, Message: err.Error()}
		}
		s.log.Debug("dial failed", "node", header.Node, "target", header.Target, "error", e.Message)
		_ = writeHeader(client, StreamReply{Code: e.Code, Message: e.Message})
		client.Close()
		return
	}
	if err := writeHeader(client, StreamReply{OK: true}); err != nil {
		upstream.Close()
		client.Close()
		return
	}
	s.log.Debug("dialed", "node", header.Node, "target", header.Target)
	end := relay(client, reader, upstream, nil)
	s.log.Log(context.Background(), end.level(), "dial ended",
		append([]any{"node", header.Node, "target", header.Target}, end.attrs("sent", "received")...)...)
}

// checkTarget accepts host:port with a port.
func checkTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return errors.New("target is not host:port")
	}
	if host == "" {
		return errors.New("target has no host")
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return errors.New("target has no port")
	}
	return nil
}
