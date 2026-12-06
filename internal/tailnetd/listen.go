package tailnetd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"time"

	"tailscale.com/tsnet"
)

// How long connecting to ProxyBox's inbound socket may take.
const inboundTimeout = 5 * time.Second

// listener is one port a node accepts connections on. Each connection is handed to
// ProxyBox over its inbound socket, headed by an InboundHeader.
type listener struct {
	node string
	port uint16
	ln   net.Listener
	log  *slog.Logger
}

// openListener starts accepting on the node's port.
func (n *node) openListener(port uint16, inboundPath string) error {
	if _, ok := n.listeners[port]; ok {
		return nil
	}
	ln, err := n.srv.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return Internal(fmt.Errorf("listening on %d: %w", port, err))
	}
	l := &listener{node: n.hostname, port: port, ln: ln, log: n.log.With("port", port)}
	n.listeners[port] = l
	go l.accept(inboundPath)
	l.log.Info("listening")
	return nil
}

// closeListener stops accepting on the port. Connections already handed over go on.
func (n *node) closeListener(port uint16) {
	if l, ok := n.listeners[port]; ok {
		l.ln.Close()
		delete(n.listeners, port)
		l.log.Info("stopped listening")
	}
}

func (n *node) closeListeners() {
	for port := range n.listeners {
		n.closeListener(port)
	}
}

func (l *listener) accept(inboundPath string) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				l.log.Warn("accept failed", "error", err)
			}
			return
		}
		go l.handOver(conn, inboundPath)
	}
}

// handOver gives an accepted connection to ProxyBox: connects to its inbound socket,
// sends the header, and relays once ProxyBox has accepted it.
func (l *listener) handOver(conn net.Conn, inboundPath string) {
	peer := conn.RemoteAddr().String()
	inbound, err := net.DialTimeout("unix", inboundPath, inboundTimeout)
	if err != nil {
		l.log.Warn("ProxyBox is not taking connections; closing", "peer", peer, "error", err)
		conn.Close()
		return
	}
	if err := writeHeader(inbound, InboundHeader{Node: l.node, Port: l.port, Peer: peer}); err != nil {
		l.log.Warn("could not announce a connection", "peer", peer, "error", err)
		inbound.Close()
		conn.Close()
		return
	}
	reader := newHeaderReader(inbound)
	var reply StreamReply
	if err := readHeader(inbound, reader, &reply); err != nil {
		l.log.Warn("no answer about a connection", "peer", peer, "error", err)
		inbound.Close()
		conn.Close()
		return
	}
	if !reply.OK {
		l.log.Info("connection refused by ProxyBox", "peer", peer, "code", reply.Code, "reason", reply.Message)
		inbound.Close()
		conn.Close()
		return
	}
	l.log.Debug("connection handed over", "peer", peer)
	end := relay(conn, nil, inbound, reader)
	l.log.Log(context.Background(), end.level(), "connection ended",
		append([]any{"peer", peer}, end.attrs("received", "sent")...)...)
}

// Listen makes the node accept connections on the port; a port it already listens on
// stays as it is.
func (ns *Nodes) Listen(ctx context.Context, hostname string, port uint16) error {
	n, ok := ns.get(hostname)
	if !ok {
		return UnknownNode(hostname)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.srv == nil {
		return &Error{Status: 409, Code: CodeNotRunning, Message: "node " + hostname + " is not running"}
	}
	return n.openListener(port, ns.inboundPath)
}

// Unlisten stops the node accepting on the port.
func (ns *Nodes) Unlisten(ctx context.Context, hostname string, port uint16) error {
	n, ok := ns.get(hostname)
	if !ok {
		return UnknownNode(hostname)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closeListener(port)
	return nil
}

// Dial connects from the node to target (host:port) over the tailnet. A host that is a
// name is resolved by the tailnet's own resolver first (tsnet's Dial would ask the host's
// DNS for anything but a MagicDNS name, and a name behind a subnet router is not there),
// and its addresses are tried in order. An egress node dials differently: dialEgress.
func (ns *Nodes) Dial(ctx context.Context, hostname, target string) (net.Conn, error) {
	n, ok := ns.get(hostname)
	if !ok {
		return nil, UnknownNode(hostname)
	}
	n.mu.Lock()
	srv, exit := n.srv, n.exit
	n.mu.Unlock()
	if srv == nil {
		return nil, &Error{Status: 409, Code: CodeNotRunning, Message: "node " + hostname + " is not running"}
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, BadRequest("target %q is not host:port", target)
	}
	if exit != nil {
		return dialEgress(ctx, hostname, srv, exit, host, port)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		conn, err := srv.Dial(ctx, "tcp", target)
		if err != nil {
			return nil, &Error{Code: CodeDialFailed, Message: err.Error()}
		}
		return conn, nil
	}
	resolved, err := ns.Resolve(ctx, hostname, host)
	if err != nil {
		return nil, err
	}
	if len(resolved.Addresses) == 0 {
		return nil, &Error{Code: CodeDialFailed, Message: "no address for " + host}
	}
	var last error
	for _, address := range resolved.Addresses {
		conn, err := srv.Dial(ctx, "tcp", net.JoinHostPort(address, port))
		if err == nil {
			ns.log.Debug("dialed by name", "node", hostname, "name", host, "address", address, "port", port)
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, &Error{Code: CodeDialFailed, Message: fmt.Sprintf("%s (%v): %v", host, resolved.Addresses, last)}
}

// dialEgress connects from an egress node to a public address, through its exit node and
// in no other way: the address is a public one, given as an address (ProxyBox resolves
// names through the node first, and decides), the exit node is up, the tailnet routes the
// address to it, and the connection goes through netstack, which never falls back to the
// host's network the way tsnet's Dial does.
func dialEgress(ctx context.Context, hostname string, srv *tsnet.Server, exit *exitNode, host, port string) (net.Conn, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, BadRequest("an egress node dials addresses, not names; %q is not one", host)
	}
	addr = addr.Unmap()
	if !isPublic(addr) {
		return nil, BadRequest("an egress node dials public addresses only; %s is not one", addr)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, BadRequest("port %q is not a port", port)
	}
	if !exit.current().Up {
		return nil, exit.notUp(hostname)
	}
	dialer := srv.Sys().Dialer.Get()
	if dialer.UseNetstackForIP == nil || dialer.NetstackDialTCP == nil || !dialer.UseNetstackForIP(addr) {
		return nil, &Error{Status: 503, Code: CodeExitNodeNotUp, Message: fmt.Sprintf("node %s: the tailnet does not route %s through the exit node yet", hostname, addr)}
	}
	conn, err := dialer.NetstackDialTCP(ctx, netip.AddrPortFrom(addr, uint16(p)))
	if err != nil {
		return nil, &Error{Code: CodeDialFailed, Message: fmt.Sprintf("%s through the exit node: %v", netip.AddrPortFrom(addr, uint16(p)), err)}
	}
	return conn, nil
}
