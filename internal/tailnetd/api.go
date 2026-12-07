// Package tailnetd is the Tailscale side of ProxyBox: a daemon that runs ProxyBox's nodes
// with tsnet and is told what to do over a Unix socket.
//
// ProxyBox keeps the policy and the identities: it mints the auth keys, assigns the ports,
// decides who may connect. This daemon only has to be Tailscale: one [tsnet.Server] per
// node, listening, dialing, and the tailnet's own view of peers and names.
//
// The control API is HTTP/1.1 with JSON bodies on control.sock:
//
//	GET    /health
//	GET    /nodes
//	PUT    /nodes/{hostname}   join (idempotent); the body is a JoinRequest
//	GET    /nodes/{hostname}   the node's NodeStatus
//	DELETE /nodes/{hostname}   leave: log out, stop, forget the keys
//	PUT    /nodes/{hostname}/listen/{port}   accept connections on the port
//	DELETE /nodes/{hostname}/listen/{port}   stop accepting
//	GET    /nodes/{hostname}/whois?addr=     who is at a tailnet address (PeerInfo)
//	GET    /nodes/{hostname}/resolve?name=   a name's addresses on the tailnet (ResolveResponse)
//	GET    /nodes/{hostname}/dns             the suffixes the tailnet's split DNS covers
//
// Errors are an ErrorResponse with a stable code.
//
// A node joined with an exit node is an egress node, which dials public addresses alone,
// through that exit node alone, and resolves names through it (exitnode.go).
//
// Connections go over two more sockets, one connection each, headed by a line of JSON
// (see frame.go): dial.sock, where ProxyBox asks a node for a connection to a target,
// and ProxyBox's own inbound socket, where the daemon hands over each connection a node
// accepted on a port it was told to listen on.
package tailnetd

import (
	"fmt"
	"net/http"
	"regexp"
)

// JoinRequest brings a node up, or applies to one that is up already.
type JoinRequest struct {
	// AuthKey is needed the first time and again when an ephemeral node has been away
	// long enough to be forgotten. Never logged.
	AuthKey string `json:"auth_key,omitempty"`
	// Ephemeral nodes leave nothing behind once gone.
	Ephemeral bool `json:"ephemeral"`
	// ControlURL is the coordination server; Tailscale's own when empty.
	ControlURL string `json:"control_url,omitempty"`
	// UDPPort is the fixed port the node's WireGuard socket binds; ephemeral when 0.
	UDPPort uint16 `json:"udp_port,omitempty"`
	// StaticEndpoints are host:port addresses the node announces to peers besides what
	// it discovers, for a node whose port is forwarded to it.
	StaticEndpoints []string `json:"static_endpoints,omitempty"`
	// ExitNode makes the node an egress node: what it dials goes to the internet through
	// this exit node, and nowhere else (see exitnode.go). Given when the node is first
	// brought up; a later join may name another exit node, but not make an egress node of
	// a node that is not one, or the other way round.
	ExitNode *ExitNodeRequest `json:"exit_node,omitempty"`
	// Tags are the tags the node is to carry and no others, which an auth key gives it,
	// compared in any order and case. A node that comes back as itself, without an auth
	// key, carrying other tags is logged out and its keys removed, and the join answers not
	// authorized: joined again with a key for these tags, it carries them. A node that is
	// up carrying others is refused (bad request); it has to leave first. Not looked at
	// when empty: such a node comes back as the device it is, whatever it carries.
	Tags []string `json:"tags,omitempty"`
}

// NodeStatus is what the daemon knows about one node.
type NodeStatus struct {
	Hostname string `json:"hostname"`
	// State is the backend's: Running, Starting, NeedsLogin, Stopped, NoState.
	State string `json:"state"`
	IPv4  string `json:"ipv4,omitempty"`
	IPv6  string `json:"ipv6,omitempty"`
	// FQDN is the node's MagicDNS name, without the trailing dot.
	FQDN string `json:"fqdn,omitempty"`
	// Listening are the ports the node accepts connections on.
	Listening []uint16 `json:"listening,omitempty"`
	// DNSSuffixes are the suffixes the tailnet's split DNS covers, for a running node.
	DNSSuffixes []string `json:"dns_suffixes,omitempty"`
	// ExitNode is how an egress node's exit node stands; absent for any other node.
	ExitNode *ExitNodeStatus `json:"exit_node,omitempty"`
}

// ErrorResponse is the body of every error answer.
type ErrorResponse struct {
	Code    string `json:"error"`
	Message string `json:"message"`
	// AuthURL is where a browser could authorize the node, with code not_authorized.
	AuthURL string `json:"auth_url,omitempty"`
}

// Error codes.
const (
	CodeBadRequest    = "bad_request"
	CodeUnknownNode   = "unknown_node"
	CodeNotAuthorized = "not_authorized"
	CodeInternal      = "internal"
)

// Error is an error with a code and an HTTP status.
type Error struct {
	Status  int
	Code    string
	Message string
	AuthURL string
}

func (e *Error) Error() string { return e.Message }

// BadRequest is a request that cannot be served as it is.
func BadRequest(format string, args ...any) *Error {
	return &Error{Status: http.StatusBadRequest, Code: CodeBadRequest, Message: fmt.Sprintf(format, args...)}
}

// UnknownNode names a node the daemon does not run.
func UnknownNode(hostname string) *Error {
	return &Error{Status: http.StatusNotFound, Code: CodeUnknownNode, Message: "no node named " + hostname}
}

// NotAuthorized is a node the coordination server does not know and no auth key was
// given for; joining again with a key fixes it.
func NotAuthorized(hostname, authURL string) *Error {
	return &Error{
		Status:  http.StatusForbidden,
		Code:    CodeNotAuthorized,
		Message: "node " + hostname + " is not authorized; join with an auth key",
		AuthURL: authURL,
	}
}

// Internal is a failure of the daemon's own.
func Internal(err error) *Error {
	return &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: err.Error()}
}

// hostnamePattern is a DNS label, as ProxyBox restricts node names to; also what keeps a
// hostname from naming a path outside the state directory.
var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostname tells whether a hostname is one the daemon accepts.
func ValidHostname(hostname string) bool {
	return hostnamePattern.MatchString(hostname)
}
