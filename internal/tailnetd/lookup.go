package tailnetd

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
)

// What a node knows about the tailnet: who is at an address, what a name resolves to,
// which names the tailnet's split DNS takes care of.

// PeerInfo is a device on the tailnet and, for a person's device, the person.
type PeerInfo struct {
	Node PeerNode `json:"node"`
	// User is the device's owner as Tailscale reports it. A tagged device's is the
	// pseudo user tagged-devices; the tags say what the device is.
	User *PeerUser `json:"user,omitempty"`
}

// PeerNode is the device.
type PeerNode struct {
	Hostname string   `json:"hostname"`
	FQDN     string   `json:"fqdn,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	IPv4     string   `json:"ipv4,omitempty"`
	IPv6     string   `json:"ipv6,omitempty"`
}

// PeerUser is the person.
type PeerUser struct {
	Login       string `json:"login"`
	DisplayName string `json:"display_name,omitempty"`
}

// ResolveResponse is what a name resolves to on the tailnet.
type ResolveResponse struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	// Routed says a split DNS route of the tailnet covers the name, so the answer came
	// from that route's servers rather than the default resolvers.
	Routed bool `json:"routed"`
	// Resolvers are the servers the tailnet's resolver asks for this name.
	Resolvers []string `json:"resolvers,omitempty"`
}

// Error codes of lookups, besides the control API's.
const (
	CodeUnknownPeer   = "unknown_peer"
	CodeResolveFailed = "resolve_failed"
)

// How long a lookup may take.
const lookupTimeout = 10 * time.Second

// local returns the node's local client, or why there is none.
func (ns *Nodes) local(hostname string) (*local.Client, error) {
	lc, _, err := ns.localAndExit(hostname)
	return lc, err
}

// localAndExit returns the node's local client and, for an egress node, its exit node.
func (ns *Nodes) localAndExit(hostname string) (*local.Client, *exitNode, error) {
	n, ok := ns.get(hostname)
	if !ok {
		return nil, nil, UnknownNode(hostname)
	}
	n.mu.Lock()
	lc, exit := n.lc, n.exit
	n.mu.Unlock()
	if lc == nil {
		return nil, nil, &Error{Status: 409, Code: CodeNotRunning, Message: "node " + hostname + " is not running"}
	}
	return lc, exit, nil
}

// WhoIs tells who is at a tailnet address (ip or ip:port), as the node sees it.
func (ns *Nodes) WhoIs(ctx context.Context, hostname, address string) (PeerInfo, error) {
	if _, err := netip.ParseAddrPort(address); err != nil {
		if _, err := netip.ParseAddr(address); err != nil {
			return PeerInfo{}, BadRequest("address %q is not an ip or ip:port", address)
		}
	}
	lc, err := ns.local(hostname)
	if err != nil {
		return PeerInfo{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	who, err := lc.WhoIs(ctx, address)
	if err != nil {
		if errors.Is(err, local.ErrPeerNotFound) {
			return PeerInfo{}, &Error{Status: 404, Code: CodeUnknownPeer, Message: "nobody at " + address}
		}
		return PeerInfo{}, Internal(fmt.Errorf("whois: %w", err))
	}
	if who.Node == nil {
		return PeerInfo{}, &Error{Status: 404, Code: CodeUnknownPeer, Message: "nobody at " + address}
	}
	return peerInfo(who.Node, who.UserProfile), nil
}

func peerInfo(node *tailcfg.Node, user *tailcfg.UserProfile) PeerInfo {
	info := PeerInfo{Node: PeerNode{
		Hostname: node.ComputedName,
		FQDN:     strings.TrimSuffix(node.Name, "."),
		Tags:     node.Tags,
	}}
	if info.Node.Hostname == "" && node.Hostinfo.Valid() {
		info.Node.Hostname = node.Hostinfo.Hostname()
	}
	for _, prefix := range node.Addresses {
		addr := prefix.Addr()
		switch {
		case addr.Is4() && info.Node.IPv4 == "":
			info.Node.IPv4 = addr.String()
		case addr.Is6() && info.Node.IPv6 == "":
			info.Node.IPv6 = addr.String()
		}
	}
	if user != nil && user.LoginName != "" {
		info.User = &PeerUser{Login: user.LoginName, DisplayName: user.DisplayName}
	}
	return info
}

// DNSSuffixes are the name suffixes the tailnet's split DNS routes to servers of its
// own, without trailing dots and without the catch-all.
func (ns *Nodes) DNSSuffixes(ctx context.Context, hostname string) ([]string, error) {
	lc, err := ns.local(hostname)
	if err != nil {
		return nil, err
	}
	return dnsSuffixes(ctx, lc)
}

func dnsSuffixes(ctx context.Context, lc *local.Client) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	config, err := lc.DNSConfig(ctx)
	if err != nil {
		return nil, Internal(fmt.Errorf("dns config: %w", err))
	}
	suffixes := make([]string, 0, len(config.Routes))
	for suffix := range config.Routes {
		suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
		if suffix == "" {
			continue
		}
		suffixes = append(suffixes, suffix)
	}
	sort.Strings(suffixes)
	return suffixes, nil
}

// underAny tells whether name is one of the suffixes or below one.
func underAny(name string, suffixes []string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, suffix := range suffixes {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}

// Resolve asks the tailnet's resolver for the name's addresses: a split DNS route's
// servers for a name under one of the suffixes, the default resolvers otherwise. On an
// egress node the default resolver is the exit node's (Tailscale sends every lookup of a
// node that uses an exit node there, unless the tailnet's settings name resolvers for use
// with exit nodes), and nothing is asked while the exit node is not up: a lookup must not
// leave by the host's network either.
func (ns *Nodes) Resolve(ctx context.Context, hostname, name string) (ResolveResponse, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " /\\") {
		return ResolveResponse{}, BadRequest("name %q is not a DNS name", name)
	}
	lc, exit, err := ns.localAndExit(hostname)
	if err != nil {
		return ResolveResponse{}, err
	}
	if exit != nil && !exit.current().Up {
		return ResolveResponse{}, exit.notUp(hostname)
	}
	suffixes, err := dnsSuffixes(ctx, lc)
	if err != nil {
		return ResolveResponse{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	out := ResolveResponse{Name: name, Addresses: []string{}, Routed: underAny(name, suffixes)}
	for _, queryType := range []string{"A", "AAAA"} {
		answer, resolvers, err := lc.QueryDNS(ctx, name, queryType)
		if err != nil {
			return ResolveResponse{}, &Error{Status: 502, Code: CodeResolveFailed, Message: fmt.Sprintf("%s %s: %v", queryType, name, err)}
		}
		addresses, err := addressesIn(answer)
		if err != nil {
			return ResolveResponse{}, &Error{Status: 502, Code: CodeResolveFailed, Message: fmt.Sprintf("%s %s: %v", queryType, name, err)}
		}
		out.Addresses = append(out.Addresses, addresses...)
		if out.Resolvers == nil {
			for _, r := range resolvers {
				out.Resolvers = append(out.Resolvers, r.Addr)
			}
		}
	}
	return out, nil
}

// addressesIn reads the A and AAAA records of a DNS answer. A name that does not exist
// has none; any other failure of the server is an error.
func addressesIn(message []byte) ([]string, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil {
		return nil, fmt.Errorf("malformed answer: %w", err)
	}
	switch header.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, nil
	default:
		return nil, errors.New("the server answered " + header.RCode.String())
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, fmt.Errorf("malformed answer: %w", err)
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		return nil, fmt.Errorf("malformed answer: %w", err)
	}
	var addresses []string
	for _, answer := range answers {
		switch body := answer.Body.(type) {
		case *dnsmessage.AResource:
			addresses = append(addresses, netip.AddrFrom4(body.A).String())
		case *dnsmessage.AAAAResource:
			addresses = append(addresses, netip.AddrFrom16(body.AAAA).String())
		}
	}
	return addresses, nil
}
