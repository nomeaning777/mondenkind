package tailnetd

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// A node joined with an exit node is an egress node: it sends what it dials to the
// internet through that exit node and in no other way, and resolves names through it.
//
// The exit node is named, the way `tailscale set --exit-node` names one: by its MagicDNS
// name. A name may pass from one device to another (the old one deleted, a new one joining
// under the name), so the node looks again now and then and follows the name; a tag, when
// one is asked for, keeps a device that should not be the exit node from becoming it.
//
// tsnet's own Dial goes out over the host's network whenever the tailnet has no route to
// an address: before the exit node is chosen, once its routes are withdrawn, once it is
// gone. An egress node never dials that way. It dials through netstack, which sends only
// over the tailnet, and only while the exit node is up.

// ExitNodeRequest names the exit node a node is to reach the internet through.
type ExitNodeRequest struct {
	// Name is the exit node's MagicDNS name: its first label (jp-exit) or the whole name.
	Name string `json:"name"`
	// Tag, when set, is a tag the exit node must carry.
	Tag string `json:"tag,omitempty"`
}

// ExitNodeStatus is how an egress node's exit node stands.
type ExitNodeStatus struct {
	// Name and Tag are what was asked for.
	Name string `json:"name"`
	Tag  string `json:"tag,omitempty"`
	// Up says connections may go out through the exit node now.
	Up bool `json:"up"`
	// Reason says why they may not, when the exit node is not up.
	Reason string `json:"reason,omitempty"`
	// The device chosen, once one is.
	ID   string `json:"id,omitempty"`
	FQDN string `json:"fqdn,omitempty"`
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// Error code of an egress node whose exit node is not up, besides the others.
const CodeExitNodeNotUp = "exit_node_not_up"

// How often an egress node looks at the tailnet again for its exit node.
const exitNodeCheck = 5 * time.Second

func validExitNodeRequest(req *ExitNodeRequest) error {
	if req == nil {
		return nil
	}
	name := strings.TrimSuffix(req.Name, ".")
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " /\\:") {
		return fmt.Errorf("exit node %q is not a MagicDNS name", req.Name)
	}
	if req.Tag != "" && !strings.HasPrefix(req.Tag, "tag:") {
		return fmt.Errorf("exit node tag %q does not begin with tag:", req.Tag)
	}
	return nil
}

// exitNode is what an egress node knows of its exit node: what was asked for, and how it
// stood when last looked at.
type exitNode struct {
	want   atomic.Pointer[ExitNodeRequest]
	status atomic.Pointer[ExitNodeStatus]
	// kick asks the follower to look now.
	kick chan struct{}
}

func newExitNode(want ExitNodeRequest) *exitNode {
	e := &exitNode{kick: make(chan struct{}, 1)}
	e.want.Store(&want)
	e.status.Store(&ExitNodeStatus{Name: want.Name, Tag: want.Tag, Reason: "the exit node has not been looked for yet"})
	return e
}

// current is how the exit node stood when last looked at.
func (e *exitNode) current() ExitNodeStatus {
	return *e.status.Load()
}

// ask changes what is asked for, and has the follower look at once.
func (e *exitNode) ask(want ExitNodeRequest) {
	e.want.Store(&want)
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// notUp is the error of a dial or a lookup that the exit node cannot carry now.
func (e *exitNode) notUp(hostname string) error {
	st := e.current()
	return &Error{Status: 503, Code: CodeExitNodeNotUp, Message: fmt.Sprintf("node %s: exit node %s is not up: %s", hostname, st.Name, st.Reason)}
}

// magicDNSName tells whether a peer is the one called name: its MagicDNS name's first label
// or the whole name, letters in any case, as `tailscale set --exit-node` matches.
func magicDNSName(ps *ipnstate.PeerStatus, suffix, name string) bool {
	fqdn := strings.TrimSuffix(ps.DNSName, ".")
	name = strings.TrimSuffix(name, ".")
	if fqdn == "" || name == "" {
		return false
	}
	if strings.EqualFold(fqdn, name) {
		return true
	}
	suffix = strings.TrimSuffix(suffix, ".")
	base := fqdn
	if suffix != "" && len(fqdn) > len(suffix)+1 && strings.EqualFold(fqdn[len(fqdn)-len(suffix):], suffix) && fqdn[len(fqdn)-len(suffix)-1] == '.' {
		base = fqdn[:len(fqdn)-len(suffix)-1]
	} else if i := strings.IndexByte(fqdn, '.'); i > 0 {
		base = fqdn[:i]
	}
	return strings.EqualFold(base, name)
}

func hasTag(ps *ipnstate.PeerStatus, tag string) bool {
	if ps.Tags == nil {
		return false
	}
	for _, t := range ps.Tags.All() {
		if t == tag {
			return true
		}
	}
	return false
}

// chooseExitNode picks the exit node that want names among the peers st shows: the device
// of that MagicDNS name, carrying the tag if one is asked for, that offers to be an exit
// node and is approved as one. The reason says why there is none.
func chooseExitNode(st *ipnstate.Status, want ExitNodeRequest) (*ipnstate.PeerStatus, string) {
	var named []*ipnstate.PeerStatus
	for _, ps := range st.Peer {
		if magicDNSName(ps, st.MagicDNSSuffix, want.Name) {
			named = append(named, ps)
		}
	}
	if len(named) == 0 {
		return nil, fmt.Sprintf("no device named %s on the tailnet", want.Name)
	}
	if want.Tag != "" {
		tagged := named[:0:0]
		for _, ps := range named {
			if hasTag(ps, want.Tag) {
				tagged = append(tagged, ps)
			}
		}
		if len(tagged) == 0 {
			return nil, fmt.Sprintf("the device named %s does not carry %s", want.Name, want.Tag)
		}
		named = tagged
	}
	var offering []*ipnstate.PeerStatus
	for _, ps := range named {
		if ps.ExitNodeOption {
			offering = append(offering, ps)
		}
	}
	switch len(offering) {
	case 0:
		return nil, fmt.Sprintf("%s does not offer to be an exit node, or its exit routes are not approved", want.Name)
	case 1:
		return offering[0], ""
	default:
		return nil, fmt.Sprintf("%d devices are named %s; name one by its whole MagicDNS name", len(offering), want.Name)
	}
}

// followExitNode looks for the exit node until ctx ends: at once, every exitNodeCheck, and
// whenever asked to. The lock is not held: lc stays good until ctx ends.
func (n *node) followExitNode(ctx context.Context, lc localClient, e *exitNode) {
	ticker := time.NewTicker(exitNodeCheck)
	defer ticker.Stop()
	for {
		n.checkExitNode(ctx, lc, e)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-e.kick:
		}
	}
}

// localClient is what of tsnet's local client an egress node uses.
type localClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

// checkExitNode chooses the exit node, makes it the node's own if it is not already, and
// notes how it stands.
func (n *node) checkExitNode(ctx context.Context, lc localClient, e *exitNode) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	want := *e.want.Load()
	out := ExitNodeStatus{Name: want.Name, Tag: want.Tag}
	before := e.current()
	defer func() {
		e.status.Store(&out)
		if out.Up != before.Up || out.Reason != before.Reason || out.ID != before.ID {
			if out.Up {
				n.log.Info("the exit node is up", "exit_node", out.FQDN, "id", out.ID)
			} else {
				n.log.Warn("the exit node is not up", "exit_node", want.Name, "reason", out.Reason)
			}
		}
	}()
	st, err := lc.Status(ctx)
	if err != nil {
		out.Reason = "the node's status is not available: " + err.Error()
		return
	}
	if st.BackendState != ipn.Running.String() {
		out.Reason = "the node is " + st.BackendState
		return
	}
	peer, reason := chooseExitNode(st, want)
	if peer == nil {
		out.Reason = reason
		return
	}
	out.ID = string(peer.ID)
	out.FQDN = strings.TrimSuffix(peer.DNSName, ".")
	for _, ip := range peer.TailscaleIPs {
		switch {
		case ip.Is4() && out.IPv4 == "":
			out.IPv4 = ip.String()
		case ip.Is6() && out.IPv6 == "":
			out.IPv6 = ip.String()
		}
	}
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		out.Reason = "the node's preferences are not available: " + err.Error()
		return
	}
	if prefs.ExitNodeID != peer.ID {
		if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs:         ipn.Prefs{ExitNodeID: peer.ID},
			ExitNodeIDSet: true,
		}); err != nil {
			out.Reason = "choosing the exit node failed: " + err.Error()
			return
		}
		n.log.Info("exit node chosen", "exit_node", out.FQDN, "id", peer.ID)
		// The status that follows tells whether the choice took.
		if st, err = lc.Status(ctx); err != nil {
			out.Reason = "the node's status is not available: " + err.Error()
			return
		}
	}
	if !peer.Online {
		out.Reason = out.FQDN + " is offline"
		return
	}
	if st.ExitNodeStatus == nil || st.ExitNodeStatus.ID != tailcfg.StableNodeID(out.ID) {
		out.Reason = "the exit node is not in use yet"
		return
	}
	if !st.ExitNodeStatus.Online {
		out.Reason = out.FQDN + " is offline"
		return
	}
	out.Up = true
}

// Addresses an egress node dials: public ones alone, as ProxyBox decides; its own check
// is the second. The same ranges as ProxyBox's is_public_address.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// isPublic tells whether addr is somewhere on the internet: none of the ranges above, an
// IPv4-mapped address judged as the IPv4 address it maps.
func isPublic(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range nonPublic {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
