package tailnetd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
	"tailscale.com/types/views"
)

// node is one tsnet server. srv is nil until start succeeded.
type node struct {
	hostname string
	dir      string
	log      *slog.Logger

	mu        nodeMutex
	srv       *tsnet.Server
	lc        *local.Client
	listeners map[uint16]*listener
	// exit is the exit node of an egress node, nil for any other; set before srv.
	exit *exitNode
	// stopExit ends the following of the exit node.
	stopExit context.CancelFunc
}

func newNode(hostname, dir string, log *slog.Logger) *node {
	return &node{hostname: hostname, dir: dir, log: log, listeners: map[uint16]*listener{}}
}

// How long to wait for the authorization URL once the node turns out to need a login.
const authURLWait = 5 * time.Second

// start brings the node up and waits until it is running.
func (n *node) start(ctx context.Context, req JoinRequest) error {
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		return Internal(fmt.Errorf("state directory: %w", err))
	}
	srv := &tsnet.Server{
		Dir:        n.dir,
		Hostname:   n.hostname,
		Ephemeral:  req.Ephemeral,
		AuthKey:    req.AuthKey,
		ControlURL: req.ControlURL,
		Port:       req.UDPPort,
		Logf:       func(format string, args ...any) { n.log.Debug(fmt.Sprintf(format, args...)) },
		UserLogf:   func(format string, args ...any) { n.log.Info(fmt.Sprintf(format, args...)) },
	}
	if err := srv.Start(); err != nil {
		srv.Close()
		return Internal(fmt.Errorf("starting tsnet: %w", err))
	}
	lc, err := srv.LocalClient()
	if err != nil {
		srv.Close()
		return Internal(fmt.Errorf("local client: %w", err))
	}
	n.srv, n.lc = srv, lc
	// Subnet routes are accepted, so that hosts behind a subnet router can be dialed;
	// ProxyBox's policy decides which of them an environment may reach. An egress node
	// accepts none: what it dials goes to the internet through its exit node, and a subnet
	// route over a public range would take it elsewhere.
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: req.ExitNode == nil}, RouteAllSet: true}); err != nil {
		n.close()
		return Internal(fmt.Errorf("accepting routes: %w", err))
	}
	n.setStaticEndpoints(req.StaticEndpoints)
	if err := n.waitRunning(ctx, req.AuthKey != ""); err != nil {
		n.close()
		return err
	}
	if req.AuthKey == "" && len(req.Tags) > 0 {
		if err := n.checkTags(ctx, req.Tags); err != nil {
			return err
		}
	}
	if req.ExitNode != nil {
		n.exit = newExitNode(*req.ExitNode)
		follow, stop := context.WithCancel(context.Background())
		n.stopExit = stop
		n.checkExitNode(ctx, lc, n.exit)
		go n.followExitNode(follow, lc, n.exit)
	}
	return nil
}

// waitRunning follows the backend's state until it is running. Without an auth key, a
// node the coordination server does not know is reported as not authorized, with the URL
// a browser could authorize it at, if one arrived in time; with a key, NeedsLogin is
// passed through while the key is used.
func (n *node) waitRunning(ctx context.Context, haveKey bool) error {
	watcher, err := n.lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return Internal(fmt.Errorf("watching state: %w", err))
	}
	defer watcher.Close()
	var needsLoginSince time.Time
	var authURL string
	for {
		notify, err := watcher.Next()
		if err != nil {
			if ctx.Err() != nil {
				return Internal(fmt.Errorf("node %s did not come up in time", n.hostname))
			}
			return Internal(fmt.Errorf("watching state: %w", err))
		}
		if notify.ErrMessage != nil {
			return Internal(fmt.Errorf("backend: %s", *notify.ErrMessage))
		}
		if notify.BrowseToURL != nil {
			authURL = *notify.BrowseToURL
		}
		if notify.State != nil {
			switch *notify.State {
			case ipn.Running:
				return nil
			case ipn.NeedsMachineAuth:
				return Internal(errors.New("the node needs machine authorization"))
			case ipn.NeedsLogin:
				if haveKey {
					continue
				}
				if needsLoginSince.IsZero() {
					needsLoginSince = time.Now()
					if err := n.lc.StartLoginInteractive(ctx); err != nil {
						n.log.Debug("could not start the login flow", "error", err)
					}
				}
			}
		}
		if !needsLoginSince.IsZero() && (authURL != "" || time.Since(needsLoginSince) > authURLWait) {
			return NotAuthorized(n.hostname, authURL)
		}
	}
}

// setStaticEndpoints tells the node what to announce besides what it discovers. Called
// with the lock held and srv set.
func (n *node) setStaticEndpoints(endpoints []string) {
	eps := make([]netip.AddrPort, 0, len(endpoints))
	for _, ep := range endpoints {
		ap, err := parseEndpoint(ep)
		if err != nil {
			n.log.Warn("ignoring static endpoint", "endpoint", ep, "error", err)
			continue
		}
		eps = append(eps, ap)
	}
	ms, ok := n.srv.Sys().MagicSock.GetOK()
	if !ok {
		n.log.Warn("no magicsock yet; static endpoints not set")
		return
	}
	ms.SetStaticEndpoints(views.SliceOf(eps))
}

func parseEndpoint(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("port 0")
	}
	return ap, nil
}

// status asks the backend. Called with the lock held and srv set.
func (n *node) status(ctx context.Context) (NodeStatus, error) {
	st, err := n.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return NodeStatus{}, Internal(fmt.Errorf("status: %w", err))
	}
	out := NodeStatus{Hostname: n.hostname, State: st.BackendState}
	for _, ip := range st.TailscaleIPs {
		switch {
		case ip.Is4() && out.IPv4 == "":
			out.IPv4 = ip.String()
		case ip.Is6() && out.IPv6 == "":
			out.IPv6 = ip.String()
		}
	}
	if st.Self != nil {
		out.FQDN = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	for port := range n.listeners {
		out.Listening = append(out.Listening, port)
	}
	slices.Sort(out.Listening)
	if n.exit != nil {
		exit := n.exit.current()
		out.ExitNode = &exit
	}
	if st.BackendState == "Running" {
		if suffixes, err := dnsSuffixes(ctx, n.lc); err == nil {
			out.DNSSuffixes = suffixes
		} else {
			n.log.Debug("dns config not available", "error", err)
		}
	}
	return out, nil
}

// checkTags makes sure that a node that came back as itself carries the tags it is to
// carry: the ones its key gave it when it was first registered may have been others. One
// that does not is logged out, stopped and its keys removed, and is reported as not
// authorized, so that it is joined again with a key for the tags it is to carry. Called
// with the lock held and srv set.
func (n *node) checkTags(ctx context.Context, want []string) error {
	carried, err := n.tags(ctx)
	if err != nil {
		n.close()
		return err
	}
	if sameTags(carried, want) {
		return nil
	}
	n.log.Info("node came back with other tags; logging it out, to be joined with a key for the ones it is to carry",
		"carried", carried, "wanted", want)
	if err := n.logout(ctx); err != nil {
		n.log.Warn("logout failed; the device will expire on its own", "error", err)
	}
	n.close()
	if err := os.RemoveAll(n.dir); err != nil {
		return Internal(fmt.Errorf("removing %s: %w", n.dir, err))
	}
	return NotAuthorized(n.hostname, "")
}

// tags are the tags the running node carries, as the coordination server gave them.
func (n *node) tags(ctx context.Context) ([]string, error) {
	st, err := n.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, Internal(fmt.Errorf("status: %w", err))
	}
	if st.Self == nil || st.Self.Tags == nil {
		return nil, nil
	}
	return st.Self.Tags.AsSlice(), nil
}

// sameTags says whether a and b hold the same tags, in whatever order and case: Tailscale
// reads the tags of a policy file in lower case.
func sameTags(a, b []string) bool {
	set := func(tags []string) []string {
		lower := make([]string, len(tags))
		for i, tag := range tags {
			lower[i] = strings.ToLower(tag)
		}
		slices.Sort(lower)
		return slices.Compact(lower)
	}
	return slices.Equal(set(a), set(b))
}

// logout expires the node's key at the coordination server.
func (n *node) logout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return n.lc.Logout(ctx)
}

// close stops the node; its keys stay. Called with the lock held.
func (n *node) close() {
	if n.stopExit != nil {
		n.stopExit()
		n.stopExit = nil
	}
	n.closeListeners()
	if n.srv != nil {
		if err := n.srv.Close(); err != nil {
			n.log.Debug("closing tsnet", "error", err)
		}
	}
	n.srv, n.lc = nil, nil
}
