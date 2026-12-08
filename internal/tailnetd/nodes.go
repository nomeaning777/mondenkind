package tailnetd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Nodes runs the nodes with tsnet. Each has a directory of its own under the state
// directory, named after it, where tsnet keeps its keys; a node that comes back finds
// them there and is the same device as before.
type Nodes struct {
	stateDir    string
	inboundPath string
	log         *slog.Logger
	// JoinTimeout bounds how long a join waits for the node to be running.
	JoinTimeout time.Duration

	mu    sync.Mutex
	nodes map[string]*node
}

// DefaultJoinTimeout is how long a join waits for the node to be running.
const DefaultJoinTimeout = 90 * time.Second

// NewNodes runs nodes whose keys live under stateDir. Connections the nodes accept are
// handed to ProxyBox at the Unix socket inboundPath.
func NewNodes(stateDir, inboundPath string, log *slog.Logger) *Nodes {
	return &Nodes{
		stateDir:    stateDir,
		inboundPath: inboundPath,
		log:         log,
		JoinTimeout: DefaultJoinTimeout,
		nodes:       map[string]*node{},
	}
}

// Join brings the node up. A node that is up already has the request's static endpoints
// applied and its status returned; nothing else about it changes.
func (ns *Nodes) Join(ctx context.Context, hostname string, req JoinRequest) (NodeStatus, error) {
	for _, ep := range req.StaticEndpoints {
		if _, err := parseEndpoint(ep); err != nil {
			return NodeStatus{}, BadRequest("static endpoint %q: %v", ep, err)
		}
	}
	if err := validExitNodeRequest(req.ExitNode); err != nil {
		return NodeStatus{}, BadRequest("%v", err)
	}
	n, fresh := ns.claim(hostname)
	n.mu.Lock()
	defer n.mu.Unlock()
	if !fresh {
		if n.srv == nil {
			// Claimed by a join that failed meanwhile; start over.
			fresh = true
		} else {
			// Up already, as the device it is: it carries the tags it was joined with, so
			// one that is to carry others is not taken for it.
			if len(req.Tags) > 0 {
				carried, err := n.tags(ctx)
				if err != nil {
					return NodeStatus{}, err
				}
				if !sameTags(carried, req.Tags) {
					return NodeStatus{}, BadRequest("node %s is up carrying tags %v, not %v; it has to leave first", hostname, carried, req.Tags)
				}
			}
			switch {
			case req.ExitNode == nil && n.exit != nil:
				return NodeStatus{}, BadRequest("node %s is up as an egress node; it has to leave first", hostname)
			case req.ExitNode != nil && n.exit == nil:
				return NodeStatus{}, BadRequest("node %s is up without an exit node; it has to leave first", hostname)
			case req.ExitNode != nil:
				n.exit.ask(*req.ExitNode)
			}
			n.setStaticEndpoints(req.StaticEndpoints)
			return n.status(ctx)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, ns.JoinTimeout)
	defer cancel()
	if err := n.start(ctx, req); err != nil {
		ns.forget(hostname, n)
		return NodeStatus{}, err
	}
	ns.log.Info("node is up", "node", hostname)
	return n.status(ctx)
}

// claim returns the node of that name, making one if there is none; fresh says which.
func (ns *Nodes) claim(hostname string) (n *node, fresh bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if n, ok := ns.nodes[hostname]; ok {
		return n, false
	}
	n = newNode(hostname, filepath.Join(ns.stateDir, hostname), ns.log.With("node", hostname))
	ns.nodes[hostname] = n
	return n, true
}

// forget drops the node from the map if it is still the one there.
func (ns *Nodes) forget(hostname string, n *node) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if ns.nodes[hostname] == n {
		delete(ns.nodes, hostname)
	}
}

func (ns *Nodes) get(hostname string) (*node, bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	n, ok := ns.nodes[hostname]
	return n, ok
}

// Status of a running node.
func (ns *Nodes) Status(ctx context.Context, hostname string) (NodeStatus, error) {
	n, ok := ns.get(hostname)
	if !ok {
		return NodeStatus{}, UnknownNode(hostname)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.srv == nil {
		return NodeStatus{Hostname: hostname, State: "Starting"}, nil
	}
	return n.status(ctx)
}

// Leave logs the node out, so that an ephemeral device is deleted at once rather than
// when its grace period ends, stops it, and removes its keys. A node the daemon does not
// run only has its directory removed, if there is one.
func (ns *Nodes) Leave(ctx context.Context, hostname string) error {
	n, ok := ns.get(hostname)
	if ok {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.srv != nil {
			if err := n.logout(ctx); err != nil {
				// Not fatal: an ephemeral device goes away on its own once offline.
				ns.log.Warn("logout failed; the device will expire on its own", "node", hostname, "error", err)
			}
			n.close()
		}
		ns.forget(hostname, n)
	}
	dir := filepath.Join(ns.stateDir, hostname)
	if err := os.RemoveAll(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Internal(fmt.Errorf("removing %s: %w", dir, err))
	}
	ns.log.Info("node left", "node", hostname)
	return nil
}

// List the running nodes, by name.
func (ns *Nodes) List(ctx context.Context) ([]NodeStatus, error) {
	ns.mu.Lock()
	nodes := make([]*node, 0, len(ns.nodes))
	for _, n := range ns.nodes {
		nodes = append(nodes, n)
	}
	ns.mu.Unlock()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].hostname < nodes[j].hostname })
	out := make([]NodeStatus, 0, len(nodes))
	for _, n := range nodes {
		status, err := ns.Status(ctx, n.hostname)
		if err != nil {
			continue
		}
		out = append(out, status)
	}
	return out, nil
}

// Close stops every node without logging it out: they come back as themselves.
func (ns *Nodes) Close() {
	ns.mu.Lock()
	nodes := ns.nodes
	ns.nodes = map[string]*node{}
	ns.mu.Unlock()
	for _, n := range nodes {
		n.mu.Lock()
		n.close()
		n.mu.Unlock()
	}
}
