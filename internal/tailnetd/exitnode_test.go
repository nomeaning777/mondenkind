package tailnetd

import (
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func peer(id, dnsName string, offers bool, tags ...string) *ipnstate.PeerStatus {
	ps := &ipnstate.PeerStatus{
		ID:             tailcfg.StableNodeID(id),
		DNSName:        dnsName,
		HostName:       "localhost",
		ExitNodeOption: offers,
		Online:         true,
	}
	if len(tags) > 0 {
		v := views.SliceOf(tags)
		ps.Tags = &v
	}
	return ps
}

func status(peers ...*ipnstate.PeerStatus) *ipnstate.Status {
	st := &ipnstate.Status{MagicDNSSuffix: "tail1234.ts.net", Peer: map[key.NodePublic]*ipnstate.PeerStatus{}}
	for _, ps := range peers {
		st.Peer[key.NewNode().Public()] = ps
	}
	return st
}

func TestTheExitNodeIsChosenByItsMagicDNSName(t *testing.T) {
	jp := peer("n1", "jp-exit.tail1234.ts.net.", true, "tag:exit")
	other := peer("n2", "jp-exit-1.tail1234.ts.net.", true, "tag:exit")
	laptop := peer("n3", "laptop.tail1234.ts.net.", false)
	st := status(jp, other, laptop)

	for _, name := range []string{"jp-exit", "JP-Exit", "jp-exit.tail1234.ts.net", "jp-exit.tail1234.ts.net."} {
		got, reason := chooseExitNode(st, ExitNodeRequest{Name: name})
		if got != jp {
			t.Errorf("%q: got %v (%s)", name, got, reason)
		}
	}
	// The OS's host name, the same on every device here, is not what is matched.
	if got, reason := chooseExitNode(st, ExitNodeRequest{Name: "localhost"}); got != nil || reason != "no device named localhost on the tailnet" {
		t.Errorf("by host name: %v %q", got, reason)
	}
	if got, _ := chooseExitNode(st, ExitNodeRequest{Name: "jp-exit", Tag: "tag:exit"}); got != jp {
		t.Errorf("with the tag: %v", got)
	}
}

func TestAnExitNodeThatIsNotFitIsNotChosen(t *testing.T) {
	cases := []struct {
		name   string
		st     *ipnstate.Status
		want   ExitNodeRequest
		reason string
	}{
		{
			"nobody of that name",
			status(peer("n1", "laptop.tail1234.ts.net.", true)),
			ExitNodeRequest{Name: "jp-exit"},
			"no device named jp-exit on the tailnet",
		},
		{
			"without the tag",
			status(peer("n1", "jp-exit.tail1234.ts.net.", true, "tag:server")),
			ExitNodeRequest{Name: "jp-exit", Tag: "tag:exit"},
			"the device named jp-exit does not carry tag:exit",
		},
		{
			"untagged",
			status(peer("n1", "jp-exit.tail1234.ts.net.", true)),
			ExitNodeRequest{Name: "jp-exit", Tag: "tag:exit"},
			"the device named jp-exit does not carry tag:exit",
		},
		{
			"routes not approved",
			status(peer("n1", "jp-exit.tail1234.ts.net.", false)),
			ExitNodeRequest{Name: "jp-exit"},
			"jp-exit does not offer to be an exit node, or its exit routes are not approved",
		},
		{
			"two of the name in another tailnet's suffix",
			&ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				key.NewNode().Public(): peer("n1", "jp-exit.a.ts.net.", true),
				key.NewNode().Public(): peer("n2", "jp-exit.b.ts.net.", true),
			}},
			ExitNodeRequest{Name: "jp-exit"},
			"2 devices are named jp-exit; name one by its whole MagicDNS name",
		},
	}
	for _, c := range cases {
		got, reason := chooseExitNode(c.st, c.want)
		if got != nil || reason != c.reason {
			t.Errorf("%s: got %v, %q; want %q", c.name, got, reason, c.reason)
		}
	}
}

func TestExitNodeRequestsAreChecked(t *testing.T) {
	for _, bad := range []ExitNodeRequest{{Name: ""}, {Name: "a b"}, {Name: "a/b"}, {Name: "a:1"}, {Name: "jp", Tag: "exit"}, {Name: strings.Repeat("a", 254)}} {
		if validExitNodeRequest(&bad) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	for _, good := range []*ExitNodeRequest{nil, {Name: "jp-exit"}, {Name: "jp-exit.tail1234.ts.net.", Tag: "tag:exit"}} {
		if err := validExitNodeRequest(good); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
}

func TestOnlyPublicAddressesAreEgress(t *testing.T) {
	for _, public := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"} {
		if !isPublic(netip.MustParseAddr(public)) {
			t.Errorf("%s is public", public)
		}
	}
	for _, private := range []string{
		"0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.1",
		"203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fc00::1",
		"fd7a:115c:a1e0::1", "fe80::1", "ff02::1", "2001:db8::1", "::ffff:10.0.0.1",
	} {
		if isPublic(netip.MustParseAddr(private)) {
			t.Errorf("%s is not public", private)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("the zero address is not public")
	}
}
