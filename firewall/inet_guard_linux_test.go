package firewall

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func cidrs(list ...string) (out []net.IPNet) {
	for _, s := range list {
		out = append(out, mustCIDR(s))
	}
	return
}

func setMeshRanges(t *testing.T, ranges ...string) {
	t.Helper()
	previous := config.GetNodes()
	t.Cleanup(func() { config.Nodes = previous })
	config.DeleteNodes()
	for i, r := range ranges {
		node := config.Node{CommonNode: models.CommonNode{Network: fmt.Sprint("net", i)}}
		if n := mustCIDR(r); n.IP.To4() != nil {
			node.NetworkRange = n
		} else {
			node.NetworkRange6 = n
		}
		config.UpdateNodeMap(node.Network, node)
	}
}

// addLocalNode gives this host mesh addresses; use after setMeshRanges.
func addLocalNode(address, address6 string) {
	config.UpdateNodeMap("local", config.Node{CommonNode: models.CommonNode{Network: "local", Address: mustCIDR(address), Address6: mustCIDR(address6)}})
}

// permits evaluates rules the way netfilter does: every matching leg is tried in
// turn, the guard hands reserved destinations back, and the tail drops.
func permits(legs []aclLeg, src, dst string, local bool, chain string) bool {
	s, d := net.ParseIP(src), net.ParseIP(dst)
	contains := func(nets []net.IPNet, ip net.IP) bool {
		return slices.ContainsFunc(nets, func(n net.IPNet) bool { return n.Contains(ip) })
	}
	for _, l := range legs {
		if l.v4 != (d.To4() != nil) || !contains(l.srcs, s) || (l.dsts != nil && !contains(l.dsts, d)) {
			continue
		}
		if !l.guard {
			return true
		}
		if l.excludeLocal(chain) && local {
			continue
		}
		addr := netip.MustParseAddr(dst)
		if !slices.ContainsFunc(inetGuardPrefixes(l.v4), func(p netip.Prefix) bool { return p.Contains(addr) }) {
			return true
		}
	}
	return false
}

func TestInternetEgressForwardSemantics(t *testing.T) {
	setMeshRanges(t, "203.0.113.0/24", "2001:db8:64::/64")
	internet := models.AclRule{ID: "inet", IPList: cidrs("100.64.0.253/32", "100.64.0.254/32"), Dst: cidrs("0.0.0.0/0"),
		IP6List: cidrs("fd64::253/128", "fd64::254/128"), Dst6: cidrs("::/0")}
	lan := models.AclRule{ID: "lan", IPList: cidrs("100.64.0.254/32"), Dst: cidrs("172.31.16.0/24"),
		IP6List: cidrs("fd64::254/128"), Dst6: cidrs("fd00:16::/64")}
	inetLegs, lanLegs := aclLegs(aclFwdRulesChain, internet, nil), aclLegs(aclFwdRulesChain, lan, nil)

	for name, legs := range map[string][]aclLeg{
		"internet rule first": append(slices.Clone(inetLegs), lanLegs...),
		"explicit rule first": append(slices.Clone(lanLegs), inetLegs...),
	} {
		check := func(src, dst string, want bool) {
			t.Helper()
			if got := permits(legs, src, dst, false, aclFwdRulesChain); got != want {
				t.Errorf("%s: %s -> %s permitted=%v, want %v", name, src, dst, got, want)
			}
		}
		for _, dst := range []string{"1.1.1.1", "8.8.8.8", "172.32.0.1", "100.128.0.1"} {
			check("100.64.0.253", dst, true)
		}
		check("fd64::253", "2606:4700:4700::1111", true)
		for _, dst := range []string{"0.1.2.3", "10.0.0.1", "100.64.0.254", "127.0.0.1", "169.254.169.254", "172.31.0.5",
			"172.31.16.10", "192.168.1.1", "224.0.0.1", "255.255.255.255", "203.0.113.9"} {
			check("100.64.0.253", dst, false)
		}
		for _, dst := range []string{"::1", "64:ff9b::a00:1", "100::1", "fd00:ec2::254", "fd00:16::10", "fe80::1", "ff02::1", "2001:db8:64::9"} {
			check("fd64::253", dst, false)
		}
		// The administrator's explicit CIDR is never blocked by the guard.
		check("100.64.0.254", "172.31.16.10", true)
		check("fd64::254", "fd00:16::10", true)
		check("100.64.0.254", "172.31.17.10", false)
	}
}

func TestACLInputSemantics(t *testing.T) {
	setMeshRanges(t)
	const gw, peer = "100.64.0.6", "100.64.0.254"
	src := cidrs("100.64.0.253/32")
	cases := []struct {
		name                                 string
		rule                                 models.AclRule
		gateway, peer, publicLocal, internet bool
	}{
		{"internet only", models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0")}, false, false, false, true},
		{"explicit gateway", models.AclRule{IPList: src, Dst: cidrs(gw + "/32")}, true, false, false, false},
		// GetAclRulesForNode merges the node address and its egress ranges.
		{"gateway and internet in one rule", models.AclRule{IPList: src, Dst: cidrs(gw+"/32", "0.0.0.0/0")}, true, false, false, true},
		{"no destination keeps full access", models.AclRule{IPList: src}, true, true, true, true},
		{"ingress rule without destination", fwRuleToAcl(models.FwRule{SrcIP: src[0]}), true, true, true, true},
		{"ingress internet rule", fwRuleToAcl(models.FwRule{SrcIP: src[0], DstIP: mustCIDR("0.0.0.0/0")}), false, false, false, true},
		{"ingress prefix rule", fwRuleToAcl(models.FwRule{SrcIP: src[0], DstIP: mustCIDR("100.64.0.0/24")}), true, true, false, false},
		{"unusable destination permits nothing", models.AclRule{IPList: src, Dst: []net.IPNet{{Mask: net.CIDRMask(32, 32)}}}, false, false, false, false},
		{"destination only in other family permits nothing", models.AclRule{IPList: src, Dst6: cidrs("fd64::6/128")}, false, false, false, false},
	}
	for _, tc := range cases {
		legs := aclLegs(aclInputRulesChain, tc.rule, nil)
		for _, probe := range []struct {
			dst   string
			local bool
			want  bool
		}{{gw, true, tc.gateway}, {peer, false, tc.peer}, {"198.51.100.7", true, tc.publicLocal}, {"1.1.1.1", false, tc.internet}} {
			if got := permits(legs, "100.64.0.253", probe.dst, probe.local, aclInputRulesChain); got != probe.want {
				t.Errorf("%s: %s (local=%v) permitted=%v, want %v", tc.name, probe.dst, probe.local, got, probe.want)
			}
		}
	}
}

// "All Users" policies reach egress gateways without any destination. They keep
// the ranges the gateway advertises but do not open the rest of its networks.
func TestForwardWithoutDestinationCoversAdvertisedRanges(t *testing.T) {
	setMeshRanges(t)
	rule := models.AclRule{IPList: cidrs("100.64.0.9/32")}
	cfg := models.EgressGatewayRequest{RangesWithMetric: []models.EgressRangeMetric{{Network: "172.31.16.0/24"}, {Network: "0.0.0.0/0"}, {Network: "fd00:16::/64"}}}
	table := ruletable{"gw": {extraInfo: cfg}}
	legs := aclLegs(aclFwdRulesChain, rule, trackedEgressCIDRs(table, "acl#gw"))
	for dst, want := range map[string]bool{"172.31.16.10": true, "1.1.1.1": true, "172.31.0.5": false, "169.254.169.254": false} {
		if got := permits(legs, "100.64.0.9", dst, false, aclFwdRulesChain); got != want {
			t.Errorf("%s permitted=%v, want %v", dst, got, want)
		}
	}
	if got := trackedEgressCIDRs(table, "acl#missing"); got != nil {
		t.Fatalf("unknown egress has ranges %v", got)
	}
}

func TestInetGuardSpecs(t *testing.T) {
	setMeshRanges(t, "100.70.0.0/16", "203.0.113.0/24", "fd64::/64")
	want4 := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "203.0.113.0/24"}
	want6 := []string{"::/128", "::1/128", "::ffff:0.0.0.0/96", "64:ff9b::/96", "100::/64", "fc00::/7", "fe80::/10", "ff00::/8"}
	for v4, want := range map[bool][]string{true: want4, false: want6} {
		specs := inetGuardSpecs(v4)
		if len(specs) != len(want)+1 {
			t.Fatalf("got %d rules, want %d", len(specs), len(want)+1)
		}
		for i, p := range want {
			if got := strings.Join(specs[i], " "); got != "-d "+p+" -m comment --comment NETMAKER -j RETURN" {
				t.Errorf("rule %d: %s", i, got)
			}
		}
		if got := strings.Join(specs[len(want)], " "); got != "-m comment --comment NETMAKER -j ACCEPT" {
			t.Errorf("tail: %s", got)
		}
	}
}

func renderIptables(chain string, rule models.AclRule) (out []string) {
	transport, ok := normalizeTransport(rule)
	if !ok {
		return
	}
	for _, leg := range aclLegs(chain, rule, nil) {
		for _, spec := range iptablesACLSpecs(chain, transport, leg) {
			out = append(out, strings.TrimSuffix(strings.Join(spec, " "), " -m comment --comment NETMAKER"))
		}
	}
	return
}

func TestIptablesACLSpecs(t *testing.T) {
	src, src6 := cidrs("100.64.0.253/32", "100.64.0.254/32"), cidrs("fd64::253/128")
	const s = "-s 100.64.0.253/32,100.64.0.254/32"
	cases := []struct {
		name  string
		chain string
		rule  models.AclRule
		want  []string
	}{
		{"forward internet", aclFwdRulesChain, models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0"), IP6List: src6, Dst6: cidrs("::/0"), AllowedProtocol: schema.ALL},
			[]string{s + " -j NETMAKER-INET-GUARD", "-s fd64::253/128 -j NETMAKER-INET-GUARD"}},
		{"forward explicit", aclFwdRulesChain, models.AclRule{IPList: src, Dst: cidrs("172.31.16.0/24", "10.0.128.0/24")},
			[]string{s + " -d 172.31.16.0/24,10.0.128.0/24 -j ACCEPT"}},
		{"forward mixed", aclFwdRulesChain, models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0", "172.30.0.0/20"), AllowedProtocol: schema.TCP, AllowedPorts: []string{"443", "8000-8010"}},
			[]string{s + " -p tcp --dport 443 -j NETMAKER-INET-GUARD", s + " -p tcp --dport 8000:8010 -j NETMAKER-INET-GUARD",
				s + " -d 172.30.0.0/20 -p tcp --dport 443 -j ACCEPT", s + " -d 172.30.0.0/20 -p tcp --dport 8000:8010 -j ACCEPT"}},
		{"forward without destination", aclFwdRulesChain, models.AclRule{IPList: src}, []string{s + " -j NETMAKER-INET-GUARD"}},
		{"input internet", aclInputRulesChain, models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0")},
			[]string{s + " -m addrtype ! --dst-type LOCAL -j NETMAKER-INET-GUARD"}},
		{"input without destination", aclInputRulesChain, models.AclRule{IPList: src}, []string{s + " -j ACCEPT"}},
		{"icmpv6", aclInputRulesChain, models.AclRule{IP6List: src6, Dst6: cidrs("fd64::6/128"), AllowedProtocol: schema.ICMP},
			[]string{"-s fd64::253/128 -d fd64::6/128 -p ipv6-icmp -j ACCEPT"}},
		{"unusable ports", aclInputRulesChain, models.AclRule{IPList: src, AllowedProtocol: schema.TCP, AllowedPorts: []string{"", "x", "9-1"}}, nil},
		{"unset sources", aclInputRulesChain, models.AclRule{IPList: []net.IPNet{{}}, IP6List: []net.IPNet{{Mask: net.CIDRMask(64, 128)}}}, nil},
	}
	for _, tc := range cases {
		if got := renderIptables(tc.chain, tc.rule); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

// fakeNft returns a manager whose netlink requests are recorded.
func fakeNft(t *testing.T) (*nftablesManager, *[]netlink.Message) {
	t.Helper()
	var requests []netlink.Message
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		requests = append(requests, req...)
		// The library expects created rules to be echoed back with a handle.
		handle, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_RULE_HANDLE, Data: []byte{0, 0, 0, 0, 0, 0, 0, 1}}})
		reply := slices.Clone(req)
		for i := range reply {
			if reply[i].Header.Type == netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE) {
				reply[i].Data = append(slices.Clone(reply[i].Data), handle...)
			}
		}
		return reply, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	return &nftablesManager{conn: conn}, &requests
}

func TestNftablesACLRules(t *testing.T) {
	n, _ := fakeNft(t)
	marshal := func(exprs []expr.Any) (out []byte) {
		for _, e := range exprs {
			b, err := expr.Marshal(byte(nftables.TableFamilyINet), e)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b...)
		}
		return
	}
	fib := marshal(nftNotLocalExpr())
	verdict := func(e expr.Any) *expr.Verdict { return e.(*expr.Verdict) }
	rule := models.AclRule{ID: "p", IPList: cidrs("100.64.0.253/32"), Dst: cidrs("0.0.0.0/0", "172.31.16.0/24")}

	for chain, wantFib := range map[string]bool{aclFwdRulesChain: false, aclInputRulesChain: true} {
		rules, complete := n.insertACL(chain, "acl:p", rule, nil)
		if len(rules) != 2 || !complete {
			t.Fatalf("%s: got %d rules", chain, len(rules))
		}
		guard, explicit := rules[0].nfRule.(*nftables.Rule), rules[1].nfRule.(*nftables.Rule)
		if v := verdict(guard.Exprs[len(guard.Exprs)-1]); v.Kind != expr.VerdictJump || v.Chain != inetGuardChain {
			t.Errorf("%s: /0 verdict %+v", chain, v)
		}
		if got := bytes.Contains(marshal(guard.Exprs), fib); got != wantFib {
			t.Errorf("%s: excludes local addresses=%v, want %v", chain, got, wantFib)
		}
		if v := verdict(explicit.Exprs[len(explicit.Exprs)-1]); v.Kind != expr.VerdictAccept {
			t.Errorf("%s: explicit verdict %+v", chain, v)
		}
		// Matched as a prefix, not as the single address 172.31.16.0.
		if !bytes.Contains(marshal(explicit.Exprs), marshal(nftAddrExpr(true, []byte{172, 31, 16, 0}, 24))) {
			t.Errorf("%s: destination is not matched as a CIDR", chain)
		}
		for _, r := range rules {
			nf := r.nfRule.(*nftables.Rule)
			if !bytes.HasPrefix(marshal(nf.Exprs), marshal(nftFamilyExpr(true))) {
				t.Errorf("%s: rule is not limited to IPv4", chain)
			}
			if string(nf.UserData) != genRuleKey(r.rule...) {
				t.Errorf("%s: rule cannot be found for deletion", chain)
			}
		}
	}

	// An ingress rule for a whole prefix, and one without destination.
	prefix, _ := n.insertACL(aclInputRulesChain, "ingress:gw", fwRuleToAcl(models.FwRule{SrcIP: mustCIDR("100.64.0.0/16"), DstIP: mustCIDR("100.64.0.9/32")}), nil)
	if e := marshal(prefix[0].nfRule.(*nftables.Rule).Exprs); !bytes.Contains(e, marshal(nftAddrExpr(false, []byte{100, 64, 0, 0}, 16))) {
		t.Error("ingress source is not matched as a CIDR")
	}
	all, _ := n.insertACL(aclInputRulesChain, "ingress:gw", fwRuleToAcl(models.FwRule{SrcIP: mustCIDR("100.64.0.9/32")}), nil)
	if len(all) != 1 || verdict(all[0].nfRule.(*nftables.Rule).Exprs[5]).Kind != expr.VerdictAccept {
		t.Errorf("ingress rule without destination: %+v", all)
	}
	for _, r := range []models.AclRule{
		{IPList: cidrs("100.64.0.9/32"), AllowedProtocol: schema.TCP, AllowedPorts: []string{"x"}},
		{IPList: cidrs("100.64.0.9/32"), AllowedProtocol: "sctp"},
		{IPList: cidrs("100.64.0.9/32"), AllowedProtocol: schema.ALL, AllowedPorts: []string{"443"}},
	} {
		// Refusing is final, not a failure to retry.
		if got, complete := n.insertACL(aclInputRulesChain, "acl:x", r, nil); len(got) != 0 || !complete {
			t.Errorf("unenforceable restriction: installed %v, complete=%v", got, complete)
		}
	}
}

func TestNftablesGuardIsRebuiltInOneTransaction(t *testing.T) {
	setMeshRanges(t, "203.0.113.0/24")
	n, requests := fakeNft(t)
	n.refreshInetGuard()
	first := len(*requests)
	if first == 0 {
		t.Fatal("guard was not programmed")
	}
	rules := inetGuardNftRules()
	if want := len(inetGuardReserved4) + len(inetGuardReserved6) + 2; len(rules) != want {
		t.Fatalf("got %d guard rules, want %d", len(rules), want)
	}
	for i, r := range rules {
		want := expr.VerdictReturn
		if i == len(rules)-1 {
			want = expr.VerdictAccept
		}
		if got := r.Exprs[len(r.Exprs)-1].(*expr.Verdict).Kind; got != want {
			t.Errorf("rule %d (%s): verdict %v, want %v", i, r.UserData, got, want)
		}
	}
	n.refreshInetGuard()
	if len(*requests) != first {
		t.Fatal("unchanged guard was reprogrammed")
	}
	setMeshRanges(t, "198.51.100.0/24")
	n.refreshInetGuard()
	if len(*requests) == first {
		t.Fatal("changed mesh range did not refresh the guard")
	}
}

func TestDNATACLRejectsInternetDestinations(t *testing.T) {
	local := []net.IP{net.ParseIP("100.90.0.2"), net.ParseIP("fd90::2")}
	src, src6 := cidrs("100.90.0.1/32"), cidrs("fd90::1/128")
	for _, tc := range []struct {
		name string
		rule models.AclRule
		want int
	}{
		{"internet", models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0"), IP6List: src6, Dst6: cidrs("::/0")}, 0},
		{"internet plus this host", models.AclRule{IPList: src, Dst: cidrs("0.0.0.0/0", "100.90.0.2/32"), IP6List: src6, Dst6: cidrs("::/0")}, 1},
		{"mesh range", models.AclRule{IPList: src, Dst: cidrs("100.90.0.0/24")}, 1},
		{"all resources", models.AclRule{IPList: src, IP6List: src6}, 2},
		{"destination only in one family", models.AclRule{IPList: src, Dst: cidrs("100.90.0.2/32"), IP6List: src6}, 1},
	} {
		tc.rule.Allowed = true
		if got := dnatACLMatches(tc.rule, local); len(got) != tc.want {
			t.Errorf("%s: got %v, want %d", tc.name, got, tc.want)
		}
	}
}

func TestLongRuleKeysFitKernelLimit(t *testing.T) {
	a := genRuleKey(strings.Repeat("a", 300))
	if len(a) > 256 || a == genRuleKey(strings.Repeat("a", 301)) {
		t.Fatalf("unusable key %q", a)
	}
	if got := genRuleKey("-i", "netmaker"); got != "-i:netmaker" {
		t.Fatalf("short key changed: %q", got)
	}
}
