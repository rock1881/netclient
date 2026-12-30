package firewall

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// faultyKernel is a firewall backend on top of a simulated kernel that keeps rules
// and refuses the operations selected by fail.
type faultyKernel struct {
	fw    firewallController
	rules func() []string // "<chain> <rule>", sorted
	// fail refuses operations whose "<-I|-D> <chain> <rule>" contains all words
	// (likewise "-S <chain>" for listing chains);
	// without words everything works again.
	fail      func(words ...string)
	mutations func() int // changes requested so far, including refused ones
}

// fakeIptables implements the iptables calls used for single rules. Its state lives
// next to it: .rules, .log (changes) and .fail (words that make an operation fail).
const fakeIptables = `#!/bin/sh
[ "$1" = --version ] && { echo "iptables v1.8.10 (legacy)"; exit 0; }
op=$3; chain=$4; shift 4
[ "$op" = -I ] && shift
spec=$chain
for a in "$@"; do [ "$a" = --wait ] || spec="$spec $a"; done
touch "$0.rules" "$0.fail"
refuse=$(cat "$0.fail")
for w in $refuse; do case "$op $spec" in *"$w"*) ;; *) refuse= ;; esac; done
case $op in -I|-A|-D) echo "$op $spec" >> "$0.log" ;; esac
[ -n "$refuse" ] && { echo "Resource temporarily unavailable" >&2; exit 4; }
case $op in
-S) grep "^$chain " "$0.rules" | sed 's/^/-A /'; exit 0 ;;
-C) grep -qxFe "$spec" "$0.rules"; exit ;;
-N|-F|-X) grep -v "^$chain " "$0.rules" > "$0.new"; mv "$0.new" "$0.rules"; exit 0 ;;
-D) awk -v s="$spec" '!done && $0 == s { done = 1; next } { print }' "$0.rules" > "$0.new" && mv "$0.new" "$0.rules" ;;
-I|-A) echo "$spec" >> "$0.rules" ;;
esac
`

func faultyIptables(t *testing.T) *faultyKernel {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH")) // the NETMAP check runs the command by name
	client := func(name string, family iptables.Protocol) *iptables.IPTables {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(fakeIptables), 0o755); err != nil {
			t.Fatal(err)
		}
		c, err := iptables.New(iptables.Path(path), iptables.IPFamily(family))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	lines := func(suffix string) (out []string) {
		for _, name := range []string{"iptables", "ip6tables"} {
			data, _ := os.ReadFile(filepath.Join(dir, name+suffix))
			out = append(out, strings.Split(strings.TrimSpace(string(data)), "\n")...)
		}
		slices.Sort(out)
		return slices.DeleteFunc(out, func(s string) bool { return s == "" })
	}
	return &faultyKernel{
		fw: &iptablesManager{ipv4Client: client("iptables", iptables.ProtocolIPv4), ipv6Client: client("ip6tables", iptables.ProtocolIPv6),
			guardState: inetGuardState(), ingRules: serverrulestable{}, engressRules: serverrulestable{}, aclRules: serverrulestable{}},
		rules: func() []string { return lines(".rules") },
		fail: func(words ...string) {
			for _, name := range []string{"iptables", "ip6tables"} {
				if err := os.WriteFile(filepath.Join(dir, name+".fail"), []byte(strings.Join(words, " ")), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		},
		mutations: func() int { return len(lines(".log")) },
	}
}

func faultyNftables(t *testing.T) *faultyKernel {
	t.Helper()
	type stored struct {
		handle     uint64
		chain, key string
		data       []byte
	}
	var (
		rules     []stored
		handles   uint64
		mutations int
		refuse    []string
	)
	const (
		newRule = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE)
		getRule = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETRULE)
		delRule = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELRULE)

		newChain = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN)
		getChain = netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETCHAIN)
	)
	dockerUser, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_CHAIN_TABLE, Data: []byte("filter\x00")}, {Type: unix.NFTA_CHAIN_NAME, Data: []byte("DOCKER-USER\x00")}})
	if err != nil {
		t.Fatal(err)
	}
	dockerUser = append([]byte{unix.NFPROTO_IPV4, 0, 0, 0}, dockerUser...)
	refused := func(op string, r stored) bool {
		text := op + " " + r.chain + " " + r.key
		return len(refuse) > 0 && !slices.ContainsFunc(refuse, func(w string) bool { return !strings.Contains(text, w) })
	}
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		if len(req) == 0 {
			return nil, io.EOF
		}
		next := slices.Clone(rules) // a batch applies entirely or not at all
		var reply []netlink.Message
		for _, m := range req {
			var r stored
			if m.Header.Type == newRule || m.Header.Type == getRule || m.Header.Type == delRule {
				attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
				if err != nil {
					return nil, err
				}
				for _, a := range attrs {
					switch a.Type &^ netlink.Nested {
					case unix.NFTA_RULE_CHAIN:
						r.chain = strings.TrimRight(string(a.Data), "\x00")
					case unix.NFTA_RULE_HANDLE:
						r.handle = binary.BigEndian.Uint64(a.Data)
					case unix.NFTA_RULE_USERDATA:
						r.key = string(a.Data)
					}
				}
			}
			switch m.Header.Type {
			case newRule:
				mutations++
				if refused("-I", r) {
					return nil, unix.EBUSY
				}
				handles++
				r.handle = handles
				attr, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_RULE_HANDLE, Data: binary.BigEndian.AppendUint64(nil, r.handle)}})
				if err != nil {
					return nil, err
				}
				r.data = append(slices.Clone(m.Data), attr...)
				next = append(next, r)
				m.Data = r.data
			case delRule:
				i := slices.IndexFunc(next, func(s stored) bool { return s.handle == r.handle })
				if i < 0 {
					return nil, unix.ENOENT
				}
				mutations++
				if refused("-D", next[i]) {
					return nil, unix.EBUSY
				}
				next = slices.Delete(next, i, i+1)
			case getChain:
				if refused("-S", stored{chain: "DOCKER-USER"}) {
					return nil, unix.EBUSY
				}
				m.Header.Type, m.Data = newChain, dockerUser
				return []netlink.Message{m}, nil
			case getRule:
				for _, s := range rules {
					if s.chain == r.chain {
						m.Header.Type, m.Data = newRule, s.data
						reply = append(reply, m)
					}
				}
				if len(reply) == 0 {
					return nil, io.EOF
				}
				return reply, nil
			}
			reply = append(reply, m)
		}
		rules = next
		return reply, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return &faultyKernel{
		fw: &nftablesManager{conn: conn, guardState: inetGuardState(), ingRules: serverrulestable{}, engressRules: serverrulestable{}, aclRules: serverrulestable{}},
		rules: func() (out []string) {
			for _, r := range rules {
				out = append(out, r.chain+" "+r.key)
			}
			slices.Sort(out)
			return
		},
		fail:      func(words ...string) { refuse = words },
		mutations: func() int { return mutations },
	}
}

func forEachFaultyBackend(t *testing.T, test func(t *testing.T, k *faultyKernel)) {
	for name, start := range map[string]func(*testing.T) *faultyKernel{"iptables": faultyIptables, "nftables": faultyNftables} {
		t.Run(name, func(t *testing.T) {
			setMeshRanges(t)
			k := start(t)
			previous := fwCrtl
			fwCrtl = k.fw
			t.Cleanup(func() { fwCrtl = previous })
			ProcessAclRules("s", &models.FwUpdate{}) // default verdicts
			test(t, k)
		})
	}
}

// surfaces are the ways the server delivers policies. Each delivers policy, or
// withdraws it when nil.
var surfaces = map[string]struct {
	table   string
	deliver func(t *testing.T, policy *models.AclRule)
}{
	"acl": {aclTable, func(t *testing.T, policy *models.AclRule) {
		update := &models.FwUpdate{AclRules: map[string]models.AclRule{}}
		if policy != nil {
			update.AclRules[policy.ID] = *policy
		}
		ProcessAclRules("s", update)
	}},
	"egress acl": {egressTable, func(t *testing.T, policy *models.AclRule) {
		info := models.EgressInfo{EgressID: "e1", EgressFwRules: map[string]models.AclRule{}}
		if policy != nil {
			info.EgressFwRules[policy.ID] = *policy
		}
		if err := SetEgressRoutes("s", map[string]models.EgressInfo{"e1": info}); err != nil {
			t.Fatal(err)
		}
	}},
	"ingress": {ingressTable, func(t *testing.T, policy *models.AclRule) {
		update := map[string]models.IngressInfo{}
		if policy != nil {
			info := models.IngressInfo{IngressID: "i1"}
			for _, dst := range policy.Dst {
				info.Rules = append(info.Rules, models.FwRule{SrcIP: policy.IPList[0], DstIP: dst, Allow: true})
			}
			update["i1"] = info
		}
		if err := ProcessIngressUpdate("s", update); err != nil {
			t.Fatal(err)
		}
	}},
}

// tracked counts the rules recorded for later deletion.
func tracked(k *faultyKernel, table string) (n int) {
	for _, entry := range k.fw.FetchRuleTable("s", table) {
		for _, rules := range entry.rulesMap {
			n += len(rules)
		}
	}
	return
}

func policy(dsts ...string) *models.AclRule {
	return &models.AclRule{ID: "p", Allowed: true, AllowedProtocol: schema.ALL, IPList: cidrs("100.64.0.253/32"), Dst: cidrs(dsts...)}
}

func TestPartialInstallIsRetried(t *testing.T) {
	for name, surface := range surfaces {
		t.Run(name, func(t *testing.T) {
			forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
				empty := k.rules()
				p := policy("172.31.16.0/24", "0.0.0.0/0")
				if name == "acl" || name == "ingress" {
					p = policy("100.64.0.6/32", "0.0.0.0/0")
				}
				k.fail("-I", inetGuardChain)
				for range 2 { // unchanged number of rules while the fault persists
					surface.deliver(t, p)
					if got := len(k.rules()) - len(empty); got != 1 {
						t.Fatalf("%d rules installed, want 1: %v", got, k.rules())
					}
				}
				if tracked(k, surface.table) == 0 {
					t.Fatal("the installed rule is not tracked")
				}
				k.fail()
				surface.deliver(t, p)
				if got := len(k.rules()) - len(empty); got != 2 || tracked(k, surface.table) != 2 {
					t.Fatalf("identical policy was not completed: %d installed, %d tracked: %v", got, tracked(k, surface.table), k.rules())
				}
				done := k.mutations()
				surface.deliver(t, p)
				if k.mutations() != done {
					t.Fatal("a complete policy was applied again")
				}
				surface.deliver(t, nil)
				if got := k.rules(); !slices.Equal(got, empty) || tracked(k, surface.table) != 0 {
					t.Fatalf("leaked rules: %v", got)
				}
			})
		})
	}
}

func TestPartialDeletionIsRetried(t *testing.T) {
	const before, after = "172.31.16.0/24", "172.31.17.0/24"
	for name, surface := range surfaces {
		t.Run(name, func(t *testing.T) {
			forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
				empty := k.rules()
				contains := func(s string) bool { return strings.Contains(strings.Join(k.rules(), "\n"), s) }
				surface.deliver(t, policy(before, "0.0.0.0/0"))

				// changed while one old rule cannot be deleted
				k.fail("-D", before)
				for range 2 {
					surface.deliver(t, policy(after))
					if len(k.rules())-len(empty) != 2 || !contains(before) || !contains(after) || tracked(k, surface.table) != 2 {
						t.Fatalf("leftover lost or duplicated, %d tracked: %v", tracked(k, surface.table), k.rules())
					}
				}
				k.fail()
				surface.deliver(t, policy(after))
				if len(k.rules())-len(empty) != 1 || contains(before) || tracked(k, surface.table) != 1 {
					t.Fatalf("leftover was not cleaned up: %v", k.rules())
				}
				done := k.mutations()
				surface.deliver(t, policy(after))
				if k.mutations() != done {
					t.Fatal("a complete policy was applied again")
				}

				// withdrawn while the rule cannot be deleted
				k.fail("-D", after)
				for range 2 {
					surface.deliver(t, nil)
					if !contains(after) || tracked(k, surface.table) != 1 {
						t.Fatalf("leftover of a withdrawn policy is not tracked: %v", k.rules())
					}
				}
				k.fail()
				surface.deliver(t, nil)
				if got := k.rules(); !slices.Equal(got, empty) || tracked(k, surface.table) != 0 {
					t.Fatalf("leaked rules: %v", got)
				}

				// whole-table cleanup
				surface.deliver(t, policy(before))
				k.fail("-D", before)
				k.fw.CleanRoutingRules("s", surface.table)
				if tracked(k, surface.table) != 1 {
					t.Fatal("cleanup forgot a rule it could not delete")
				}
				k.fail()
				k.fw.CleanRoutingRules("s", surface.table)
				if got := k.rules(); !slices.Equal(got, empty) || len(k.fw.FetchRuleTable("s", surface.table)) != 0 {
					t.Fatalf("leaked rules: %v", got)
				}
			})
		})
	}
}

// The routing rules of an egress gateway (NAT, forward jump) are replaced when its
// ranges change; those that cannot be deleted then are retried on every update.
func TestStaleEgressRoutingRulesAreRetried(t *testing.T) {
	forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
		empty := k.rules()
		var old []ruleInfo
		switch fw := k.fw.(type) {
		case *iptablesManager:
			old, _ = fw.insertACL(aclFwdRulesChain, *policy("172.31.16.0/24"), nil)
		case *nftablesManager:
			old, _ = fw.insertACL(aclFwdRulesChain, "old", *policy("172.31.16.0/24"), nil)
		}
		k.fw.SaveRules("s", egressTable, ruletable{"e1": {rulesMap: map[string][]ruleInfo{"e1": old},
			extraInfo: models.EgressGatewayRequest{RangesWithMetric: []models.EgressRangeMetric{{Network: "172.31.16.0/24"}}}}})
		deliver := func() { surfaces["egress acl"].deliver(t, nil) }

		k.fail("-D")
		for range 2 {
			deliver()
			if len(k.rules()) != len(empty)+1 || tracked(k, egressTable) != 1 {
				t.Fatalf("%d tracked: %v", tracked(k, egressTable), k.rules())
			}
		}
		k.fail()
		deliver()
		if got := k.rules(); !slices.Equal(got, empty) || tracked(k, egressTable) != 0 {
			t.Fatalf("leaked rules: %v", got)
		}
		done := k.mutations()
		deliver()
		if k.mutations() != done {
			t.Fatal("settled egress was rebuilt")
		}
	})
}

// The server grants a gateway's own clients access to it only through ingress rules.
// Those cover the ports published on the gateway as well, like regular ACLs do.
func TestIngressRulesCoverPublishedPorts(t *testing.T) {
	const client, client6 = "100.64.0.254/32", "fd64::254/128"
	forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
		addLocalNode("100.64.0.6/32", "fd64::6/128")
		empty := k.rules()
		dnat := func() (n int) {
			for _, r := range k.rules() {
				if strings.HasPrefix(r, aclFwdRulesChain+" ") && strings.Contains(r, "NETMAKER-DNAT:") {
					n++
				}
			}
			return
		}
		deliver := func(rules ...models.FwRule) {
			t.Helper()
			update := map[string]models.IngressInfo{}
			if len(rules) > 0 {
				update["i1"] = models.IngressInfo{IngressID: "i1", Rules: rules}
			}
			if err := ProcessIngressUpdate("s", update); err != nil {
				t.Fatal(err)
			}
		}
		clean := func(step string) {
			t.Helper()
			if got := k.rules(); !slices.Equal(got, empty) || tracked(k, ingressTable) != 0 {
				t.Fatalf("%s: leaked rules: %v", step, got)
			}
		}
		rule := func(src, dst string) models.FwRule {
			r := models.FwRule{SrcIP: mustCIDR(src), AllowedProtocol: schema.ALL, Allow: true}
			if dst != "" {
				r.DstIP = mustCIDR(dst)
			}
			return r
		}
		ports := func(r models.FwRule, proto models.Protocol, ports ...string) models.FwRule {
			r.AllowedProtocol, r.AllowedPorts = proto, ports
			return r
		}
		denied := rule(client, "100.64.0.6/32")
		denied.Allow = false
		for _, tc := range []struct {
			name string
			rule models.FwRule
			want int
		}{
			{"this gateway", rule(client, "100.64.0.6/32"), 1},
			{"this gateway over IPv6", rule(client6, "fd64::6/128"), 1},
			{"mesh range", rule(client, "100.64.0.0/16"), 1},
			{"all resources", rule(client, ""), 1},
			{"all resources over IPv6", rule(client6, ""), 1},
			{"internet", rule(client, "0.0.0.0/0"), 0},
			{"internet over IPv6", rule(client6, "::/0"), 0},
			{"another peer", rule(client, "100.64.0.253/32"), 0},
			{"not allowed", denied, 0},
			{"ports", ports(rule(client, "100.64.0.6/32"), schema.TCP, "443,8000-8010"), 2},
			{"ports without a transport", ports(rule(client, "100.64.0.6/32"), schema.ALL, "443"), 0},
		} {
			deliver(tc.rule)
			if got := dnat(); got != tc.want {
				t.Errorf("%s: %d DNAT rules, want %d: %v", tc.name, got, tc.want, k.rules())
			}
			deliver()
			clean(tc.name)
		}

		// A failed DNAT rule is retried without disturbing what is tracked.
		gateway := rule(client, "100.64.0.6/32")
		k.fail("-I", "NETMAKER-DNAT:")
		for range 2 {
			deliver(gateway)
			if dnat() != 0 || len(k.rules()) != len(empty)+1 {
				t.Fatalf("unexpected partial installation: %v", k.rules())
			}
		}
		k.fail()
		deliver(gateway)
		if dnat() != 1 || tracked(k, ingressTable) != 2 {
			t.Fatalf("identical ingress was not completed: %v", k.rules())
		}
		done := k.mutations()
		deliver(gateway)
		if k.mutations() != done {
			t.Fatal("complete ingress was applied again")
		}
		k.fail("-D", "NETMAKER-DNAT:")
		for range 2 {
			deliver()
			if dnat() != 1 || tracked(k, ingressTable) != 1 {
				t.Fatalf("leftover is not tracked: %v", k.rules())
			}
		}
		k.fail()
		deliver()
		clean("retried deletion")

		// An ACL with the same match owns a DNAT rule of its own.
		regular := policy("100.64.0.6/32")
		regular.IPList = cidrs(client)
		acl := surfaces["acl"].deliver
		deliver(gateway)
		acl(t, regular)
		if dnat() != 2 {
			t.Fatalf("%d DNAT rules, want one per owner: %v", dnat(), k.rules())
		}
		acl(t, nil)
		if dnat() != 1 {
			t.Fatalf("removing the ACL affected the ingress: %v", k.rules())
		}
		acl(t, regular)
		deliver()
		if dnat() != 1 {
			t.Fatalf("removing the ingress affected the ACL: %v", k.rules())
		}
		acl(t, nil)
		clean("both owners")
	})
}

// egressFixture is a gateway using every kind of routing rule: NAT in both families,
// a Docker network, plain routing and virtual NAT (iptables only). Its policy has no
// destination, so its rules are derived from the advertised ranges.
func egressFixture(t *testing.T) (info models.EgressInfo, unreachable map[string]bool) {
	t.Helper()
	unreachable = map[string]bool{}
	previous := egressInterface
	t.Cleanup(func() { egressInterface = previous })
	interfaces := map[string]string{"172.31.16.0/24": "lan0", "fd00:16::/64": "lan0", "172.18.0.0/16": "br-app", "172.31.17.0/24": "lan1", "172.31.18.0/24": "lan2"}
	egressInterface = func(dst net.IPNet) (string, error) {
		if name := interfaces[dst.String()]; name != "" && !unreachable[dst.String()] {
			return name, nil
		}
		return "", fmt.Errorf("no route to %s", dst.String())
	}
	info = models.EgressInfo{EgressID: "e1", Network: mustCIDR("100.64.0.0/16"), Network6: mustCIDR("fd64::/64"),
		EgressFwRules: map[string]models.AclRule{"p": {ID: "p", Allowed: true, AllowedProtocol: schema.ALL, IPList: cidrs("100.64.0.253/32")}}}
	info.EgressGWCfg.RangesWithMetric = []models.EgressRangeMetric{
		{Network: "172.31.16.0/24", Nat: true}, {Network: "fd00:16::/64", Nat: true}, {Network: "172.18.0.0/16", Nat: true},
		{Network: "172.31.17.0/24"}, {Network: "172.31.18.0/24", Nat: true, Mode: schema.VirtualNAT, VirtualNetwork: "198.18.0.0/24"},
	}
	return
}

func deliverEgress(t *testing.T, infos ...models.EgressInfo) {
	t.Helper()
	update := map[string]models.EgressInfo{}
	for _, info := range infos {
		update[info.EgressID] = info
	}
	if err := SetEgressRoutes("s", update); err != nil {
		t.Fatal(err)
	}
}

// Every single routing rule may fail to install: the others stay tracked and the
// identical configuration is applied again until it is complete.
func TestFailedEgressRoutingRuleIsRetried(t *testing.T) {
	forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
		info, unreachable := egressFixture(t)
		empty := k.rules()
		deliverEgress(t, info)
		want, wantTracked, done := k.rules(), tracked(k, egressTable), k.mutations()
		text := strings.Join(want, "\n")
		for _, part := range []string{"lan0", "br-app", "lan1", "lan2", "DOCKER-USER", "fd64::"} {
			if !strings.Contains(text, part) {
				t.Fatalf("no rule for %s:\n%s", part, text)
			}
		}
		if _, ok := k.fw.(*iptablesManager); ok && strings.Count(text, "NM-VNAT-") != 4 {
			t.Fatalf("virtual NAT is not installed:\n%s", text)
		}
		deliverEgress(t, info)
		if k.mutations() != done {
			t.Fatal("complete routes were rebuilt")
		}
		withdraw := func(fault string) {
			t.Helper()
			deliverEgress(t)
			if got := k.rules(); !slices.Equal(got, empty) || tracked(k, egressTable) != 0 {
				t.Fatalf("%s: leaked rules: %v", fault, got)
			}
		}
		withdraw("none")

		check := func(fault string, inject, repair func(), installed func([]string) bool) {
			t.Helper()
			inject()
			var first []string
			for i := range 2 {
				deliverEgress(t, info)
				got := k.rules()
				if !installed(got) {
					t.Fatalf("%s: unexpected rules:\n%s", fault, strings.Join(got, "\n"))
				}
				if i == 0 {
					first = got
				} else if !slices.Equal(got, first) {
					t.Fatalf("%s: retrying changed the rules:\n%s", fault, strings.Join(got, "\n"))
				}
			}
			// Withdrawing now leaves nothing: what was installed is tracked.
			repair()
			withdraw(fault)

			inject()
			deliverEgress(t, info)
			repair()
			deliverEgress(t, info)
			if got := k.rules(); !slices.Equal(got, want) || tracked(k, egressTable) != wantTracked {
				t.Fatalf("%s: not completed, %d tracked, want %d:\n%s", fault, tracked(k, egressTable), wantTracked, strings.Join(got, "\n"))
			}
			done := k.mutations()
			deliverEgress(t, info)
			if k.mutations() != done {
				t.Fatalf("%s: complete routes were rebuilt", fault)
			}
			withdraw(fault)
		}
		for _, rule := range want {
			if slices.Contains(empty, rule) {
				continue
			}
			check(rule, func() { k.fail(strings.Fields(rule)...) }, func() { k.fail() },
				func(got []string) bool { return !slices.Contains(got, rule) && len(got) > len(empty) })
		}
		check("chain lookup", func() { k.fail("-S", "DOCKER-USER") }, func() { k.fail() },
			func(got []string) bool { return len(got) == len(want)-1 })
		for _, r := range info.EgressGWCfg.RangesWithMetric {
			check("no interface for "+r.Network, func() { unreachable[r.Network] = true }, func() { delete(unreachable, r.Network) },
				func(got []string) bool { return len(got) < len(want) && len(got) > len(empty) })
		}
	})
}

// Policies keep covering the advertised ranges while the routes are incomplete, and
// retrying the routes does not take them down.
func TestEgressACLsSurviveIncompleteRoutes(t *testing.T) {
	forEachFaultyBackend(t, func(t *testing.T, k *faultyKernel) {
		info, unreachable := egressFixture(t)
		acls := func() (out []string) {
			for _, r := range k.rules() {
				if strings.HasPrefix(r, aclFwdRulesChain+" ") && strings.Contains(r, "100.64.0.") {
					out = append(out, r)
				}
			}
			return
		}
		unreachable["172.31.16.0/24"] = true
		deliverEgress(t, info)
		before := acls()
		if text := strings.Join(before, "\n"); !strings.Contains(text, "172.31.16.0/24") || !strings.Contains(text, inetGuardChain) {
			t.Fatalf("policy does not cover the ranges:\n%s", text)
		}
		// Were a retry to touch the policy, it would lose these rules for good.
		k.fail("-I", aclFwdRulesChain, "100.64.0.253")
		deliverEgress(t, info)
		if got := acls(); !slices.Equal(got, before) {
			t.Fatalf("policy changed by retrying routes:\n%s", strings.Join(got, "\n"))
		}
		k.fail()
		// A policy changed in the meantime is derived from the same ranges.
		info.EgressFwRules = map[string]models.AclRule{"p": {ID: "p", Allowed: true, AllowedProtocol: schema.ALL, IPList: cidrs("100.64.0.254/32")}}
		deliverEgress(t, info)
		got := strings.Join(acls(), "\n")
		if got != strings.ReplaceAll(strings.Join(before, "\n"), "100.64.0.253", "100.64.0.254") {
			t.Fatalf("changed policy:\n%s", got)
		}
	})
}

func TestNormalizeTransport(t *testing.T) {
	for _, tc := range []struct {
		proto models.Protocol
		ports []string
		want  string // "" when refused
	}{
		{schema.TCP, nil, "tcp any"},
		{schema.ALL, nil, " any"},
		{"", nil, " any"},
		{schema.ICMP, nil, "icmp any"},
		{schema.TCP, []string{"443"}, "tcp 443"},
		{schema.UDP, []string{"53, 80,8000-8010", "9000:9001"}, "udp 53 80 8000:8010 9000:9001"},
		{schema.TCP, []string{"90-100", "80-95", "101", "80", "80"}, "tcp 80:101"},
		{schema.TCP, []string{"65535", "1-65534"}, "tcp 1:65535"},
		{schema.TCP, []string{"0-65535"}, "tcp 1:65535"},
		{schema.TCP, []string{"x", "443", "9-1", "65536", "1-2-3", "-5", "5-"}, "tcp 443"},
		{schema.TCP, []string{""}, ""},
		{schema.TCP, []string{"0"}, ""},
		{schema.ALL, []string{"443"}, ""},
		{"", []string{"443"}, ""},
		{schema.ICMP, []string{"443"}, ""},
		{"sctp", nil, ""},
	} {
		rule := models.AclRule{ID: "p", Allowed: true, AllowedProtocol: tc.proto, AllowedPorts: tc.ports,
			IPList: cidrs("100.90.0.1/32"), Dst: cidrs("100.90.0.2/32")}
		got := ""
		transport, ok := normalizeTransport(rule)
		if ok {
			got = transport.proto.String()
			for _, p := range transport.ports {
				if p == (portRange{}) {
					got += " any"
				} else {
					got += " " + p.String()
				}
			}
		}
		if got != tc.want {
			t.Errorf("%q %q: got %q, want %q", tc.proto, tc.ports, got, tc.want)
		}

		// Regular and DNAT rules admit exactly the same ports.
		var regular, dnat []string
		dport := func(spec []string, flag string) string {
			if i := slices.Index(spec, flag); i >= 0 {
				return spec[i+1]
			}
			return "any"
		}
		if ok {
			for _, spec := range iptablesACLSpecs(aclInputRulesChain, transport, aclLegs(aclInputRulesChain, rule, nil)[0]) {
				regular = append(regular, dport(spec, "--dport"))
			}
		}
		for _, m := range dnatACLMatches(rule, []net.IP{net.ParseIP("100.90.0.2")}) {
			dnat = append(dnat, dport(m.ruleSpec("p"), "--ctorigdstport"))
		}
		if !slices.Equal(regular, dnat) {
			t.Errorf("%q %q: regular rules cover %v, DNAT rules %v", tc.proto, tc.ports, regular, dnat)
		}
	}
}

func TestNftablesProtocolIgnoresExtensionHeaders(t *testing.T) {
	n := &nftablesManager{}
	for _, v4 := range []bool{true, false} {
		for proto, number := range map[models.Protocol]string{schema.TCP: "[6]", schema.UDP: "[17]", schema.ICMP: map[bool]string{true: "[1]", false: "[58]"}[v4]} {
			e := n.getExprForProto(proto, v4)
			if len(e) != 2 {
				t.Fatalf("%s: %v", proto, e)
			}
			meta, isMeta := e[0].(*expr.Meta)
			cmp, isCmp := e[1].(*expr.Cmp)
			if !isMeta || meta.Key != expr.MetaKeyL4PROTO || !isCmp || cmp.Register != meta.Register || fmt.Sprint(cmp.Data) != number {
				t.Errorf("%s v4=%v: %+v %+v", proto, v4, e[0], e[1])
			}
		}
		if e := n.getExprForProto(schema.ALL, v4); e != nil {
			t.Errorf("ALL restricts the protocol: %v", e)
		}
	}
}
