package firewall

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
	"github.com/google/nftables"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

// TestKernelRuleLifecycle programs the real netfilter tables. It resets
// Netmaker's chains, so it only runs on request in a private network namespace:
//
//	go test -c -o firewall.test ./firewall
//	sudo unshare -n env NETCLIENT_KERNEL_TEST=1 ./firewall.test -test.run Kernel -test.v
func TestKernelRuleLifecycle(t *testing.T) {
	if os.Getenv("NETCLIENT_KERNEL_TEST") != "1" {
		t.Skip("set NETCLIENT_KERNEL_TEST=1 inside a private network namespace")
	}
	for name, backend := range kernelBackends() {
		t.Run(name, func(t *testing.T) {
			setMeshRanges(t, "100.64.0.0/16", "203.0.113.0/24", "fd64::/64")
			addLocalNode("100.64.0.6/32", "fd64::6/128")
			previous := fwCrtl
			fw := backend.start(t)
			fwCrtl = fw
			t.Cleanup(func() { fw.FlushAll(); fwCrtl = previous })
			fw.FlushAll()
			if err := fw.CreateChains(); err != nil {
				t.Fatal(err)
			}
			clean := backend.dump(t)
			if n := strings.Count(clean, "203.0.113.0/24"); n != 1 {
				t.Fatalf("mesh range appears %d times in the guard:\n%s", n, clean)
			}
			expect := func(step, want string) {
				t.Helper()
				if got := backend.dump(t); got != want {
					t.Fatalf("%s:\n--- got\n%s\n--- want\n%s", step, got, want)
				}
			}

			admin, guest := "100.64.0.254/32", "100.64.0.253/32"
			internet := models.AclRule{ID: "inet", Allowed: true, AllowedProtocol: schema.ALL,
				IPList: cidrs(admin, guest), Dst: cidrs("0.0.0.0/0"), IP6List: cidrs("fd64::253/128"), Dst6: cidrs("::/0")}
			lan := models.AclRule{ID: "lan", Allowed: true, AllowedProtocol: schema.TCP, AllowedPorts: []string{"22", "8000-8010"},
				IPList: cidrs(admin), Dst: cidrs("172.31.16.0/24"), IP6List: cidrs("fd64::254/128"), Dst6: cidrs("fd00:16::/64")}
			gateway := models.AclRule{ID: "gw", Allowed: true, AllowedProtocol: schema.ALL, IPList: cidrs(admin), Dst: cidrs("100.64.0.6/32", "0.0.0.0/0")}
			fwUpdate := &models.FwUpdate{AclRules: map[string]models.AclRule{"inet": internet, "gw": gateway}}
			egress := map[string]models.EgressInfo{"e1": {EgressID: "e1", EgressFwRules: map[string]models.AclRule{"inet": internet, "lan": lan}}}
			ingress := map[string]models.IngressInfo{"i1": {IngressID: "i1", StaticNodeIps: []net.IP{net.ParseIP("100.64.0.50"), net.ParseIP("fd64::50")},
				Rules: []models.FwRule{
					// Same match as the "gw" policy: neither owner may delete the other's rule.
					{SrcIP: mustCIDR(admin), DstIP: mustCIDR("100.64.0.6/32"), AllowedProtocol: schema.ALL, Allow: true},
					{SrcIP: mustCIDR(guest), DstIP: mustCIDR("0.0.0.0/0"), Allow: true},
					{SrcIP: mustCIDR("fd64::9/128"), Allow: true},
				}}}
			deliver := func() {
				t.Helper()
				if err := SetEgressRoutes("s", egress); err != nil {
					t.Fatal(err)
				}
				if err := ProcessIngressUpdate("s", ingress); err != nil {
					t.Fatal(err)
				}
				ProcessAclRules("s", fwUpdate)
			}
			deliver()
			installed := backend.dump(t)
			if !strings.Contains(installed, inetGuardChain) || !strings.Contains(installed, "172.31.16.0/24") {
				t.Fatalf("rules missing:\n%s", installed)
			}
			// Published ports: policy "gw", the same grant by ingress, and the
			// ingress source without destination.
			dnat := func(dump string) int {
				return strings.Count(dump, "--ctorigdst ") + strings.Count(dump, "ct status dnat")
			}
			if n := dnat(installed); n != 3 {
				t.Fatalf("%d DNAT rules, want 3:\n%s", n, installed)
			}
			deliver()
			expect("redelivery", installed)

			// Applying the same rules directly must replace, not add.
			count := strings.Count(installed, "\n")
			fw.AddAclRules("s", fwUpdate.AclRules)
			fw.UpsertAclRule("s", gateway)
			fw.AddAclEgressRules("s", egress["e1"])
			fw.UpsertAclEgressRule("s", "acl#e1", lan)
			fw.InsertIngressRoutingRules("s", ingress["i1"])
			if again := backend.dump(t); strings.Count(again, "\n") != count {
				t.Fatalf("reapplying changed the number of rules:\n%s", again)
			}

			// Dropping the ingress keeps the identical rule owned by the ACL.
			RemoveIngressRoutingRules("s")
			left := backend.dump(t)
			if !strings.Contains(left, "100.64.0.6") || strings.Contains(left, "100.64.0.50") || strings.Contains(left, "fd64::50") {
				t.Fatalf("wrong rules after removing ingress:\n%s", left)
			}
			if n := dnat(left); n != 1 {
				t.Fatalf("%d DNAT rules after removing ingress, want 1:\n%s", n, left)
			}
			fw.DeleteAclRule("s", "inet")
			fw.DeleteAclRule("s", "gw")
			fw.DeleteAclEgressRule("s", "acl#e1", "inet")
			fw.DeleteAclEgressRule("s", "acl#e1", "lan")
			expect("individual deletion", clean)

			deliver()
			DeleteEgressGwRoutes("s")
			RemoveIngressRoutingRules("s")
			fw.CleanRoutingRules("s", aclTable)
			expect("table cleanup", clean)

			// A policy that installs only partly is completed by its redelivery:
			// without the guard chain the jump of its /0 destination is refused.
			fwUpdate.AclRules = map[string]models.AclRule{"gw": gateway}
			ProcessAclRules("s", fwUpdate)
			complete := backend.dump(t)
			fw.DeleteAclRule("s", "gw")
			backend.dropGuard(t)
			ProcessAclRules("s", fwUpdate)
			partial := backend.dump(t)
			if !strings.Contains(partial, "100.64.0.6") || strings.Contains(partial, inetGuardChain) {
				t.Fatalf("not a partial installation:\n%s", partial)
			}
			ProcessAclRules("s", fwUpdate)
			expect("redelivery during the fault", partial)
			switch fw := fw.(type) {
			case *iptablesManager:
				fw.guardState = ""
			case *nftablesManager:
				fw.guardState = ""
			}
			ProcessAclRules("s", fwUpdate)
			sameLines := func(a, b string) bool { // the guard chain may be listed elsewhere
				x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
				slices.Sort(x)
				slices.Sort(y)
				return slices.Equal(x, y)
			}
			if got := backend.dump(t); !sameLines(got, complete) {
				t.Fatalf("redelivery after the fault:\n--- got\n%s\n--- want\n%s", got, complete)
			}
			fw.CleanRoutingRules("s", aclTable)
			if got := backend.dump(t); !sameLines(got, clean) {
				t.Fatalf("leaked rules:\n%s", got)
			}

			ProcessAclRules("s", fwUpdate)
			fw.FlushAll()
			if rest := backend.dump(t); strings.Contains(rest, inetGuardChain) {
				t.Fatalf("guard chain survived FlushAll:\n%s", rest)
			}
			// Rules that went away together with their chains are not leftovers.
			fw.CleanRoutingRules("s", aclTable)
			if table := fw.FetchRuleTable("s", aclTable); len(table) != 0 {
				t.Fatalf("still tracked after FlushAll: %v", table)
			}
			// The daemon initialises the firewall again on every reset.
			if err := fw.CreateChains(); err != nil {
				t.Fatal(err)
			}
			expect("second initialisation", clean)
		})
	}
}

type kernelBackend struct {
	start func(t *testing.T) firewallController
	dump  func(t *testing.T) string
	// dropGuard deletes the guard chain behind the manager's back.
	dropGuard func(t *testing.T)
}

func kernelBackends() map[string]kernelBackend {
	run := func(t *testing.T, name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}
	return map[string]kernelBackend{
		"iptables": {
			func(t *testing.T) firewallController {
				v4, err := iptables.NewWithProtocol(iptables.ProtocolIPv4)
				if err != nil {
					t.Fatal(err)
				}
				v6, err := iptables.NewWithProtocol(iptables.ProtocolIPv6)
				if err != nil {
					t.Fatal(err)
				}
				return &iptablesManager{ipv4Client: v4, ipv6Client: v6, ingRules: serverrulestable{}, engressRules: serverrulestable{}, aclRules: serverrulestable{}}
			},
			func(t *testing.T) string {
				return run(t, "iptables", "-S") + run(t, "ip6tables", "-S") + run(t, "iptables", "-t", "nat", "-S") + run(t, "ip6tables", "-t", "nat", "-S")
			},
			func(t *testing.T) {
				for _, cmd := range []string{"iptables", "ip6tables"} {
					run(t, cmd, "-F", inetGuardChain)
					run(t, cmd, "-X", inetGuardChain)
				}
			},
		},
		"nftables": {
			func(t *testing.T) firewallController {
				return &nftablesManager{conn: &nftables.Conn{}, ingRules: serverrulestable{}, engressRules: serverrulestable{}, aclRules: serverrulestable{}}
			},
			func(t *testing.T) string {
				return run(t, "nft", "-s", "list", "table", "inet", "filter") + run(t, "nft", "-s", "list", "table", "inet", "nat")
			},
			func(t *testing.T) {
				run(t, "nft", "flush", "chain", "inet", "filter", inetGuardChain)
				run(t, "nft", "delete", "chain", "inet", "filter", inetGuardChain)
			},
		},
	}
}

// TestKernelEgressRouting completes egress routes that were incomplete at first and
// removes them again, including virtual NAT chains.
func TestKernelEgressRouting(t *testing.T) {
	if os.Getenv("NETCLIENT_KERNEL_TEST") != "1" {
		t.Skip("set NETCLIENT_KERNEL_TEST=1 inside a private network namespace")
	}
	for name, backend := range kernelBackends() {
		t.Run(name, func(t *testing.T) {
			setMeshRanges(t)
			previous := fwCrtl
			fw := backend.start(t)
			fwCrtl = fw
			t.Cleanup(func() { fw.FlushAll(); fwCrtl = previous })
			fw.FlushAll()
			if err := fw.CreateChains(); err != nil {
				t.Fatal(err)
			}
			info, unreachable := egressFixture(t)
			clean := backend.dump(t)
			deliverEgress(t, info)
			complete := backend.dump(t)
			for _, part := range []string{"lan0", "br-app", "lan1"} {
				if !strings.Contains(complete, part) {
					t.Fatalf("no rule for %s:\n%s", part, complete)
				}
			}
			t.Logf("virtual NAT installed: %v", strings.Contains(complete, "NM-VNAT-"))
			for _, r := range info.EgressGWCfg.RangesWithMetric {
				deliverEgress(t)
				if got := backend.dump(t); got != clean {
					t.Fatalf("leaked rules:\n--- got\n%s\n--- want\n%s", got, clean)
				}
				unreachable[r.Network] = true
				deliverEgress(t, info)
				partial := backend.dump(t)
				deliverEgress(t, info)
				if got := backend.dump(t); partial == complete || strings.Count(got, "\n") != strings.Count(partial, "\n") {
					t.Fatalf("without %s:\n--- got\n%s\n--- before\n%s", r.Network, got, partial)
				}
				delete(unreachable, r.Network)
				deliverEgress(t, info)
				if got := backend.dump(t); got != complete {
					t.Fatalf("not completed for %s:\n--- got\n%s\n--- want\n%s", r.Network, got, complete)
				}
			}
			if table := fw.FetchRuleTable("s", egressTable); table["e1"].incomplete {
				t.Fatal("complete routes are marked incomplete")
			}
		})
	}
}
