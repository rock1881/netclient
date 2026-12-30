package firewall

// Local change: a default-route destination (0.0.0.0/0, ::/0) means "the public
// internet", never "everything this host can forward to". Such rules jump to
// NETMAKER-INET-GUARD, which RETURNs private/reserved/mesh destinations to the
// calling chain (so explicit CIDR rules still decide, in any order) and ACCEPTs
// the rest.
import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

const inetGuardChain = "NETMAKER-INET-GUARD"

// Kept as netip.Prefix: net.IPNet renders ::ffff:0:0/96 as 0.0.0.0/0.
var (
	inetGuardReserved4 = mustPrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	)
	inetGuardReserved6 = mustPrefixes(
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
		"fc00::/7", "fe80::/10", "ff00::/8",
	)
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// inetGuardPrefixes lists the destinations the guard hands back to its caller:
// the reserved ranges plus any mesh range of this host they do not cover.
func inetGuardPrefixes(v4 bool) []netip.Prefix {
	reserved := inetGuardReserved6
	if v4 {
		reserved = inetGuardReserved4
	}
	var mesh []netip.Prefix
	for _, node := range config.GetNodes() {
		network := node.NetworkRange6
		if v4 {
			network = node.NetworkRange
		}
		n, ok := normalizeIPNet(network, v4)
		if !ok {
			continue
		}
		addr, _ := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		p := netip.PrefixFrom(addr, ones)
		covered := func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) }
		if !slices.ContainsFunc(reserved, covered) && !slices.Contains(mesh, p) {
			mesh = append(mesh, p)
		}
	}
	// Map iteration is random; keep the chain (and its change detection) stable.
	slices.SortFunc(mesh, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return append(slices.Clone(reserved), mesh...)
}

// inetGuardState fingerprints the guard's contents for change detection.
func inetGuardState() string {
	var b strings.Builder
	for _, v4 := range []bool{true, false} {
		for _, p := range inetGuardPrefixes(v4) {
			b.WriteString(p.String() + " ")
		}
	}
	return b.String()
}

// isDefaultRoute reports whether n is 0.0.0.0/0 or ::/0. A missing or
// non-contiguous mask is not a default route.
func isDefaultRoute(n net.IPNet) bool {
	ones, bits := n.Mask.Size()
	return ones == 0 && bits != 0
}

// normalizeIPNet returns n with canonical address/mask lengths and host bits
// cleared, or false when it is unset, malformed or of the other family.
func normalizeIPNet(n net.IPNet, v4 bool) (net.IPNet, bool) {
	ones, bits := n.Mask.Size()
	ip := n.IP.To16()
	if ip == nil || bits == 0 || (n.IP.To4() != nil) != v4 {
		return net.IPNet{}, false
	}
	size := 128
	if v4 {
		ip, size = n.IP.To4(), 32
		if bits == 128 { // IPv4-mapped notation
			if ones < 96 {
				return net.IPNet{}, false
			}
			ones -= 96
		}
	} else if bits != 128 {
		return net.IPNet{}, false
	}
	mask := net.CIDRMask(ones, size)
	return net.IPNet{IP: ip.Mask(mask), Mask: mask}, true
}

func normalizeIPNets(in []net.IPNet, v4 bool) (out []net.IPNet) {
	seen := map[string]bool{}
	for _, n := range in {
		if n, ok := normalizeIPNet(n, v4); ok && !seen[n.String()] {
			seen[n.String()] = true
			out = append(out, n)
		}
	}
	return
}

// aclLeg is one backend-neutral allow: sources to destinations, single family.
type aclLeg struct {
	v4   bool
	srcs []net.IPNet
	dsts []net.IPNet // nil matches every destination
	// guard sends matches through NETMAKER-INET-GUARD instead of accepting them.
	guard bool
}

func (l aclLeg) target() string {
	if l.guard {
		return inetGuardChain
	}
	return targetAccept
}

// excludeLocal keeps an internet allow from matching this host's own addresses.
// ACL-IN also filters INPUT, where a public interface address is not reserved.
func (l aclLeg) excludeLocal(chain string) bool {
	return l.guard && chain == aclInputRulesChain
}

// aclLegs decides what a server rule permits in chain. There are three distinct
// kinds of destination:
//   - explicit CIDR: accepted;
//   - 0.0.0.0/0 or ::/0: public internet only, through the guard;
//   - none in either family: the "all resources" policies. ACL-IN keeps
//     accepting everything (mesh and this host). When forwarding out of the mesh
//     it means internet plus egressRanges, the CIDRs this gateway advertises.
//
// A rule naming destinations that are all unusable, or only of the other family,
// permits nothing here; it must not degrade into a rule without destination.
func aclLegs(chain string, rule models.AclRule, egressRanges []net.IPNet) (legs []aclLeg) {
	anyDst := len(rule.Dst) == 0 && len(rule.Dst6) == 0
	for _, v4 := range []bool{true, false} {
		sources, destinations := rule.IP6List, rule.Dst6
		if v4 {
			sources, destinations = rule.IPList, rule.Dst
		}
		srcs := normalizeIPNets(sources, v4)
		if len(srcs) == 0 {
			continue
		}
		if anyDst {
			if chain != aclFwdRulesChain {
				legs = append(legs, aclLeg{v4: v4, srcs: srcs})
				continue
			}
			legs = append(legs, aclLeg{v4: v4, srcs: srcs, guard: true})
			destinations = egressRanges
		}
		dsts := normalizeIPNets(destinations, v4)
		if !anyDst && slices.ContainsFunc(dsts, isDefaultRoute) {
			legs = append(legs, aclLeg{v4: v4, srcs: srcs, guard: true})
		}
		if explicit := slices.DeleteFunc(dsts, isDefaultRoute); len(explicit) > 0 {
			legs = append(legs, aclLeg{v4: v4, srcs: srcs, dsts: explicit})
		}
	}
	return
}

// fwRuleToAcl adapts an ingress rule. An unset DstIP stays "no destination";
// it is what the server sends for sources allowed to reach all resources.
func fwRuleToAcl(rule models.FwRule) models.AclRule {
	acl := models.AclRule{AllowedProtocol: rule.AllowedProtocol, AllowedPorts: rule.AllowedPorts, Allowed: rule.Allow}
	src := []net.IPNet{rule.SrcIP}
	var dst []net.IPNet
	if rule.DstIP.IP != nil {
		dst = []net.IPNet{rule.DstIP}
	}
	if rule.SrcIP.IP.To4() != nil {
		acl.IPList, acl.Dst = src, dst
	} else {
		acl.IP6List, acl.Dst6 = src, dst
	}
	return acl
}

// portRange is an inclusive port span. The zero value means "any port".
type portRange struct{ first, last uint16 }

func (r portRange) String() string {
	if r.first == r.last {
		return strconv.Itoa(int(r.first))
	}
	return fmt.Sprintf("%d:%d", r.first, r.last)
}

// parsePortSpan accepts "n", "lo-hi" and "lo:hi".
func parsePortSpan(token string) (portRange, bool) {
	lo, hi, isRange := strings.Cut(strings.ReplaceAll(token, ":", "-"), "-")
	if !isRange {
		hi = lo
	}
	first, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	last, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if err1 != nil || err2 != nil || first > last || last == 0 {
		return portRange{}, false
	}
	// Port 0 carries no traffic, so 0-65535 is every port.
	return portRange{uint16(max(first, 1)), uint16(last)}, true
}

// aclTransport is a policy's protocol ("" for any) and destination ports.
type aclTransport struct {
	proto models.Protocol
	ports []portRange // never empty; a single zero value when unrestricted
}

// normalizeTransport is shared by regular and DNAT rules, so that both admit the
// same traffic. Entries may be comma-separated; overlapping and adjacent ports are
// merged. ok is false when the restriction cannot be enforced (unknown protocol,
// ports without TCP/UDP, no usable port): such a policy must not be installed,
// least of all without its restriction.
func normalizeTransport(rule models.AclRule) (t aclTransport, ok bool) {
	switch rule.AllowedProtocol {
	case "", schema.ALL:
	case schema.TCP, schema.UDP, schema.ICMP:
		t.proto = rule.AllowedProtocol
	default:
		return t, false
	}
	if len(rule.AllowedPorts) == 0 {
		t.ports = []portRange{{}}
		return t, true
	}
	if t.proto != schema.TCP && t.proto != schema.UDP {
		return t, false
	}
	var ports []portRange
	for _, entry := range rule.AllowedPorts {
		for _, token := range strings.Split(entry, ",") {
			if r, valid := parsePortSpan(token); valid {
				ports = append(ports, r)
			}
		}
	}
	slices.SortFunc(ports, func(a, b portRange) int { return cmp.Compare(a.first, b.first) })
	for _, r := range ports {
		if n := len(t.ports); n > 0 && int(r.first) <= int(t.ports[n-1].last)+1 {
			t.ports[n-1].last = max(t.ports[n-1].last, r.last)
			continue
		}
		t.ports = append(t.ports, r)
	}
	return t, len(t.ports) > 0
}

// protoName is the iptables protocol name, "" for any. IPv6 has its own ICMP.
func (t aclTransport) protoName(v4 bool) string {
	if t.proto == schema.ICMP && !v4 {
		return "ipv6-icmp"
	}
	return t.proto.String()
}

// egressCIDRs returns the networks an egress gateway config advertises.
func egressCIDRs(cfg models.EgressGatewayRequest) (out []net.IPNet) {
	for _, r := range cfg.RangesWithMetric {
		out = append(out, config.ToIPNet(r.Network))
	}
	return
}

// trackedEgressCIDRs looks up the advertised networks for an "acl#<egress>" key.
func trackedEgressCIDRs(table ruletable, aclKey string) []net.IPNet {
	cfg, _ := table[strings.TrimPrefix(aclKey, egressAclPrefix)].extraInfo.(models.EgressGatewayRequest)
	return egressCIDRs(cfg)
}

// Rule tracking invariant: rulesMap covers every kernel rule a policy owns, also
// after a partial failure, so that it can still be removed. The policy itself is
// remembered (extraInfo) only when the kernel fully matches it; otherwise the next
// delivery of the same policy differs from the record and is applied again.

// aclEntry is the record of a policy after applying it.
func aclEntry(rule models.AclRule, tracked []ruleInfo, complete bool) rulesCfg {
	entry := rulesCfg{rulesMap: map[string][]ruleInfo{rule.ID: tracked}}
	if complete {
		entry.extraInfo = rule
	}
	return entry
}

// setEgressAcl is aclEntry for one policy of an egress ACL entry. With nothing
// tracked and complete unset the policy is forgotten.
func setEgressAcl(entry *rulesCfg, rule models.AclRule, tracked []ruleInfo, complete bool) {
	if entry.rulesMap == nil {
		entry.rulesMap = make(map[string][]ruleInfo)
	}
	known, _ := entry.extraInfo.(map[string]models.AclRule)
	if known == nil {
		known = make(map[string]models.AclRule)
	}
	entry.extraInfo = known
	delete(known, rule.ID)
	delete(entry.rulesMap, rule.ID)
	if complete || len(tracked) > 0 {
		entry.rulesMap[rule.ID] = tracked
	}
	if complete {
		known[rule.ID] = rule
	}
}

// replaceEntry starts the routing entry of an egress gateway afresh.
func replaceEntry(table ruletable, key string, entry rulesCfg, deleteACL func([]ruleInfo) []ruleInfo) {
	removeEntry(table, key, deleteACL)
	entry.rulesMap = make(map[string][]ruleInfo)
	for _, left := range table[key].rulesMap {
		entry.rulesMap[staleRules] = append(entry.rulesMap[staleRules], left...)
		entry.incomplete = true
	}
	table[key] = entry
}

// finishEntry records what was installed for an entry begun with replaceEntry.
func finishEntry(table ruletable, key string, rules []ruleInfo, complete bool) {
	entry := table[key]
	entry.rulesMap[key] = rules
	entry.incomplete = entry.incomplete || !complete
	table[key] = entry
}

// removeEntry deletes all rules of a table entry. Rules that could not be deleted
// stay behind in an entry without policy, for the next update or cleanup to retry.
func removeEntry(table ruletable, key string, deleteACL func([]ruleInfo) []ruleInfo) (clean bool) {
	entry, ok := table[key]
	if !ok {
		return true
	}
	remaining := make(map[string][]ruleInfo)
	for id, rules := range entry.rulesMap {
		if left := deleteACL(rules); len(left) > 0 {
			remaining[id] = left
		}
	}
	if len(remaining) == 0 {
		delete(table, key)
		return true
	}
	table[key] = rulesCfg{isIpv4: entry.isIpv4, rulesMap: remaining}
	return false
}
