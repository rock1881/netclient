package firewall

// Local change: enforce device ACLs against the original destination of DNAT
// traffic (e.g. Docker published ports). Only a local mesh address qualifies.
import (
	"crypto/sha256"
	"fmt"
	"net"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

type dnatACLMatch struct {
	src       net.IPNet
	dst       net.IP
	transport aclTransport
	port      portRange // one of transport.ports
}

func dnatACLMatches(rule models.AclRule, local []net.IP) (matches []dnatACLMatch) {
	if !rule.Allowed {
		return
	}
	transport, ok := normalizeTransport(rule)
	if !ok {
		return
	}
	for _, address := range local {
		v4 := address.To4() != nil
		if address.To16() == nil {
			continue
		}
		sources, destinations := rule.IPList, rule.Dst
		if !v4 {
			sources, destinations = rule.IP6List, rule.Dst6
		}
		// Internet egress (/0) is not a grant to this host's published ports.
		// Only a rule without destinations in either family covers all resources.
		allowed := len(rule.Dst) == 0 && len(rule.Dst6) == 0
		for _, dst := range destinations {
			if !isDefaultRoute(dst) && dst.Contains(address) {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		for _, src := range normalizeIPNets(sources, v4) {
			for _, port := range transport.ports {
				matches = append(matches, dnatACLMatch{src: src, dst: address, transport: transport, port: port})
			}
		}
	}
	return
}

func (m dnatACLMatch) ruleSpec(id string) []string {
	rule := []string{"-i", ncutils.GetInterfaceName(), "-s", m.src.String()}
	if proto := m.transport.protoName(m.dst.To4() != nil); proto != "" {
		rule = append(rule, "-p", proto)
	}
	rule = append(rule, "-m", "conntrack", "--ctstate", "DNAT", "--ctdir", "ORIGINAL", "--ctorigdst", m.dst.String())
	if m.port != (portRange{}) {
		rule = append(rule, "--ctorigdstport", m.port.String())
	}
	// Return to FORWARD so Docker/user firewall rules still apply.
	return append(rule, "-m", "comment", "--comment", "NETMAKER-DNAT:"+id, "-j", "RETURN")
}

// Called with the manager mutex held. Rules share the ACL's normal lifecycle.
func (i *iptablesManager) addDNATAclRules(rule models.AclRule) (rules []ruleInfo, complete bool) {
	complete = true
	for _, m := range dnatACLMatches(rule, config.LocalNodeAddresses()) {
		client := i.ipv4Client
		v4 := m.dst.To4() != nil
		if !v4 {
			client = i.ipv6Client
		}
		spec := m.ruleSpec(rule.ID)
		if err := client.Insert(defaultIpTable, aclFwdRulesChain, 1, spec...); err != nil {
			logger.Log(0, "failed to add DNAT ACL", rule.ID, err.Error())
			complete = false
			continue
		}
		rules = append(rules, ruleInfo{isIpv4: v4, table: defaultIpTable, chain: aclFwdRulesChain, rule: spec})
	}
	return
}

func (n *nftablesManager) addDNATAclRules(rule models.AclRule) (rules []ruleInfo, complete bool) {
	complete = true
	for _, m := range dnatACLMatches(rule, config.LocalNodeAddresses()) {
		v4 := m.dst.To4() != nil
		dst := m.dst.To16()
		if v4 {
			dst = m.dst.To4()
		}
		e := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nullTerminatedString(ncutils.GetInterfaceName())},
			&expr.Ct{Key: expr.CtKeySTATUS, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(1 << 5 /* IPS_DST_NAT from linux/netfilter/nf_conntrack_common.h */), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
		}
		e = append(e, nftMatchExpr(m.src, net.IPNet{})...)
		e = append(e, &expr.Ct{Key: expr.CtKeyDST, Direction: 0, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dst})
		e = append(e, n.getExprForProto(m.transport.proto, v4)...)
		if m.port != (portRange{}) {
			lo, hi := portToBytes(m.port.first), portToBytes(m.port.last)
			e = append(e, &expr.Ct{Key: expr.CtKeyPROTODST, Direction: 0, Register: 1})
			if m.port.first == m.port.last {
				e = append(e, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: lo})
			} else {
				e = append(e, &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: lo, ToData: hi})
			}
		}
		e = append(e, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn})
		// nftables limits rule userdata to 256 bytes. Hash the full match and
		// policy ID so IPv6 addresses/ranges fit and overlapping ACLs stay distinct.
		digest := sha256.Sum256([]byte(genRuleKey(m.ruleSpec(rule.ID)...)))
		spec := []string{fmt.Sprintf("NETMAKER-DNAT:%x", digest)}
		nf := &nftables.Rule{Table: filterTable, Chain: &nftables.Chain{Name: aclFwdRulesChain}, Exprs: e, UserData: []byte(genRuleKey(spec...))}
		n.conn.InsertRule(nf)
		if err := n.conn.Flush(); err != nil {
			// Tracked nevertheless, see insertACL.
			logger.Log(0, "failed to add DNAT ACL", rule.ID, err.Error())
			complete = false
		}
		rules = append(rules, ruleInfo{isIpv4: v4, table: defaultIpTable, chain: aclFwdRulesChain, rule: spec, nfRule: nf})
	}
	return
}
