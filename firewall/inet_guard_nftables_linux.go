package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"golang.org/x/sys/unix"
)

// nftFamilyExpr restricts an inet-table rule to one address family. Without it
// a raw header match for one family also inspects packets of the other.
func nftFamilyExpr(v4 bool) []expr.Any {
	family := byte(unix.NFPROTO_IPV6)
	if v4 {
		family = unix.NFPROTO_IPV4
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
	}
}

// nftAddrExpr matches the source or destination address against addr/ones. The
// address length selects the header layout.
func nftAddrExpr(dst bool, addr []byte, ones int) []expr.Any {
	size := uint32(len(addr))
	offset := uint32(8) // IPv6 source
	if size == net.IPv4len {
		offset = 12 // IPv4 source
	}
	if dst {
		offset += size
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: size},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: size, Mask: net.CIDRMask(ones, int(size)*8), Xor: make([]byte, size)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr},
	}
}

// nftMatchExpr matches src and, unless unset, dst. Both must come from
// normalizeIPNet and be of the same family.
func nftMatchExpr(src, dst net.IPNet) []expr.Any {
	ones, _ := src.Mask.Size()
	e := append(nftFamilyExpr(len(src.IP) == net.IPv4len), nftAddrExpr(false, src.IP, ones)...)
	if dst.IP != nil {
		ones, _ = dst.Mask.Size()
		e = append(e, nftAddrExpr(true, dst.IP, ones)...)
	}
	return e
}

func nftNotLocalExpr() []expr.Any {
	return []expr.Any{
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
	}
}

// inetGuardNftRules returns the guard chain's rules in order; the last accepts.
func inetGuardNftRules() (rules []*nftables.Rule) {
	chain := &nftables.Chain{Name: inetGuardChain, Table: filterTable}
	add := func(exprs []expr.Any, key ...string) {
		rules = append(rules, &nftables.Rule{Table: filterTable, Chain: chain, Exprs: exprs, UserData: []byte(genRuleKey(key...))})
	}
	for _, v4 := range []bool{true, false} {
		for _, p := range inetGuardPrefixes(v4) {
			e := append(nftFamilyExpr(v4), nftAddrExpr(true, p.Addr().AsSlice(), p.Bits())...)
			add(append(e, &expr.Verdict{Kind: expr.VerdictReturn}), "-d", p.String(), "-j", "RETURN")
		}
	}
	add([]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictAccept}}, "-j", targetAccept)
	return
}

// programInetGuard (re)builds the guard chain in one transaction.
// Called with the manager mutex held.
func (n *nftablesManager) programInetGuard() error {
	state := inetGuardState()
	n.conn.FlushChain(n.conn.AddChain(&nftables.Chain{Name: inetGuardChain, Table: filterTable}))
	for _, rule := range inetGuardNftRules() {
		n.conn.AddRule(rule)
	}
	if err := n.conn.Flush(); err != nil {
		return fmt.Errorf("couldn't program %s: %w", inetGuardChain, err)
	}
	n.guardState = state
	return nil
}

// refreshInetGuard reprograms the guard if this host's mesh ranges changed.
func (n *nftablesManager) refreshInetGuard() {
	n.mux.Lock()
	defer n.mux.Unlock()
	if n.guardState == inetGuardState() {
		return
	}
	if err := n.programInetGuard(); err != nil {
		logger.Log(0, "failed to refresh internet guard:", err.Error())
	}
}

// insertACL installs rule at the head of chain, one kernel rule per source and
// destination. It returns what to track and whether everything was installed.
// nftables rules are deleted by key, so owner keeps identical rules of different
// policies apart. Called with the manager mutex held.
func (n *nftablesManager) insertACL(chain, owner string, rule models.AclRule, egressRanges []net.IPNet) (rules []ruleInfo, complete bool) {
	complete = true
	transport, ok := normalizeTransport(rule)
	if !ok {
		logger.Log(0, "skipping ACL rule with unenforceable protocol/ports:", rule.ID, rule.AllowedProtocol.String(), strings.Join(rule.AllowedPorts, ","))
		return
	}
	var ports []string
	for _, port := range transport.ports {
		if port != (portRange{}) {
			ports = append(ports, port.String())
		}
	}
	for _, leg := range aclLegs(chain, rule, egressRanges) {
		dsts := leg.dsts
		if len(dsts) == 0 {
			dsts = []net.IPNet{{}}
		}
		for _, src := range leg.srcs {
			for _, dst := range dsts {
				spec := []string{"-s", src.String()}
				if dst.IP != nil {
					spec = append(spec, "-d", dst.String())
				}
				if proto := transport.protoName(leg.v4); proto != "" {
					spec = append(spec, "-p", proto)
				}
				if len(ports) > 0 {
					spec = append(spec, "--dport", strings.Join(ports, ","))
				}
				if leg.excludeLocal(chain) {
					spec = append(spec, "-m", "addrtype", "!", "--dst-type", "LOCAL")
				}
				spec = append(appendNetmakerCommentToRule(append(spec, "-j", leg.target())), owner)
				key := genRuleKey(spec...)

				e := nftMatchExpr(src, dst)
				e = append(e, n.getExprForProto(transport.proto, leg.v4)...)
				e = append(e, n.getExprForPort(transport.ports)...)
				if leg.excludeLocal(chain) {
					e = append(e, nftNotLocalExpr()...)
				}
				verdict := &expr.Verdict{Kind: expr.VerdictAccept}
				if leg.guard {
					verdict = &expr.Verdict{Kind: expr.VerdictJump, Chain: inetGuardChain}
				}
				nfRule := &nftables.Rule{
					Table:    filterTable,
					Chain:    &nftables.Chain{Name: chain},
					Exprs:    append(e, verdict),
					UserData: []byte(key),
				}
				n.conn.InsertRule(nfRule)
				if err := n.conn.Flush(); err != nil {
					// Tracked nevertheless: the error may concern only the reply.
					logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", spec, err.Error()))
					complete = false
				}
				rules = append(rules, ruleInfo{isIpv4: leg.v4, nfRule: nfRule, table: defaultIpTable, chain: chain, rule: spec})
			}
		}
	}
	return
}

// deleteACL deletes tracked rules and returns those that may still exist. A rule
// that is already gone counts as deleted.
func (n *nftablesManager) deleteACL(rules []ruleInfo) (left []ruleInfo) {
	for _, rule := range rules {
		var err error
		if rule.isDockerRule { // lives in Docker's 'ip' family table
			err = n.deleteDockerRule(rule.chain, genRuleKey(rule.rule...))
		} else {
			err = n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
		}
		if err != nil && !errors.Is(err, errRuleNotFound) {
			logger.Log(0, fmt.Sprintf("failed to delete rule: %v, Err: %v ", rule.rule, err.Error()))
			left = append(left, rule)
		}
	}
	return
}

// insertStaticDrop drops ip as source (or destination) in ACL-IN after every
// allow: directly before the chain's default verdict.
func (n *nftablesManager) insertStaticDrop(ip netip.Addr, dst bool, tail uint64) (ruleInfo, error) {
	flag := "-s"
	if dst {
		flag = "-d"
	}
	spec := appendNetmakerCommentToRule([]string{flag, ip.String(), "-j", targetDrop})
	e := append(nftFamilyExpr(ip.Is4()), nftAddrExpr(dst, ip.AsSlice(), ip.BitLen())...)
	rule := &nftables.Rule{
		Table:    filterTable,
		Chain:    &nftables.Chain{Name: aclInputRulesChain},
		Exprs:    append(e, &expr.Verdict{Kind: expr.VerdictDrop}),
		UserData: []byte(genRuleKey(spec...)),
		Position: tail,
	}
	if tail != 0 {
		n.conn.InsertRule(rule)
	} else {
		n.conn.AddRule(rule)
	}
	return ruleInfo{isIpv4: ip.Is4(), nfRule: rule, table: defaultIpTable, chain: aclInputRulesChain, rule: spec}, n.conn.Flush()
}

// aclInTailHandle returns the handle of ACL-IN's default verdict, 0 if absent.
func (n *nftablesManager) aclInTailHandle() uint64 {
	for _, target := range []string{targetDrop, targetAccept} {
		if rule, err := n.getRule(defaultIpTable, aclInputRulesChain, genRuleKey("-i", ncutils.GetInterfaceName(), "-j", target)); err == nil {
			return rule.Handle
		}
	}
	return 0
}
