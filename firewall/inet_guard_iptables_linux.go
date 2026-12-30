package firewall

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/coreos/go-iptables/iptables"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

func (i *iptablesManager) client(v4 bool) *iptables.IPTables {
	if v4 {
		return i.ipv4Client
	}
	return i.ipv6Client
}

// inetGuardSpecs returns the guard chain's rules in order; the last one accepts.
func inetGuardSpecs(v4 bool) (specs [][]string) {
	for _, p := range inetGuardPrefixes(v4) {
		specs = append(specs, append(appendNetmakerCommentToRule([]string{"-d", p.String()}), "-j", "RETURN"))
	}
	return append(specs, append(appendNetmakerCommentToRule(nil), "-j", targetAccept))
}

// programInetGuard (re)builds the guard chain. The final ACCEPT is only added
// after every RETURN, so a partial or in-progress chain accepts nothing.
// Called with the manager mutex held.
func (i *iptablesManager) programInetGuard() error {
	state := inetGuardState()
	for _, v4 := range []bool{true, false} {
		client := i.client(v4)
		// ClearChain creates the chain when missing.
		if err := client.ClearChain(defaultIpTable, inetGuardChain); err != nil {
			return fmt.Errorf("couldn't reset %s chain %s: %w", iptablesProtoToString(client.Proto()), inetGuardChain, err)
		}
		for _, spec := range inetGuardSpecs(v4) {
			if err := client.Append(defaultIpTable, inetGuardChain, spec...); err != nil {
				return fmt.Errorf("couldn't add %v to %s: %w", spec, inetGuardChain, err)
			}
		}
	}
	i.guardState = state
	return nil
}

// refreshInetGuard reprograms the guard if this host's mesh ranges changed.
func (i *iptablesManager) refreshInetGuard() {
	i.mux.Lock()
	defer i.mux.Unlock()
	if i.guardState == inetGuardState() {
		return
	}
	if err := i.programInetGuard(); err != nil {
		logger.Log(0, "failed to refresh internet guard:", err.Error())
	}
}

func joinIPNets(nets []net.IPNet) string {
	out := make([]string, 0, len(nets))
	for _, n := range nets {
		out = append(out, n.String())
	}
	return strings.Join(out, ",")
}

// iptablesACLSpecs renders one leg of a policy, one spec per port span.
func iptablesACLSpecs(chain string, t aclTransport, leg aclLeg) (specs [][]string) {
	for _, port := range t.ports {
		spec := []string{"-s", joinIPNets(leg.srcs)}
		if len(leg.dsts) > 0 {
			spec = append(spec, "-d", joinIPNets(leg.dsts))
		}
		if proto := t.protoName(leg.v4); proto != "" {
			spec = append(spec, "-p", proto)
		}
		if port != (portRange{}) {
			spec = append(spec, "--dport", port.String())
		}
		if leg.excludeLocal(chain) {
			spec = append(spec, "-m", "addrtype", "!", "--dst-type", "LOCAL")
		}
		specs = append(specs, appendNetmakerCommentToRule(append(spec, "-j", leg.target())))
	}
	return
}

// insertACL installs rule at the head of chain. It returns what was added and
// whether that is all of it. Identical specs of different policies are separate
// kernel rules, so each owner can delete its own.
// Called with the manager mutex held.
func (i *iptablesManager) insertACL(chain string, rule models.AclRule, egressRanges []net.IPNet) (rules []ruleInfo, complete bool) {
	complete = true
	transport, ok := normalizeTransport(rule)
	if !ok {
		logger.Log(0, "skipping ACL rule with unenforceable protocol/ports:", rule.ID, rule.AllowedProtocol.String(), strings.Join(rule.AllowedPorts, ","))
		return
	}
	for _, leg := range aclLegs(chain, rule, egressRanges) {
		for _, spec := range iptablesACLSpecs(chain, transport, leg) {
			if err := i.client(leg.v4).Insert(defaultIpTable, chain, 1, spec...); err != nil {
				logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", spec, err.Error()))
				complete = false
				continue
			}
			rules = append(rules, ruleInfo{isIpv4: leg.v4, table: defaultIpTable, chain: chain, rule: spec})
		}
	}
	return
}

// deleteACL deletes tracked rules and returns those that may still exist. A rule
// that is already gone counts as deleted.
func (i *iptablesManager) deleteACL(rules []ruleInfo) (left []ruleInfo) {
	for _, rule := range rules {
		if err := i.client(rule.isIpv4).DeleteIfExists(rule.table, rule.chain, rule.rule...); err != nil && !isMissingTarget(err) {
			logger.Log(0, fmt.Sprintf("failed to delete rule: %v, Err: %v ", rule.rule, err.Error()))
			left = append(left, rule)
		}
	}
	return
}

// isMissingTarget reports that iptables rejected a rule because the chain it jumps
// to does not exist, in which case the rule cannot exist either. Other failures
// with similar messages (lock file, kernel table) have different exit codes.
func isMissingTarget(err error) bool {
	var e *iptables.Error
	return errors.As(err, &e) && e.ExitStatus() == 2 && e.IsNotExist()
}
