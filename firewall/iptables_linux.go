package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"golang.org/x/exp/slog"

	"github.com/coreos/go-iptables/iptables"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/local"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/sshserver"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

// constants needed to manage and create iptable rules
const (
	ipv6                = "ipv6"
	ipv4                = "ipv4"
	defaultIpTable      = "filter"
	netmakerFilterChain = "netmakerfilter"
	defaultNatTable     = "nat"
	netmakerNatChain    = "netmakernat"
	iptableFWDChain     = "FORWARD"
	iptableINChain      = "INPUT"
	nattablePRTChain    = "POSTROUTING"
	netmakerSignature   = "NETMAKER"
	aclInputRulesChain  = "NETMAKER-ACL-IN"
	aclFwdRulesChain    = "NETMAKER-ACL-FWD"
	aclOutputRulesChain = "NETMAKER-ACL-OUT"
)

type iptablesManager struct {
	ipv4Client   *iptables.IPTables
	ipv6Client   *iptables.IPTables
	ingRules     serverrulestable
	engressRules serverrulestable
	aclRules     serverrulestable
	guardState   string // see inetGuardState
	mux          sync.Mutex
}

var (
	aclInChainDropRule = ruleInfo{
		rule: []string{"-i", ncutils.GetInterfaceName(), "-m",
			"comment", "--comment", netmakerSignature, "-j", "DROP"},
		table: defaultIpTable,
		chain: aclInputRulesChain,
	}
	aclFwdChainDropRule = ruleInfo{
		rule: []string{"-i", ncutils.GetInterfaceName(), "-m",
			"comment", "--comment", netmakerSignature, "-j", "DROP"},
		table: defaultIpTable,
		chain: aclFwdRulesChain,
	}
	aclFwdChainOutDropRule = ruleInfo{
		rule: []string{"-o", ncutils.GetInterfaceName(), "-m",
			"comment", "--comment", netmakerSignature, "-j", "DROP"},
		table: defaultIpTable,
		chain: aclFwdRulesChain,
	}
	dropRules = []ruleInfo{
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "comment",
				"--comment", netmakerSignature, "-j", "RETURN"},
			table: defaultIpTable,
			chain: netmakerFilterChain,
		},
		aclInChainDropRule,
		aclFwdChainDropRule,
		aclFwdChainOutDropRule,
	}

	// filter table netmaker jump rules
	filterNmJumpRules = []ruleInfo{
		//iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "!", "-o", ncutils.GetInterfaceName(), "-j", aclFwdRulesChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-o", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			rule: []string{"-o", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			rule:  []string{"-m", "comment", "--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: aclOutputRulesChain,
		},
	}
	// nat table nm jump rules
	natNmJumpRules = []ruleInfo{
		{
			rule: []string{"-o", ncutils.GetInterfaceName(), "-j", netmakerNatChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultNatTable,
			chain: nattablePRTChain,
		},
		{
			rule:  []string{"-j", "RETURN"},
			table: defaultNatTable,
			chain: netmakerNatChain,
		},
	}
)

func createChain(iptables *iptables.IPTables, table, newChain string) error {

	chains, err := iptables.ListChains(table)
	if err != nil {
		return fmt.Errorf("couldn't get %s %s table chains, error: %v", iptablesProtoToString(iptables.Proto()), table, err)
	}

	shouldCreateChain := true
	for _, chain := range chains {
		if chain == newChain {
			shouldCreateChain = false
		}
	}
	if shouldCreateChain {
		err = iptables.NewChain(table, newChain)
		if err != nil {
			return fmt.Errorf("couldn't create %s chain %s in %s table, error: %v", iptablesProtoToString(iptables.Proto()), newChain, table, err)
		}

	}
	return nil
}

func (i *iptablesManager) ChangeACLInTarget(target string) {

	ruleSpec := aclInChainDropRule.rule
	table := aclInChainDropRule.table
	chain := aclInChainDropRule.chain
	ruleSpec[len(ruleSpec)-1] = target
	ok4, _ := i.ipv4Client.Exists(table, chain, ruleSpec...)
	ok6, _ := i.ipv6Client.Exists(table, chain, ruleSpec...)
	if ok4 && ok6 {
		return
	}
	slog.Debug("setting acl input chain target to", "target", target)
	if target == targetAccept {

		// remove any DROP rule
		ruleSpec[len(ruleSpec)-1] = targetDrop
		i.ipv4Client.DeleteIfExists(table, chain, ruleSpec...)
		i.ipv6Client.DeleteIfExists(table, chain, ruleSpec...)
		// Add ACCEPT RULE
		ruleSpec[len(ruleSpec)-1] = targetAccept
		i.ipv4Client.Append(table, chain, ruleSpec...)
		i.ipv6Client.Append(table, chain, ruleSpec...)
	} else {
		// remove any ACCEPT rule
		ruleSpec[len(ruleSpec)-1] = targetAccept
		i.ipv4Client.DeleteIfExists(table, chain, ruleSpec...)
		i.ipv6Client.DeleteIfExists(table, chain, ruleSpec...)
		// Add DROP RULE
		ruleSpec[len(ruleSpec)-1] = targetDrop
		i.ipv4Client.Append(table, chain, ruleSpec...)
		i.ipv6Client.Append(table, chain, ruleSpec...)
	}
}

func fwdAclTailRuleSpec(inOrOutFlag, iface, verdict string) []string {
	return []string{inOrOutFlag, iface, "-m", "comment", "--comment", netmakerSignature, "-j", verdict}
}

func (i *iptablesManager) ChangeACLFwdTarget(target string) {
	table := aclFwdChainDropRule.table
	chain := aclFwdChainDropRule.chain
	nm := ncutils.GetInterfaceName()

	curIn := fwdAclTailRuleSpec("-i", nm, target)
	curOut := fwdAclTailRuleSpec("-o", nm, target)
	ok4in, _ := i.ipv4Client.Exists(table, chain, curIn...)
	ok6in, _ := i.ipv6Client.Exists(table, chain, curIn...)
	ok4out, _ := i.ipv4Client.Exists(table, chain, curOut...)
	ok6out, _ := i.ipv6Client.Exists(table, chain, curOut...)
	if ok4in && ok6in && ok4out && ok6out {
		return
	}
	slog.Debug("setting acl forward chain target to", "target", target)

	other := targetAccept
	if target == targetAccept {
		other = targetDrop
	}
	oldIn := fwdAclTailRuleSpec("-i", nm, other)
	oldOut := fwdAclTailRuleSpec("-o", nm, other)
	for _, old := range [][]string{oldIn, oldOut} {
		i.ipv4Client.DeleteIfExists(table, chain, old...)
		i.ipv6Client.DeleteIfExists(table, chain, old...)
	}
	for _, cur := range [][]string{curIn, curOut} {
		i.ipv4Client.Append(table, chain, cur...)
		i.ipv6Client.Append(table, chain, cur...)
	}
}

// iptablesManager.ForwardRule inserts forwarding rules
func (i *iptablesManager) ForwardRule() error {
	i.mux.Lock()
	defer i.mux.Unlock()
	logger.Log(0, "adding forwarding rule")

	// Set the policy To accept on forward chain
	i.ipv4Client.ChangePolicy(defaultIpTable, iptableFWDChain, "ACCEPT")
	i.ipv6Client.ChangePolicy(defaultIpTable, iptableFWDChain, "ACCEPT")
	return nil
}

// CleanRoutingRules cleans existing iptables resources that we created by the agent
func (i *iptablesManager) CleanRoutingRules(server, ruleTableName string) {
	ruleTable := i.FetchRuleTable(server, ruleTableName)
	i.mux.Lock()
	for key := range ruleTable {
		removeEntry(ruleTable, key, i.deleteACL)
	}
	i.mux.Unlock()
	if len(ruleTable) == 0 {
		i.DeleteRuleTable(server, ruleTableName)
		return
	}
	i.SaveRules(server, ruleTableName, ruleTable)
}

// iptablesManager.CreateChains - creates default chains and rules
func (i *iptablesManager) CreateChains() error {
	i.mux.Lock()
	defer i.mux.Unlock()

	err := createChain(i.ipv4Client, defaultIpTable, netmakerFilterChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv4Client, defaultNatTable, netmakerNatChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv4Client, defaultIpTable, aclInputRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv4Client, defaultIpTable, aclFwdRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv4Client, defaultIpTable, aclOutputRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv6Client, defaultIpTable, netmakerFilterChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv6Client, defaultNatTable, netmakerNatChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv6Client, defaultIpTable, aclInputRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv6Client, defaultIpTable, aclFwdRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	err = createChain(i.ipv6Client, defaultIpTable, aclOutputRulesChain)
	if err != nil {
		logger.Log(1, "failed to create netmaker chain: ", err.Error())
		return err
	}
	// must exist before any rule can jump to it
	if err := i.programInetGuard(); err != nil {
		logger.Log(1, "failed to create internet guard chain: ", err.Error())
		return err
	}
	// add jump rules
	i.addJumpRules()
	return nil
}

func (i *iptablesManager) addJumpRules() {

	for _, rule := range filterNmJumpRules {
		if rule.chain == iptableFWDChain {
			err := i.ipv4Client.InsertUnique(rule.table, rule.chain, 1, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
			err = i.ipv6Client.InsertUnique(rule.table, rule.chain, 1, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
		} else {
			err := i.ipv4Client.Append(rule.table, rule.chain, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
			err = i.ipv6Client.Append(rule.table, rule.chain, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
		}

	}
	for _, rule := range natNmJumpRules {
		err := i.ipv4Client.Append(rule.table, rule.chain, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
		err = i.ipv6Client.Append(rule.table, rule.chain, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
	}
	// add metrics rule
	server := config.GetServer(config.CurrServer)
	if server != nil {
		port := server.MetricsPort
		rule := ruleInfo{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-p", "tcp", "--dport", fmt.Sprint(port), "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: aclInputRulesChain,
		}
		err := i.ipv4Client.Insert(rule.table, rule.chain, 1, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
		err = i.ipv6Client.Insert(rule.table, rule.chain, 1, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
		rule = ruleInfo{
			rule: []string{"-i", ncutils.GetInterfaceName(), "-p", "udp", "--dport", "53", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: aclInputRulesChain,
		}
		err = i.ipv4Client.Insert(rule.table, rule.chain, 1, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
		err = i.ipv6Client.Insert(rule.table, rule.chain, 1, rule.rule...)
		if err != nil {
			logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
		}
		// Desktop never runs the embedded SSH server.
		if !local.IsDesktopBuild() {
			rule = ruleInfo{
				rule: []string{"-i", ncutils.GetInterfaceName(), "-p", "tcp", "--dport", fmt.Sprint(sshserver.DefaultPort), "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT"},
				table: defaultIpTable,
				chain: aclInputRulesChain,
			}
			err = i.ipv4Client.Insert(rule.table, rule.chain, 1, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
			err = i.ipv6Client.Insert(rule.table, rule.chain, 1, rule.rule...)
			if err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
			}
		}
	}

	i.AddDropRules(dropRules)

}

func (i *iptablesManager) removeJumpRules() {
	rules, err := i.ipv4Client.List(defaultIpTable, iptableFWDChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv4Client.Delete(defaultIpTable, iptableFWDChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}
	rules, err = i.ipv6Client.List(defaultIpTable, iptableFWDChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv6Client.Delete(defaultIpTable, iptableFWDChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}

	rules, err = i.ipv4Client.List(defaultIpTable, iptableINChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv4Client.Delete(defaultIpTable, iptableINChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}
	rules, err = i.ipv6Client.List(defaultIpTable, iptableINChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv6Client.Delete(defaultIpTable, iptableINChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}
	rules, err = i.ipv4Client.List(defaultNatTable, nattablePRTChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv4Client.Delete(defaultNatTable, nattablePRTChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}
	rules, err = i.ipv6Client.List(defaultNatTable, nattablePRTChain)
	if err == nil {
		for _, rule := range rules {
			if containsComment(rule, netmakerSignature) {
				err := i.ipv6Client.Delete(defaultNatTable, nattablePRTChain, strings.Fields(rule)[2:]...)
				if err != nil {
					logger.Log(1, "failed to delete rule: ", rule, err.Error())
				}
			}
		}
	}

}

// insertEgressForwardAclJumpIfNeeded adds FORWARD -i <egress> -o <netmaker> -j NETMAKER-ACL-FWD for egress ACL (appended).
// dedupe ensures one rule per interface per address family when multiple ranges share an iface.
// It reports false if the rule could not be added.
func (i *iptablesManager) insertEgressForwardAclJumpIfNeeded(
	client *iptables.IPTables,
	egressIface string,
	isIPv4 bool,
	dedupe map[string]struct{},
	egressGwRoutes *[]ruleInfo,
) bool {
	if egressIface == "" {
		return true
	}
	ver := "v6"
	if isIPv4 {
		ver = "v4"
	}
	key := egressIface + "#" + ver
	if _, ok := dedupe[key]; ok {
		return true
	}
	dedupe[key] = struct{}{}
	nmIf := ncutils.GetInterfaceName()
	ruleSpec := []string{"-i", egressIface, "-o", nmIf, "-j", aclFwdRulesChain}
	ruleSpec = appendNetmakerCommentToRule(ruleSpec)
	client.DeleteIfExists(defaultIpTable, iptableFWDChain, ruleSpec...)
	if err := client.AppendUnique(defaultIpTable, iptableFWDChain, ruleSpec...); err != nil {
		logger.Log(1, fmt.Sprintf("failed to add egress FORWARD ACL jump: %v Err: %v ", ruleSpec, err.Error()))
		return false
	}
	*egressGwRoutes = append(*egressGwRoutes, ruleInfo{
		isIpv4: isIPv4,
		table:  defaultIpTable,
		chain:  iptableFWDChain,
		rule:   ruleSpec,
	})
	return true
}

// iptablesManager.InsertEgressRoutingRules - inserts egress routes for the GW peers
func (i *iptablesManager) InsertEgressRoutingRules(server string, egressInfo models.EgressInfo) error {
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	// add jump Rules for egress GW
	replaceEntry(ruleTable, egressInfo.EgressID, rulesCfg{extraInfo: egressInfo.EgressGWCfg}, i.deleteACL)
	egressGwRoutes := []ruleInfo{}
	complete := true
	fwdJumpDedupe := make(map[string]struct{})
	for _, egressGwRange := range egressInfo.EgressGWCfg.RangesWithMetric {
		// Check if virtual NAT should be applied first (before checking Nat flag)
		// This ensures VNAT is applied when switching from direct to virtual mode
		if vnatInfo, shouldApply := shouldApplyVirtualNat(egressGwRange); shouldApply {
			logger.Log(0, fmt.Sprintf("Processing virtual NAT-enabled egress range: %s (virtual: %s)", egressGwRange.Network, egressGwRange.VirtualNetwork))
			egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network))
			if err != nil {
				logger.Log(0, "failed to get interface name for virtual NAT: ", egressRangeIface, err.Error())
				complete = false
			} else {
				wgInterface := ncutils.GetInterfaceName()
				vnatRules, err := i.applyVirtualNATRules(egressInfo.EgressID, vnatInfo, egressRangeIface, wgInterface)
				egressGwRoutes = append(egressGwRoutes, vnatRules...)
				if err != nil {
					logger.Log(1, fmt.Sprintf("failed to apply virtual NAT rules: %v", err))
					complete = complete && errors.Is(err, errVNATUnsupported)
				} else {
					logger.Log(0, fmt.Sprintf("Applied virtual NAT rules for egress %s", egressInfo.EgressID))
					if !i.insertEgressForwardAclJumpIfNeeded(i.ipv4Client, egressRangeIface, true, fwdJumpDedupe, &egressGwRoutes) {
						complete = false
					}
					continue
				}
			}
		} else if egressGwRange.Nat {
			logger.Log(0, fmt.Sprintf("Processing NAT-enabled egress range: %s", egressGwRange.Network))
			iptablesClient := i.ipv4Client
			source := egressInfo.Network.String()
			if !isAddrIpv4(egressGwRange.Network) {
				iptablesClient = i.ipv6Client
				source = egressInfo.Network6.String()
			}
			egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network))
			if err != nil {
				logger.Log(0, "failed to get interface name: ", egressRangeIface, err.Error())
				complete = false
			} else {

				ruleSpec := []string{"-s", source, "-o", egressRangeIface, "-j", "MASQUERADE"}
				if len(config.GetNodes()) == 1 {
					ruleSpec = []string{"-o", egressRangeIface, "-j", "MASQUERADE"}
				}
				ruleSpec = appendNetmakerCommentToRule(ruleSpec)
				// to avoid duplicate iface route rule,delete if exists
				iptablesClient.DeleteIfExists(defaultNatTable, nattablePRTChain, ruleSpec...)
				err := iptablesClient.Insert(defaultNatTable, nattablePRTChain, 1, ruleSpec...)
				if err != nil {
					logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
					complete = false
				} else {
					egressGwRoutes = append(egressGwRoutes, ruleInfo{
						isIpv4: isAddrIpv4(egressGwRange.Network),
						table:  defaultNatTable,
						chain:  nattablePRTChain,
						rule:   ruleSpec,
					})
				}
				// Add Docker-specific rule if egress interface is a Docker network
				if isDockerInterface(egressRangeIface) {
					dockerRuleSpec := []string{"-i", ncutils.GetInterfaceName(), "-o", egressRangeIface, "-j", aclInputRulesChain}
					dockerRuleSpec = appendNetmakerCommentToRule(dockerRuleSpec)
					// Check if DOCKER-USER chain exists, only add rule if it does
					exists, err := iptablesClient.ChainExists(defaultIpTable, "DOCKER-USER")
					if err != nil {
						logger.Log(1, fmt.Sprintf("failed to look up DOCKER-USER: %v", err))
						complete = false
					} else if exists {
						// Delete if exists to avoid duplicates
						iptablesClient.DeleteIfExists(defaultIpTable, "DOCKER-USER", dockerRuleSpec...)
						err := iptablesClient.Insert(defaultIpTable, "DOCKER-USER", 1, dockerRuleSpec...)
						if err != nil {
							logger.Log(1, fmt.Sprintf("failed to add Docker rule: %v, Err: %v ", dockerRuleSpec, err.Error()))
							complete = false
						} else {
							egressGwRoutes = append(egressGwRoutes, ruleInfo{
								isIpv4: isAddrIpv4(egressGwRange.Network),
								table:  defaultIpTable,
								chain:  "DOCKER-USER",
								rule:   dockerRuleSpec,
							})
							logger.Log(0, fmt.Sprintf("added Docker network rule for interface: %s", egressRangeIface))
						}
					}
				}
				if !i.insertEgressForwardAclJumpIfNeeded(iptablesClient, egressRangeIface, isAddrIpv4(egressGwRange.Network), fwdJumpDedupe, &egressGwRoutes) {
					complete = false
				}
				defaultIface := config.Netclient().DefaultInterface
				if egressRangeIface == defaultIface || egressRangeIface == "eth0" {
					logger.Log(0, fmt.Sprintf("skipping destination-specific egress SNAT rule for %s via default interface %s", egressGwRange.Network, egressRangeIface))
					continue
				}
				// Add additional egress NAT rule for LAN CIDR traffic exiting via VPN interface.
				// This keeps return path traffic SNATed for egress-ranged destinations (IPv4 and IPv6).
				additionalRuleSpec := []string{
					"-s", egressGwRange.Network,
					"-o", ncutils.GetInterfaceName(),
					"-j", "MASQUERADE",
				}
				additionalRuleSpec = appendNetmakerCommentToRule(additionalRuleSpec)
				iptablesClient.DeleteIfExists(defaultNatTable, nattablePRTChain, additionalRuleSpec...)
				err = iptablesClient.Insert(defaultNatTable, nattablePRTChain, 1, additionalRuleSpec...)
				if err != nil {
					logger.Log(1, fmt.Sprintf("failed to add additional egress NAT rule: %v, Err: %v ", additionalRuleSpec, err.Error()))
					complete = false
				} else {
					egressGwRoutes = append(egressGwRoutes, ruleInfo{
						isIpv4: isAddrIpv4(egressGwRange.Network),
						table:  defaultNatTable,
						chain:  nattablePRTChain,
						rule:   additionalRuleSpec,
					})
				}

			}
		} else {
			// Non-NAT egress: no MASQUERADE path, but LAN -> netmaker still needs ACL in FORWARD.
			egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network))
			if err != nil {
				logger.Log(0, "failed to get interface name for non-NAT egress: ", egressRangeIface, err.Error())
				complete = false
			} else {
				iptablesClient := i.ipv4Client
				if !isAddrIpv4(egressGwRange.Network) {
					iptablesClient = i.ipv6Client
				}
				if !i.insertEgressForwardAclJumpIfNeeded(iptablesClient, egressRangeIface, isAddrIpv4(egressGwRange.Network), fwdJumpDedupe, &egressGwRoutes) {
					complete = false
				}
			}
		}
	}
	finishEntry(ruleTable, egressInfo.EgressID, egressGwRoutes, complete)

	return nil
}

func (i *iptablesManager) AddDropRules(dropRules []ruleInfo) {
	for _, dropRule := range dropRules {
		// create drop rule in netmakefilterchain
		ok, err := i.ipv4Client.Exists(dropRule.table, dropRule.chain, dropRule.rule...)
		if err == nil && !ok {
			if err := i.ipv4Client.Append(dropRule.table,
				dropRule.chain, dropRule.rule...); err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v Err: %v",
					dropRule, err.Error()))
			}
		}
		ok, err = i.ipv6Client.Exists(dropRule.table, dropRule.chain, dropRule.rule...)
		if err == nil && !ok {
			if err := i.ipv6Client.Append(dropRule.table,
				dropRule.chain, dropRule.rule...); err != nil {
				logger.Log(1, fmt.Sprintf("failed to add rule: %v Err: %v",
					dropRule, err.Error()))
			}
		}
	}
}

func (i *iptablesManager) InsertIngressRoutingRules(server string, ingressInfo models.IngressInfo) error {
	ruleTable := i.FetchRuleTable(server, ingressTable)
	defer i.SaveRules(server, ingressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	var ingressRules rulesCfg
	var ok bool
	ingressRules, ok = ruleTable[ingressInfo.IngressID]
	if !ok {
		ingressRules = rulesCfg{
			rulesMap: make(map[string][]ruleInfo),
		}
	}
	ingressGwRoutes := i.deleteACL(ingressRules.rulesMap[staticNodeRules])
	complete := len(ingressGwRoutes) == 0

	for _, ip := range ingressInfo.StaticNodeIps {

		iptablesClient := i.ipv4Client
		v4 := true
		if ip.To4() == nil {
			iptablesClient = i.ipv6Client
			v4 = false
		}
		cnt := i.getLastRuleCnt(defaultIpTable, aclInputRulesChain, v4)
		cnt--
		if cnt <= 0 {
			cnt = 1
		}
		ruleSpec := []string{"-s", ip.String(), "-j", targetDrop}
		ruleSpec = appendNetmakerCommentToRule(ruleSpec)
		err := iptablesClient.InsertUnique(defaultIpTable, aclInputRulesChain,
			cnt, ruleSpec...)
		if err != nil {
			logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
			complete = false
		} else {
			ingressGwRoutes = append(ingressGwRoutes, ruleInfo{
				isIpv4: v4,
				table:  defaultIpTable,
				chain:  aclInputRulesChain,
				rule:   ruleSpec,
			})
		}
		cnt = i.getLastRuleCnt(defaultIpTable, aclInputRulesChain, v4)
		cnt--
		if cnt <= 0 {
			cnt = 1
		}
		ruleSpec = []string{"-d", ip.String(), "-j", targetDrop}
		ruleSpec = appendNetmakerCommentToRule(ruleSpec)
		err = iptablesClient.InsertUnique(defaultIpTable, aclInputRulesChain,
			cnt, ruleSpec...)
		if err != nil {
			logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
			complete = false
		} else {
			ingressGwRoutes = append(ingressGwRoutes, ruleInfo{
				isIpv4: v4,
				table:  defaultIpTable,
				chain:  aclInputRulesChain,
				rule:   ruleSpec,
			})
		}

	}
	for _, rule := range ingressInfo.Rules {
		if rule.Allow {
			acl := fwRuleToAcl(rule)
			acl.ID = "ingress:" + ingressInfo.IngressID
			// The server leaves this gateway's own clients out of AclRules, so
			// their access to its published ports is derived here.
			dnat, dnatOK := i.addDNATAclRules(acl)
			rules, rulesOK := i.insertACL(aclInputRulesChain, acl, nil)
			ingressGwRoutes = append(append(ingressGwRoutes, dnat...), rules...)
			complete = complete && dnatOK && rulesOK
		}
	}

	ingressRules.rulesMap[staticNodeRules] = ingressGwRoutes
	ingressRules.extraInfo = nil // apply again on the next update
	if complete {
		ingressRules.extraInfo = ingressInfo
	}
	ruleTable[ingressInfo.IngressID] = ingressRules
	return nil
}

// iptablesManager.AddEgressRoutingRule - inserts iptable rule for gateway peer
func (i *iptablesManager) AddEgressRoutingRule(server string, egressInfo models.EgressInfo,
	peer models.PeerRouteInfo) error {
	if !peer.Allow {
		return nil
	}
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	iptablesClient := i.ipv4Client

	if !isAddrIpv4(egressInfo.EgressGwAddr.String()) {
		iptablesClient = i.ipv6Client
	}

	ruleSpec := []string{"-s", peer.PeerAddr.String(), "-d", strings.Join(egressInfo.EgressGWCfg.Ranges, ","), "-j", "ACCEPT"}
	err := iptablesClient.Insert(defaultIpTable, netmakerFilterChain, 1, ruleSpec...)
	if err != nil {
		logger.Log(1, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
	} else {

		ruleTable[egressInfo.EgressID].rulesMap[peer.PeerKey] = []ruleInfo{
			{
				isIpv4: isAddrIpv4(egressInfo.EgressGwAddr.String()),
				table:  defaultIpTable,
				chain:  netmakerFilterChain,
				rule:   ruleSpec,
			},
		}

	}

	return nil
}

func (i *iptablesManager) getLastRuleCnt(table, chain string, v4 bool) int {
	// Get current rules
	var rules []string
	var err error
	if v4 {
		rules, err = i.ipv4Client.List(table, chain)
		if err != nil {
			log.Fatalf("Failed to list iptables rules: %v", err)
		}
	} else {
		rules, err = i.ipv6Client.List(table, chain)
		if err != nil {
			log.Fatalf("Failed to list iptables rules: %v", err)
		}
	}

	// Determine last but one position
	lastRuleNum := len(rules) - 1 // Subtract 1 because first line is the header
	if lastRuleNum < 2 {
		return 1
	}
	return lastRuleNum
}

func (i *iptablesManager) AddAclRules(server string, aclRules map[string]models.AclRule) {
	ruleTable := i.FetchRuleTable(server, aclTable)
	defer i.SaveRules(server, aclTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	for _, aclRule := range aclRules {
		i.applyAclRule(ruleTable, aclRule)
	}
}

func (i *iptablesManager) UpsertAclRule(server string, aclRule models.AclRule) {
	ruleTable := i.FetchRuleTable(server, aclTable)
	defer i.SaveRules(server, aclTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	i.applyAclRule(ruleTable, aclRule)
}

// applyAclRule replaces whatever is installed for the policy, so applying the
// same rule again never leaves duplicates. Called with the manager mutex held.
func (i *iptablesManager) applyAclRule(ruleTable ruletable, aclRule models.AclRule) {
	left := i.deleteACL(ruleTable[aclRule.ID].rulesMap[aclRule.ID])
	dnat, dnatOK := i.addDNATAclRules(aclRule)
	rules, rulesOK := i.insertACL(aclInputRulesChain, aclRule, nil)
	ruleTable[aclRule.ID] = aclEntry(aclRule, slices.Concat(left, dnat, rules), len(left) == 0 && dnatOK && rulesOK)
}

func (i *iptablesManager) DeleteAclRule(server, aclID string) {
	ruleTable := i.FetchRuleTable(server, aclTable)
	defer i.SaveRules(server, aclTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	removeEntry(ruleTable, aclID, i.deleteACL)
}

func (i *iptablesManager) AddAclEgressRules(server string, egressInfo models.EgressInfo) {
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	egressID := egressAclPrefix + egressInfo.EgressID
	removeEntry(ruleTable, egressID, i.deleteACL)
	entry := ruleTable[egressID]
	for _, aclRule := range egressInfo.EgressFwRules {
		i.applyEgressAcl(&entry, egressID, aclRule, egressCIDRs(egressInfo.EgressGWCfg))
	}
	if entry.rulesMap == nil {
		entry.rulesMap = make(map[string][]ruleInfo) // egress without policies
	}
	ruleTable[egressID] = entry
}

// applyEgressAcl is applyAclRule for one policy of an egress ACL entry.
func (i *iptablesManager) applyEgressAcl(entry *rulesCfg, egressID string, aclRule models.AclRule, egressRanges []net.IPNet) {
	left := i.deleteACL(entry.rulesMap[aclRule.ID])
	rules, ok := i.insertACL(aclFwdRulesChain, aclRule, egressRanges)
	setEgressAcl(entry, aclRule, slices.Concat(left, rules), len(left) == 0 && ok)
}

func (i *iptablesManager) UpsertAclEgressRule(server, egressID string, aclRule models.AclRule) {
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	entry := ruleTable[egressID]
	i.applyEgressAcl(&entry, egressID, aclRule, trackedEgressCIDRs(ruleTable, egressID))
	ruleTable[egressID] = entry
}

func (i *iptablesManager) DeleteAllAclEgressRules(server, egressID string) {
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	removeEntry(ruleTable, egressID, i.deleteACL)
}

func (i *iptablesManager) DeleteAclEgressRule(server, egressID, aclID string) {
	ruleTable := i.FetchRuleTable(server, egressTable)
	defer i.SaveRules(server, egressTable, ruleTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	entry, ok := ruleTable[egressID]
	if !ok {
		return
	}
	setEgressAcl(&entry, models.AclRule{ID: aclID}, i.deleteACL(entry.rulesMap[aclID]), false)
	ruleTable[egressID] = entry
}

func (i *iptablesManager) cleanup(table, chain string) {

	err := i.ipv4Client.ClearAndDeleteChain(table, chain)
	if err != nil {
		logger.Log(1, "[ipv4] failed to clear chain: ", table, chain, err.Error())
	}
	err = i.ipv6Client.ClearAndDeleteChain(table, chain)
	if err != nil {
		logger.Log(1, "[ipv6] failed to clear chain: ", table, chain, err.Error())
	}
}

func (i *iptablesManager) clearNetmakerRules(table, chain string) {
	// List all rules in the specified chain
	rules, err := i.ipv4Client.List(table, chain)
	if err != nil {
		logger.Log(1, "Failed to list rules: ", table, chain, err.Error())
	}
	// Iterate through rules to find the one with the target comment
	for _, rule := range rules {
		if containsComment(rule, netmakerSignature) {
			// Delete the rule once found
			// Split the rule into components
			ruleComponents := strings.Fields(rule)
			if len(ruleComponents) > 2 {
				ruleComponents = ruleComponents[2:]
			}
			err = i.ipv4Client.Delete(table, chain, ruleComponents...)
			if err != nil {
				logger.Log(4, "Failed to delete rule: ", rule, err.Error())
			}
		}
	}
	rules, err = i.ipv6Client.List(table, chain)
	if err != nil {
		logger.Log(1, "Failed to list v6 rules: ", table, chain, err.Error())
	}

	// Iterate through rules to find the one with the target comment
	for _, rule := range rules {
		if containsComment(rule, netmakerSignature) {
			// Delete the rule once found
			// Split the rule into components
			ruleComponents := strings.Fields(rule)
			if len(ruleComponents) > 2 {
				ruleComponents = ruleComponents[2:]
			}
			err = i.ipv6Client.Delete(table, chain, ruleComponents...)
			if err != nil {
				logger.Log(4, "Failed to delete rule: ", rule, err.Error())
			}

		}
	}
}

// Helper function to check if a rule contains a specific comment
func containsComment(rule string, comment string) bool {
	return strings.Contains(rule, fmt.Sprintf("--comment %s", comment))
}

// iptablesManager.FetchRuleTable - fetches the rule table by table name
func (i *iptablesManager) FetchRuleTable(server string, tableName string) ruletable {
	i.mux.Lock()
	defer i.mux.Unlock()
	var rules ruletable
	switch tableName {
	case ingressTable:
		rules = i.ingRules[server]
	case egressTable:
		rules = i.engressRules[server]
	case aclTable:
		rules = i.aclRules[server]
	}
	if rules == nil {
		rules = make(ruletable)
	}
	return rules
}

// iptablesManager.DeleteRuleTable - deletes all rules from a table
func (i *iptablesManager) DeleteRuleTable(server, ruleTableName string) {
	i.mux.Lock()
	defer i.mux.Unlock()
	logger.Log(1, "Deleting rules table: ", server, ruleTableName)
	switch ruleTableName {
	case ingressTable:
		delete(i.ingRules, server)
	case egressTable:
		delete(i.engressRules, server)
	case aclTable:
		delete(i.aclRules, server)
	}
}

// iptablesManager.SaveRules - saves the rule table by tablename
func (i *iptablesManager) SaveRules(server, tableName string, rules ruletable) {
	i.mux.Lock()
	defer i.mux.Unlock()
	logger.Log(1, "Saving rules to table: ", tableName)
	switch tableName {
	case ingressTable:
		i.ingRules[server] = rules
	case egressTable:
		i.engressRules[server] = rules
	case aclTable:
		i.aclRules[server] = rules
	}
}

// iptablesManager.RemoveRoutingRules removes an iptables rules related to a peer
func (i *iptablesManager) RemoveRoutingRules(server, ruletableName, peerKey string) error {
	rulesTable := i.FetchRuleTable(server, ruletableName)
	defer i.SaveRules(server, ruletableName, rulesTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	if _, ok := rulesTable[peerKey]; !ok {
		return errors.New("peer not found in rule table: " + peerKey)
	}

	// Only remove VNAT rules for egress table (VNAT is egress-specific, not for ingress)
	// Skip VNAT removal for special entries like "allowed-network-rules" or ACL entries
	if ruletableName == egressTable && peerKey != "allowed-network-rules" && !strings.Contains(peerKey, "acl#") {
		// Always try to remove virtual NAT chains and jump rules for this peer
		// This ensures cleanup when switching from virtual to direct NAT mode,
		// even if the rulesTable doesn't track the VNAT rules
		// Try both IPv4 and IPv6 to ensure complete cleanup
		if err := i.removeVirtualNATRules(peerKey, true); err != nil {
			// Log as debug since VNAT rules may not exist (e.g., already removed or never existed)
			slog.Debug("attempted to remove virtual NAT rules (IPv4)", "peer", peerKey, "error", err)
		}
		if err := i.removeVirtualNATRules(peerKey, false); err != nil {
			// Log as debug since VNAT rules may not exist (e.g., already removed or never existed)
			slog.Debug("attempted to remove virtual NAT rules (IPv6)", "peer", peerKey, "error", err)
		}
	}

	if !removeEntry(rulesTable, peerKey, i.deleteACL) {
		return errors.New("some rules could not be deleted for: " + peerKey)
	}
	return nil
}

// iptablesManager.DeleteRoutingRule - removes an iptables rule pair from forwarding and nat chains
func (i *iptablesManager) DeleteRoutingRule(server, ruletableName, srcPeerKey, dstPeerKey string) error {
	rulesTable := i.FetchRuleTable(server, ruletableName)
	defer i.SaveRules(server, ruletableName, rulesTable)
	i.mux.Lock()
	defer i.mux.Unlock()
	if _, ok := rulesTable[srcPeerKey]; !ok {
		return errors.New("peer not found in rule table: " + srcPeerKey)
	}
	iptablesClient := i.ipv4Client
	if !rulesTable[srcPeerKey].isIpv4 {
		iptablesClient = i.ipv6Client
	}
	if rules, ok := rulesTable[srcPeerKey].rulesMap[dstPeerKey]; ok {
		for _, rule := range rules {
			err := iptablesClient.DeleteIfExists(rule.table, rule.chain, rule.rule...)
			if err != nil {
				return fmt.Errorf("iptables: error while removing existing %s rules [%v] for %s: %v",
					rule.table, rule.rule, srcPeerKey, err)
			}
		}
		delete(rulesTable[srcPeerKey].rulesMap, dstPeerKey)
	} else {
		return errors.New("rules not found for: " + dstPeerKey)
	}

	return nil
}

// iptablesManager.FlushAll - removes all the rules added by netmaker and deletes the netmaker chains
func (i *iptablesManager) FlushAll() {
	i.mux.Lock()
	defer i.mux.Unlock()
	// remove jump rules
	logger.Log(0, "flushing netmaker rules...")
	slog.Debug("[pqc] firewall flush: removing jump rules")
	i.removeJumpRules()
	slog.Debug("[pqc] firewall flush: clearing input/forward rules")
	i.clearNetmakerRules(defaultIpTable, iptableINChain)
	i.clearNetmakerRules(defaultIpTable, iptableFWDChain)
	slog.Debug("[pqc] firewall flush: cleaning ACL and netmaker chains")
	i.cleanup(defaultIpTable, aclInputRulesChain)
	i.cleanup(defaultIpTable, aclFwdRulesChain)
	i.cleanup(defaultIpTable, aclOutputRulesChain)
	// after the chains that jump to it
	i.cleanup(defaultIpTable, inetGuardChain)
	i.guardState = ""
	i.cleanup(defaultIpTable, netmakerFilterChain)
	i.cleanup(defaultNatTable, netmakerNatChain)
	slog.Debug("[pqc] firewall flush: done")
}

func iptablesProtoToString(proto iptables.Protocol) string {
	if proto == iptables.ProtocolIPv6 {
		return ipv6
	}
	return ipv4
}

func appendNetmakerCommentToRule(ruleSpec []string) []string {
	ruleSpec = append(ruleSpec, "-m", "comment", "--comment", netmakerSignature)
	return ruleSpec
}

// Virtual NAT implementation for iptables

// checkNETMAPSupport checks if NETMAP target is supported in iptables
// Uses exec to run iptables -t nat -j NETMAP -h and checks the exit code
func (i *iptablesManager) checkNETMAPSupport(ipv4 bool) bool {
	var cmdName string
	if ipv4 {
		cmdName = "iptables"
	} else {
		cmdName = "ip6tables"
	}

	// Try to get help for NETMAP target - if it exists, exit code will be 0 or 2 (help shown)
	// If NETMAP doesn't exist, exit code will be 1 with error message
	cmd := exec.Command(cmdName, "-t", "nat", "-j", "NETMAP", "-h")
	err := cmd.Run()

	if err == nil {
		// Exit code 0 means NETMAP is supported
		return true
	}

	// Check exit code: 2 can mean help was shown (some iptables versions)
	// Exit code 1 usually means the target doesn't exist
	if exitError, ok := err.(*exec.ExitError); ok {
		exitCode := exitError.ExitCode()
		// Exit code 2 can mean help was shown (some iptables versions)
		// Exit code 1 usually means target not found
		return exitCode != 1
	}

	// If we can't determine, assume not supported
	return false
}

// errVNATUnsupported is a failure that retrying cannot resolve.
var errVNATUnsupported = errors.New("virtual NAT is not supported")

// applyVirtualNATRules applies virtual NAT rules for an egress gateway using iptables.
// The rules installed before a failure are returned along with the error.
func (i *iptablesManager) applyVirtualNATRules(egressID string, vnatInfo *virtualNatInfo, egressRangeIface string, wgInterface string) ([]ruleInfo, error) {
	var rules []ruleInfo

	// Per-egress FORWARD ACL (LAN in -> Netmaker out) is added from InsertEgressRoutingRules.
	preroutingChain, postroutingChain := getVNATChainNames(egressID)

	isIPv4 := vnatInfo.virtualRange.IP.To4() != nil
	var client *iptables.IPTables
	if isIPv4 {
		client = i.ipv4Client
	} else {
		client = i.ipv6Client
	}

	// Check NETMAP support
	if !i.checkNETMAPSupport(isIPv4) {
		return nil, fmt.Errorf("%w: the NETMAP target is not available in iptables", errVNATUnsupported)
	}

	// Calculate real range window (same prefix length as virtual range)
	realWindow := getRealRangeWindow(vnatInfo.realRange, vnatInfo.virtualRange)

	// Delete existing chains if they exist (for idempotency)
	i.deleteVNATChains(client, preroutingChain, postroutingChain, isIPv4)

	// Create per-egress NAT chains (filter FORWARD jump is separate; see InsertEgressRoutingRules).
	if err := createChain(client, defaultNatTable, preroutingChain); err != nil {
		return nil, fmt.Errorf("failed to create prerouting chain: %w", err)
	}
	if err := createChain(client, defaultNatTable, postroutingChain); err != nil {
		return nil, fmt.Errorf("failed to create postrouting chain: %w", err)
	}

	if isIPv4 {
		// PREROUTING rule: DNAT using NETMAP from VirtualRange to RealWindow
		preroutingRule := []string{
			"-i", wgInterface,
			"-d", vnatInfo.virtualRange.String(),
			"-j", "NETMAP",
			"--to", realWindow.String(),
		}
		preroutingRule = appendNetmakerCommentToRule(preroutingRule)

		err := client.Append(defaultNatTable, preroutingChain, preroutingRule...)
		if err != nil {
			return nil, fmt.Errorf("failed to add prerouting NETMAP rule: %w", err)
		}
		rules = append(rules, ruleInfo{
			table:  defaultNatTable,
			chain:  preroutingChain,
			rule:   preroutingRule,
			isIpv4: true,
		})

		// POSTROUTING rule: MASQUERADE for traffic from WG to LAN with destination in real range
		postroutingRule := []string{
			"-i", wgInterface,
			"-o", egressRangeIface,
			"-d", vnatInfo.realRange.String(),
			"-j", "MASQUERADE",
		}
		postroutingRule = appendNetmakerCommentToRule(postroutingRule)

		err = client.Append(defaultNatTable, postroutingChain, postroutingRule...)
		if err != nil {
			return rules, fmt.Errorf("failed to add postrouting MASQUERADE rule: %w", err)
		}
		rules = append(rules, ruleInfo{
			table:  defaultNatTable,
			chain:  postroutingChain,
			rule:   postroutingRule,
			isIpv4: true,
		})
	} else {
		// IPv6 implementation (similar structure)
		// TODO: Implement IPv6 support
		logger.Log(1, "IPv6 virtual NAT not yet implemented for iptables")
		return nil, fmt.Errorf("%w for IPv6 yet", errVNATUnsupported)
	}

	// Add jump rules from base chains to per-egress chains
	jumps, err := i.addVNATJumpRules(client, preroutingChain, postroutingChain, isIPv4)
	rules = append(rules, jumps...)
	if err != nil {
		return rules, fmt.Errorf("failed to add vnat jump rules: %w", err)
	}

	logger.Log(0, fmt.Sprintf("Applied virtual NAT rules for egress %s: %s -> %s", egressID, vnatInfo.virtualRange.String(), realWindow.String()))
	return rules, nil
}

// deleteVNATChains deletes virtual NAT chains if they exist
func (i *iptablesManager) deleteVNATChains(client *iptables.IPTables, preroutingChain, postroutingChain string, ipv4 bool) {
	// Flush and delete chains
	client.ClearChain(defaultNatTable, preroutingChain)
	client.DeleteChain(defaultNatTable, preroutingChain)
	client.ClearChain(defaultNatTable, postroutingChain)
	client.DeleteChain(defaultNatTable, postroutingChain)
}

// addVNATJumpRules adds jump rules from base chains to per-egress NAT chains. It
// returns those in place, also when it fails.
func (i *iptablesManager) addVNATJumpRules(client *iptables.IPTables, preroutingChain, postroutingChain string, ipv4 bool) (jumps []ruleInfo, err error) {
	for _, jump := range []struct{ base, target string }{
		{"PREROUTING", preroutingChain},
		{nattablePRTChain, postroutingChain},
	} {
		rule := appendNetmakerCommentToRule([]string{"-j", jump.target})
		if err := client.InsertUnique(defaultNatTable, jump.base, 1, rule...); err != nil {
			return jumps, fmt.Errorf("failed to add %s jump rule: %w", jump.base, err)
		}
		jumps = append(jumps, ruleInfo{isIpv4: ipv4, table: defaultNatTable, chain: jump.base, rule: rule})
	}
	return jumps, nil
}

// removeVirtualNATRules removes virtual NAT rules for an egress gateway
// IMPORTANT: Must remove jump rules BEFORE deleting chains to avoid errors
func (i *iptablesManager) removeVirtualNATRules(egressID string, ipv4 bool) error {
	preroutingChain, postroutingChain := getVNATChainNames(egressID)

	var client *iptables.IPTables
	if ipv4 {
		client = i.ipv4Client
	} else {
		client = i.ipv6Client
	}

	// Step 1: Remove jump rules from base chains FIRST (before deleting target chains)
	// This prevents errors when target chains don't exist
	jumpRulePR := []string{"-j", preroutingChain}
	jumpRulePR = appendNetmakerCommentToRule(jumpRulePR)
	if err := client.DeleteIfExists(defaultNatTable, "PREROUTING", jumpRulePR...); err != nil {
		slog.Debug("failed to delete VNAT prerouting jump rule", "error", err)
	} else {
		logger.Log(0, fmt.Sprintf("removed VNAT prerouting jump rule for %s", egressID))
	}

	jumpRulePO := []string{"-j", postroutingChain}
	jumpRulePO = appendNetmakerCommentToRule(jumpRulePO)
	if err := client.DeleteIfExists(defaultNatTable, nattablePRTChain, jumpRulePO...); err != nil {
		slog.Debug("failed to delete VNAT postrouting jump rule", "error", err)
	} else {
		logger.Log(0, fmt.Sprintf("removed VNAT postrouting jump rule for %s", egressID))
	}

	// Step 2: Now safe to delete per-egress chains (jump rules are already removed)
	i.deleteVNATChains(client, preroutingChain, postroutingChain, ipv4)

	return nil
}
