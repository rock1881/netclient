package firewall

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.org/x/exp/slog"
	"golang.org/x/sys/unix"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/gravitl/netclient/config"
	"github.com/gravitl/netclient/local"
	"github.com/gravitl/netclient/ncutils"
	"github.com/gravitl/netclient/sshserver"
	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
	"github.com/gravitl/netmaker/schema"
)

type nftablesManager struct {
	conn         *nftables.Conn
	ingRules     serverrulestable
	engressRules serverrulestable
	aclRules     serverrulestable
	guardState   string // see inetGuardState
	mux          sync.Mutex
}

func init() {
	nfJumpRules = append(nfJumpRules, nfFilterJumpRules...)
	nfJumpRules = append(nfJumpRules, nfNatJumpRules...)
}

var (
	filterTable   = &nftables.Table{Name: defaultIpTable, Family: nftables.TableFamilyINet}
	natTable      = &nftables.Table{Name: defaultNatTable, Family: nftables.TableFamilyINet}
	ipFilterTable = &nftables.Table{Name: defaultIpTable, Family: nftables.TableFamilyIPv4}

	nfJumpRules []ruleInfo
	// filter table netmaker jump rules
	nfDropRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", "DROP")),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", "DROP"},
			table: defaultIpTable,
			chain: aclInputRulesChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", targetDrop)),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", targetDrop},
			table: defaultIpTable,
			chain: aclFwdRulesChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictDrop},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", targetDrop)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", targetDrop},
			table: defaultIpTable,
			chain: aclFwdRulesChain,
		},
	}
	nfFilterJumpRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableINChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{

			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableINChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclInputRulesChain,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", aclInputRulesChain)),
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "-j", aclInputRulesChain},
			table: defaultIpTable,
			chain: iptableINChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match input interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Match NOT output interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					// Accept the packet
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclFwdRulesChain,
					},
				},
			},
			rule:  []string{"-i", ncutils.GetInterfaceName(), "!", "-o", ncutils.GetInterfaceName(), "-j", aclFwdRulesChain},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match input interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Match output interface "netmaker"
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},

					// Jump to NETMAKER-ACL-IN chain
					&expr.Verdict{
						Kind:  expr.VerdictJump,
						Chain: aclInputRulesChain,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-o", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
					"-m", "comment", "--comment", netmakerSignature)),
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-o", ncutils.GetInterfaceName(), "-j", aclInputRulesChain,
				"-m", "comment", "--comment", netmakerSignature},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-i", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: iptableFWDChain},
				Exprs: []expr.Any{
					// Match on input interface (-i netmaker)
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME, // Input interface name
						Register: 1,                   // Store in register 1
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,                                     // Equals operation
						Register: 1,                                                // Compare register 1
						Data:     nullTerminatedString(ncutils.GetInterfaceName()), // Interface name "netmaker" (null-terminated string)
					},
					// Match on conntrack state (-m conntrack --ctstate RELATED,ESTABLISHED)
					&expr.Ct{
						Key:      expr.CtKeySTATE,
						Register: 1,
					},
					&expr.Bitwise{
						SourceRegister: 1,                              // Use register 1 from Ct expression
						DestRegister:   1,                              // Output to same register
						Len:            4,                              // State length
						Mask:           []byte{0x06, 0x00, 0x00, 0x00}, // Mask for RELATED (2) and ESTABLISHED (4)
						Xor:            []byte{0x00, 0x00, 0x00, 0x00}, // No XOR
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq, // Check if the bitwise result is not zero
						Register: 1,
						Data:     []byte{0x00, 0x00, 0x00, 0x00},
					},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
					"--comment", netmakerSignature, "-j", "ACCEPT")), // Add comment
			},
			rule: []string{"-o", ncutils.GetInterfaceName(), "-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED", "-m", "comment",
				"--comment", netmakerSignature, "-j", "ACCEPT"},
			table: defaultIpTable,
			chain: iptableFWDChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclOutputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{
						Kind: expr.VerdictAccept,
					},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", targetAccept)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", targetAccept},
			table: defaultIpTable,
			chain: aclOutputRulesChain,
		},
	}
	// nat table nm jump rules
	nfNatJumpRules = []ruleInfo{
		{
			nfRule: &nftables.Rule{
				Table: natTable,
				Chain: &nftables.Chain{Name: nattablePRTChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(ncutils.GetInterfaceName()),
					},
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictJump, Chain: netmakerNatChain},
				},
				UserData: []byte(genRuleKey("-o", ncutils.GetInterfaceName(), "-j", netmakerNatChain)),
			},
			rule:  []string{"-o", ncutils.GetInterfaceName(), "-j", netmakerNatChain},
			table: defaultNatTable,
			chain: nattablePRTChain,
		},
		{
			nfRule: &nftables.Rule{
				Table: natTable,
				Chain: &nftables.Chain{Name: netmakerNatChain},
				Exprs: []expr.Any{
					&expr.Counter{},
					&expr.Verdict{Kind: expr.VerdictReturn},
				},
				UserData: []byte(genRuleKey("-j", "RETURN")),
			},
			rule:  []string{"-j", "RETURN"},
			table: defaultNatTable,
			chain: netmakerNatChain,
		},
	}
)

func (n *nftablesManager) AddDropRules(dropRules []ruleInfo) {

	// Add a rule that matches packets on the 'netmaker' interface and drops them
	for _, dropRule := range dropRules {
		n.conn.AddRule(freshRule(dropRule))
	}
	// Apply the changes
	if err := n.conn.Flush(); err != nil {
		slog.Error("Failed to apply changes: %v", err)
	}
}

// nftables.CreateChains - creates default chains and rules
func (n *nftablesManager) CreateChains() error {
	n.mux.Lock()
	defer n.mux.Unlock()
	n.conn.AddTable(filterTable)
	n.conn.AddTable(natTable)

	if err := n.conn.Flush(); err != nil {
		return err
	}

	//defaultDropPolicy := nftables.ChainPolicyDrop
	defaultAcceptPolicy := new(nftables.ChainPolicy)
	*defaultAcceptPolicy = nftables.ChainPolicyAccept
	defaultForwardPolicy := new(nftables.ChainPolicy)
	*defaultForwardPolicy = nftables.ChainPolicyAccept
	n.conn.AddChain(&nftables.Chain{
		Name:     iptableINChain,
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   defaultAcceptPolicy,
	})
	forwardChain := &nftables.Chain{
		Name:     iptableFWDChain,
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityFilter,
		Policy:   defaultForwardPolicy,
	}
	n.conn.AddChain(forwardChain)

	n.conn.AddChain(&nftables.Chain{
		Name:     "OUTPUT",
		Table:    filterTable,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
	})

	postroutingChain := &nftables.Chain{
		Name:     nattablePRTChain,
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	}
	n.conn.AddChain(postroutingChain)

	n.conn.AddChain(&nftables.Chain{
		Name:     "PREROUTING",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityNATDest,
	})
	n.conn.AddChain(&nftables.Chain{
		Name:     "INPUT",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityNATSource,
	})
	n.conn.AddChain(&nftables.Chain{
		Name:     "OUTPUT",
		Table:    natTable,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
	})

	aclInChain := &nftables.Chain{
		Name:  aclInputRulesChain,
		Table: filterTable,
	}
	n.conn.AddChain(aclInChain)

	aclFwdChain := &nftables.Chain{
		Name:  aclFwdRulesChain,
		Table: filterTable,
	}
	n.conn.AddChain(aclFwdChain)
	n.conn.AddChain(&nftables.Chain{
		Name:  aclOutputRulesChain,
		Table: filterTable,
	})
	natChain := &nftables.Chain{
		Name:  netmakerNatChain,
		Table: natTable,
	}
	n.conn.AddChain(natChain)

	if err := n.conn.Flush(); err != nil {
		return err
	}
	// must exist before any rule can jump to it
	if err := n.programInetGuard(); err != nil {
		return err
	}
	// add jump rules
	n.addJumpRules()
	return nil
}

// nftables.ForwardRule - forward netmaker traffic (not implemented)
func (n *nftablesManager) ForwardRule() error {

	return nil
}

// nftables.CleanRoutingRules cleans existing nftable resources that we created by the agent
func (n *nftablesManager) CleanRoutingRules(server, ruleTableName string) {
	ruleTable := n.FetchRuleTable(server, ruleTableName)
	n.mux.Lock()
	for key := range ruleTable {
		removeEntry(ruleTable, key, n.deleteACL)
	}
	n.mux.Unlock()
	if len(ruleTable) == 0 {
		n.DeleteRuleTable(server, ruleTableName)
		return
	}
	n.SaveRules(server, ruleTableName, ruleTable)
}

// nftables.DeleteRuleTable - deletes all rules from a table
func (n *nftablesManager) DeleteRuleTable(server, ruleTableName string) {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(1, "Deleting rules table: ", server, ruleTableName)
	switch ruleTableName {
	case ingressTable:
		delete(n.ingRules, server)
	case egressTable:
		delete(n.engressRules, server)
	case aclTable:
		delete(n.aclRules, server)
	}
}

// insertEgressForwardAclJumpNft adds inet FORWARD iif <egress> oif <netmaker> jump NETMAKER-ACL-FWD (appended via AddRule).
// dedupe is keyed by egress interface (inet filter matches both IPv4 and IPv6).
// It reports false if the rule could not be added.
func (n *nftablesManager) insertEgressForwardAclJumpNft(egressIface string, dedupe map[string]struct{}, egressGwRoutes *[]ruleInfo) (ok bool) {
	if egressIface == "" {
		return true
	}
	if _, ok := dedupe[egressIface]; ok {
		return true
	}
	dedupe[egressIface] = struct{}{}
	nmIf := ncutils.GetInterfaceName()
	ruleSpec := []string{"-i", egressIface, "-o", nmIf, "-j", aclFwdRulesChain,
		"-m", "comment", "--comment", netmakerSignature}
	ruleKey := genRuleKey(ruleSpec...)
	n.deleteRule(defaultIpTable, iptableFWDChain, ruleKey)
	fwdRule := &nftables.Rule{
		Table:    filterTable,
		Chain:    &nftables.Chain{Name: iptableFWDChain, Table: filterTable},
		UserData: []byte(ruleKey),
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(egressIface),
			},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nmIf),
			},
			&expr.Verdict{
				Kind:  expr.VerdictJump,
				Chain: aclFwdRulesChain,
			},
		},
	}
	n.conn.AddRule(fwdRule)
	ok = true
	if err := n.conn.Flush(); err != nil {
		// Tracked nevertheless, see insertACL.
		logger.Log(1, fmt.Sprintf("failed to add egress FORWARD ACL jump (nft): %v Err: %v", ruleSpec, err.Error()))
		delete(dedupe, egressIface)
		ok = false
	}
	*egressGwRoutes = append(*egressGwRoutes, ruleInfo{
		nfRule: fwdRule,
		table:  defaultIpTable,
		chain:  iptableFWDChain,
		rule:   ruleSpec,
	})
	return ok
}

// nftables.InsertEgressRoutingRules - inserts egress routes for the GW peers
func (n *nftablesManager) InsertEgressRoutingRules(server string, egressInfo models.EgressInfo) error {
	logger.Log(0, fmt.Sprintf("InsertEgressRoutingRules called for egress %s with %d ranges", egressInfo.EgressID, len(egressInfo.EgressGWCfg.RangesWithMetric)))
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	// add jump Rules for egress GW
	var (
		rule           *nftables.Rule
		isIpv4         = isAddrIpv4(egressInfo.EgressGwAddr.String())
		egressGwRoutes = []ruleInfo{}
		complete       = true
	)
	fwdJumpDedupe := make(map[string]struct{})
	replaceEntry(ruleTable, egressInfo.EgressID, rulesCfg{isIpv4: isIpv4, extraInfo: egressInfo.EgressGWCfg}, n.deleteACL)
	for _, egressGwRange := range egressInfo.EgressGWCfg.RangesWithMetric {
		// Check if virtual NAT should be applied first (before checking Nat flag)
		// This ensures VNAT is applied when switching from direct to virtual mode
		vnatInfo, shouldApply := shouldApplyVirtualNat(egressGwRange)
		logger.Log(0, fmt.Sprintf("Checking egress range %s: Nat=%v, Mode=%s, VirtualNetwork=%s, shouldApplyVNAT=%v",
			egressGwRange.Network, egressGwRange.Nat, egressGwRange.Mode, egressGwRange.VirtualNetwork, shouldApply))

		virtualNATApplied := false
		if shouldApply {
			logger.Log(0, fmt.Sprintf("Processing virtual NAT-enabled egress range: %s (virtual: %s)", egressGwRange.Network, egressGwRange.VirtualNetwork))
			if egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network)); err != nil {
				logger.Log(0, "failed to get interface name for virtual NAT: ", egressRangeIface, err.Error())
			} else {
				logger.Log(1, fmt.Sprintf("Virtual NAT is disabled for nftables (no prefix NAT support). Egress %s requested virtual NAT: virtual=%s, real=%s",
					egressInfo.EgressID, vnatInfo.virtualRange.String(), vnatInfo.realRange.String()))
				logger.Log(1, "Virtual NAT not supported for nftables, falling back to regular NAT: virtual NAT is not supported for nftables - use iptables for virtual NAT functionality")
				// Fall through to regular NAT processing
				virtualNATApplied = false
			}
			// If virtual NAT was successfully applied, skip regular NAT processing
			if virtualNATApplied {
				continue
			}
			// Otherwise, fall through to regular NAT processing
			logger.Log(0, fmt.Sprintf("Falling back to regular NAT for egress range %s", egressGwRange.Network))
		}

		// Regular NAT processing (for direct NAT mode, or when virtual NAT failed/not supported)
		if !egressGwRange.Nat {
			// Non-NAT egress: still need LAN -> netmaker ACL in inet FORWARD.
			if egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network)); err != nil {
				logger.Log(0, "failed to get interface name for non-NAT egress: ", egressRangeIface, err.Error())
				complete = false
			} else {
				if !n.insertEgressForwardAclJumpNft(egressRangeIface, fwdJumpDedupe, &egressGwRoutes) {
					complete = false
				}
			}
			continue
		}
		logger.Log(0, fmt.Sprintf("Processing NAT-enabled egress range: %s", egressGwRange.Network))
		source := egressInfo.Network.String()
		if !isAddrIpv4(egressGwRange.Network) {
			source = egressInfo.Network6.String()
		}
		if egressRangeIface, err := egressInterface(config.ToIPNet(egressGwRange.Network)); err != nil {
			logger.Log(0, "failed to get interface name: ", egressRangeIface, err.Error())
			complete = false
		} else {
			logger.Log(0, fmt.Sprintf("Egress range %s uses interface: %s", egressGwRange.Network, egressRangeIface))
			if !n.insertEgressForwardAclJumpNft(egressRangeIface, fwdJumpDedupe, &egressGwRoutes) {
				complete = false
			}
			ruleSpec := []string{"-s", source, "-o", egressRangeIface, "-j", "MASQUERADE"}
			// to avoid duplicate iface route rule,delete if exists
			var exp []expr.Any
			if len(config.GetNodes()) == 1 {
				ruleSpec = []string{"-o", egressRangeIface, "-j", "MASQUERADE"}
				exp = []expr.Any{

					// Match outgoing interface by index
					&expr.Meta{
						Key:      expr.MetaKeyOIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpEq,
						Register: 1,
						Data:     nullTerminatedString(egressRangeIface),
					},
					// Perform masquerade
					&expr.Masq{},
				}
			} else {
				if isAddrIpv4(source) {
					exp = []expr.Any{
						// Match source IP address
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       12, // Source address offset in IP header
							Len:          4,
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            4,
							Mask:           egressInfo.Network.Mask, // /16 mask for 100.64.0.0/16
							Xor:            []byte{0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     egressInfo.Network.IP.To4(), // 100.64.0.0/16
						},
						// Match outgoing interface by index
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Perform masquerade
						&expr.Masq{},
					}
				} else {
					exp = []expr.Any{
						// Match source IPv6 address (2001:db8::/64)
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       8,  // Source address offset in IPv6 header
							Len:          16, // Length of IPv6 address
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            16,
							Mask:           egressInfo.Network6.Mask, // /64 mask
							Xor:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     egressInfo.Network6.IP.To16(), // 2001:db8::/64
						},
						// Match outgoing interface by name
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Perform masquerade
						&expr.Masq{},
					}
				}
			}

			n.deleteRule(defaultNatTable, nattablePRTChain, genRuleKey(ruleSpec...))
			rule = &nftables.Rule{
				Table:    natTable,
				Chain:    &nftables.Chain{Name: nattablePRTChain, Table: natTable},
				UserData: []byte(genRuleKey(ruleSpec...)),
				Exprs:    exp,
			}
			n.conn.InsertRule(rule)
			if err := n.conn.Flush(); err != nil {
				logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", ruleSpec, err.Error()))
				complete = false
			}
			egressGwRoutes = append(egressGwRoutes, ruleInfo{
				nfRule: rule,
				table:  defaultNatTable,
				chain:  nattablePRTChain,
				rule:   ruleSpec,
			})
			// Add additional egress NAT rule for LAN CIDR traffic exiting via VPN interface.
			// Skip when egress is via the default/WAN interface (same as iptables).
			defaultIface := config.Netclient().DefaultInterface
			if egressRangeIface == defaultIface || egressRangeIface == "eth0" {
				logger.Log(0, fmt.Sprintf("skipping destination-specific egress SNAT rule for %s via default interface %s", egressGwRange.Network, egressRangeIface))
			} else {
				lanCIDR := config.ToIPNet(egressGwRange.Network)
				additionalRuleSpec := []string{
					"-s", egressGwRange.Network,
					"-o", ncutils.GetInterfaceName(),
					"-j", "MASQUERADE",
				}
				var additionalExp []expr.Any
				if isAddrIpv4(egressGwRange.Network) {
					additionalExp = []expr.Any{
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       12, // Source address offset in IPv4 header
							Len:          4,
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            4,
							Mask:           lanCIDR.Mask,
							Xor:            []byte{0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     lanCIDR.IP.To4(),
						},
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						&expr.Masq{},
					}
				} else {
					additionalExp = []expr.Any{
						&expr.Payload{
							DestRegister: 1,
							Base:         expr.PayloadBaseNetworkHeader,
							Offset:       8,  // Source address offset in IPv6 header
							Len:          16, // Length of IPv6 address
						},
						&expr.Bitwise{
							SourceRegister: 1,
							DestRegister:   1,
							Len:            16,
							Mask:           lanCIDR.Mask,
							Xor:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     lanCIDR.IP.To16(),
						},
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						&expr.Masq{},
					}
				}
				n.deleteRule(defaultNatTable, nattablePRTChain, genRuleKey(additionalRuleSpec...))
				additionalRule := &nftables.Rule{
					Table:    natTable,
					Chain:    &nftables.Chain{Name: nattablePRTChain, Table: natTable},
					UserData: []byte(genRuleKey(additionalRuleSpec...)),
					Exprs:    additionalExp,
				}
				n.conn.InsertRule(additionalRule)
				if err := n.conn.Flush(); err != nil {
					logger.Log(0, fmt.Sprintf("failed to add additional egress NAT rule: %v, Err: %v ", additionalRuleSpec, err.Error()))
					complete = false
				}
				egressGwRoutes = append(egressGwRoutes, ruleInfo{
					nfRule: additionalRule,
					table:  defaultNatTable,
					chain:  nattablePRTChain,
					rule:   additionalRuleSpec,
				})
			}

			// Add Docker-specific rule if egress interface is a Docker network
			if isDockerInterface(egressRangeIface) {
				logger.Log(0, fmt.Sprintf("Detected Docker interface: %s", egressRangeIface))
				dockerRuleSpec := []string{"-i", ncutils.GetInterfaceName(), "-o", egressRangeIface, "-j", "ACCEPT"}
				// Check if DOCKER-USER chain exists in IPv4 filter table (Docker uses 'ip' family, not 'inet')
				dockerUserChain := &nftables.Chain{
					Name:  "DOCKER-USER",
					Table: ipFilterTable,
				}
				chains, err := n.conn.ListChains()
				dockerChainExists := false
				if err != nil {
					logger.Log(0, fmt.Sprintf("Failed to list chains: %v", err))
					complete = false
				} else {
					for _, ch := range chains {
						if ch.Name == "DOCKER-USER" && ch.Table.Name == ipFilterTable.Name && ch.Table.Family == nftables.TableFamilyIPv4 {
							dockerUserChain = ch
							dockerChainExists = true
							logger.Log(0, "Found DOCKER-USER chain in ip filter table")
							break
						}
					}
					if !dockerChainExists {
						logger.Log(0, "DOCKER-USER chain not found in ip filter table")
					}
				}

				if dockerChainExists {
					// Build nftables expressions for the Docker rule
					// Note: We can't jump to NETMAKER-ACL-IN chain here because it's in the 'inet' family
					// and DOCKER-USER is in the 'ip' family. Instead, we accept the traffic here,
					// and it will be filtered by the FORWARD chain rules in the inet table anyway.
					dockerExp := []expr.Any{
						// Match incoming interface (netmaker interface)
						&expr.Meta{
							Key:      expr.MetaKeyIIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(ncutils.GetInterfaceName()),
						},
						// Match outgoing interface (docker interface)
						&expr.Meta{
							Key:      expr.MetaKeyOIFNAME,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nullTerminatedString(egressRangeIface),
						},
						// Accept the traffic (ACL filtering happens in inet FORWARD chain)
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictAccept,
						},
					}

					// Note: Can't use deleteRule here as it searches in 'inet' family, but DOCKER-USER is in 'ip' family
					// Check if rule already exists
					existingRules, err := n.conn.GetRules(ipFilterTable, dockerUserChain)
					if err == nil {
						for _, rule := range existingRules {
							if string(rule.UserData) == genRuleKey(dockerRuleSpec...) {
								n.conn.DelRule(rule)
								break
							}
						}
					}

					dockerRule := &nftables.Rule{
						Table:    ipFilterTable,
						Chain:    dockerUserChain,
						UserData: []byte(genRuleKey(dockerRuleSpec...)),
						Exprs:    dockerExp,
						Position: 0, // Insert at the beginning, before Docker's RETURN rule
					}
					logger.Log(0, fmt.Sprintf("Inserting Docker rule: %v", dockerRuleSpec))
					n.conn.InsertRule(dockerRule)
					if err := n.conn.Flush(); err != nil {
						logger.Log(0, fmt.Sprintf("ERROR: failed to add Docker rule: %v, Err: %v ", dockerRuleSpec, err.Error()))
						complete = false
					}
					egressGwRoutes = append(egressGwRoutes, ruleInfo{
						nfRule:       dockerRule,
						table:        defaultIpTable,
						chain:        "DOCKER-USER",
						rule:         dockerRuleSpec,
						isDockerRule: true, // Mark as Docker rule so cleanup knows to delete from 'ip' family
					})
				} else {
					logger.Log(0, "Skipping Docker rule - DOCKER-USER chain does not exist")
				}
			}
		}
	}
	finishEntry(ruleTable, egressInfo.EgressID, egressGwRoutes, complete)

	return nil
}

// nftables.FetchRuleTable - fetches the rule table by table name
func (n *nftablesManager) FetchRuleTable(server string, tableName string) ruletable {
	n.mux.Lock()
	defer n.mux.Unlock()
	var rules ruletable
	switch tableName {
	case ingressTable:
		rules = n.ingRules[server]
	case egressTable:
		rules = n.engressRules[server]
	case aclTable:
		rules = n.aclRules[server]
	}
	if rules == nil {
		rules = make(ruletable)
	}
	return rules
}

// nftables.SaveRules - saves the rule table by tablename
func (n *nftablesManager) SaveRules(server, tableName string, rules ruletable) {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(0, "Saving rules to table: ", tableName)
	switch tableName {
	case ingressTable:
		n.ingRules[server] = rules
	case egressTable:
		n.engressRules[server] = rules
	case aclTable:
		n.aclRules[server] = rules
	}
}

// nftables.RemoveRoutingRules removes an nfatbles rules related to a peer
func (n *nftablesManager) RemoveRoutingRules(server, ruletableName, peerKey string) error {
	rulesTable := n.FetchRuleTable(server, ruletableName)
	defer n.SaveRules(server, ruletableName, rulesTable)
	n.mux.Lock()
	defer n.mux.Unlock()

	if _, ok := rulesTable[peerKey]; !ok {
		// Peer not in rulesTable, but we've already attempted VNAT cleanup above
		// Return error but cleanup was attempted
		return errors.New("peer not found in rule table: " + peerKey)
	}

	if !removeEntry(rulesTable, peerKey, n.deleteACL) {
		return errors.New("some rules could not be deleted for: " + peerKey)
	}
	return nil
}

// nftables.DeleteRoutingRule - removes an nftables rule pair from forwarding and nat chains
func (n *nftablesManager) DeleteRoutingRule(server, ruletableName, srcPeerKey, dstPeerKey string) error {
	rulesTable := n.FetchRuleTable(server, ruletableName)
	defer n.SaveRules(server, ruletableName, rulesTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	if _, ok := rulesTable[srcPeerKey]; !ok {
		return errors.New("peer not found in rule table: " + srcPeerKey)
	}
	if rules, ok := rulesTable[srcPeerKey].rulesMap[dstPeerKey]; ok {
		for _, rule := range rules {
			var err error
			if rule.isDockerRule {
				// Docker rules are in 'ip' family table
				err = n.deleteDockerRule(rule.chain, genRuleKey(rule.rule...))
			} else {
				// Regular rules are in 'inet' family table
				err = n.deleteRule(rule.table, rule.chain, genRuleKey(rule.rule...))
			}
			if err != nil {
				return fmt.Errorf("nftables: error while removing existing %s rules [%v] for %s: %v",
					rule.table, rule.rule, srcPeerKey, err)
			}
		}
	} else {
		return errors.New("rules not found for: " + dstPeerKey)
	}
	return nil
}

// nftables.FlushAll - removes all the rules added by netmaker and deletes the netmaker chains
func (n *nftablesManager) FlushAll() {
	n.mux.Lock()
	defer n.mux.Unlock()
	logger.Log(0, "flushing netmaker rules...")
	slog.Debug("[pqc] firewall flush: listing chains")

	// Clean up any Docker USER rules we added (in 'ip' family table)
	chains, err := n.conn.ListChains()
	slog.Debug("[pqc] firewall flush: listed chains", "err", err, "count", len(chains))
	if err == nil {
		for _, ch := range chains {
			if ch.Name == "DOCKER-USER" && ch.Table.Family == nftables.TableFamilyIPv4 {
				rules, err := n.conn.GetRules(ipFilterTable, ch)
				if err == nil {
					for _, rule := range rules {
						ruleKey := string(rule.UserData)
						// Delete rules that match our signature (netmaker interface rules)
						if strings.Contains(ruleKey, ncutils.GetInterfaceName()) && strings.Contains(ruleKey, "ACCEPT") {
							n.conn.DelRule(rule)
							logger.Log(0, fmt.Sprintf("Removed Docker USER rule: %s", ruleKey))
						}
					}
				}
				break
			}
		}
	}

	// Flush our inet tables
	slog.Debug("[pqc] firewall flush: flushing filter table")
	n.conn.FlushTable(filterTable)
	slog.Debug("[pqc] firewall flush: flushing nat table")
	n.conn.FlushTable(natTable)
	for _, ch := range chains {
		// The flush above removed every rule that jumps to it.
		if ch.Name == inetGuardChain && ch.Table.Name == filterTable.Name && ch.Table.Family == filterTable.Family {
			n.conn.DelChain(ch)
		}
	}
	n.guardState = ""
	slog.Debug("[pqc] firewall flush: committing")
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error flushing tables: ", err.Error())
	}
	slog.Debug("[pqc] firewall flush: done")
}

// private functions

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) getTable(tableName string) (*nftables.Table, error) {
	tables, err := n.conn.ListTables()
	if err != nil {
		return nil, err
	}
	for idx := range tables {
		if tables[idx].Name == tableName {
			return tables[idx], nil
		}
	}
	return nil, errors.New("No such table exists: " + tableName)
}

func (n *nftablesManager) getChain(tableName, chainName string) (*nftables.Chain, error) {
	chains, err := n.conn.ListChains()
	if err != nil {
		return nil, err
	}
	for idx := range chains {
		if chains[idx].Name == chainName && chains[idx].Table.Name == tableName {
			return chains[idx], nil
		}
	}
	return nil, fmt.Errorf("chain %s doesnt exists for table %s: ", chainName, tableName)
}

// errRuleNotFound tells an absent rule from a failed lookup.
var errRuleNotFound = errors.New("no such rule exists")

func (n *nftablesManager) getRule(tableName, chainName, ruleKey string) (*nftables.Rule, error) {
	rules, err := n.conn.GetRules(
		&nftables.Table{Name: tableName, Family: nftables.TableFamilyINet},
		&nftables.Chain{Name: chainName})
	if err != nil {
		return nil, err
	}
	for idx := range rules {
		if string(rules[idx].UserData) == ruleKey {
			return rules[idx], nil
		}
	}
	return nil, fmt.Errorf("%w: %s", errRuleNotFound, ruleKey)
}

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) deleteChain(table, chain string) {
	chainObj, err := n.getChain(table, chain)
	if err != nil {
		logger.Log(0, fmt.Sprintf("failed to fetch chain: %s", err.Error()))
		return
	}
	n.conn.DelChain(chainObj)
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, fmt.Sprintf("failed to delete chain: %s", err.Error()))
	}
}

func (n *nftablesManager) deleteRule(tableName, chainName, ruleKey string) error {
	rule, err := n.getRule(tableName, chainName, ruleKey)
	if err != nil {
		return err
	}
	if err := n.conn.DelRule(rule); err != nil {
		return err
	}
	return n.conn.Flush()
}

// deleteDockerRule deletes a rule from the Docker's 'ip' family filter table
func (n *nftablesManager) deleteDockerRule(chainName, ruleKey string) error {
	rules, err := n.conn.GetRules(ipFilterTable, &nftables.Chain{Name: chainName, Table: ipFilterTable})
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if string(rule.UserData) == ruleKey {
			if err := n.conn.DelRule(rule); err != nil {
				return err
			}
			return n.conn.Flush()
		}
	}
	return fmt.Errorf("%w: %s in chain %s", errRuleNotFound, ruleKey, chainName)
}

// freshRule copies a predefined rule. Committing a rule stores its kernel handle
// in it, and adding it again would then replace that (since flushed) handle: the
// batch fails and a restarted firewall is left without any jump or drop rule.
func freshRule(info ruleInfo) *nftables.Rule {
	rule := *info.nfRule.(*nftables.Rule)
	rule.Handle, rule.ID, rule.Position = 0, 0, 0
	return &rule
}

func (n *nftablesManager) addJumpRules() {

	for _, rule := range nfFilterJumpRules {
		nfRule := freshRule(rule)
		if nfRule.Chain.Name == iptableFWDChain {
			n.conn.InsertRule(nfRule)
			continue
		}
		n.conn.AddRule(nfRule)
	}
	for _, rule := range nfNatJumpRules {
		n.conn.AddRule(freshRule(rule))
	}
	// add metrics rule
	server := config.GetServer(config.CurrServer)
	if server != nil {
		portB := portToBytes(uint16(server.MetricsPort))
		rule := &nftables.Rule{
			Table: filterTable,
			Chain: &nftables.Chain{Name: aclInputRulesChain},
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},                                                // Match incoming interface
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nullTerminatedString(ncutils.GetInterfaceName())}, // Match interface name
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, // Match TCP destination port
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portB},                                    // Port in network byte order
				&expr.Verdict{Kind: expr.VerdictAccept},                                                  // Accept packet
			},
		}
		n.conn.InsertRule(rule)
		n.conn.InsertRule(&nftables.Rule{
			Table: filterTable,
			Chain: &nftables.Chain{Name: aclInputRulesChain},
			Exprs: []expr.Any{
				// [ meta load iifname => reg 1 ]
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				// [ cmp eq reg 1 netmaker ]
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     nullTerminatedString(ncutils.GetInterfaceName()),
				},
				// [ meta load l4proto => reg 1 ]  (IPv4 and IPv6)
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				// [ cmp eq reg 1 0x11 ]  (UDP)
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{unix.IPPROTO_UDP},
				},
				// [ payload load 2b @ transport header + 2 => reg 1 ] (dport)
				&expr.Payload{
					DestRegister: 1,
					Base:         expr.PayloadBaseTransportHeader,
					Offset:       2,
					Len:          2,
				},
				// [ cmp eq reg 1 53 ]
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{0x00, 0x35}, // 53 in big-endian
				},
				// [ verdict accept ]
				&expr.Verdict{
					Kind: expr.VerdictAccept,
				},
			},
		})

		// Desktop never runs the embedded SSH server.
		if !local.IsDesktopBuild() {
			sshPortB := portToBytes(uint16(sshserver.DefaultPort))
			n.conn.InsertRule(&nftables.Rule{
				Table: filterTable,
				Chain: &nftables.Chain{Name: aclInputRulesChain},
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},                                                // Match incoming interface
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nullTerminatedString(ncutils.GetInterfaceName())}, // Match interface name
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
					&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, // Match TCP destination port
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: sshPortB},                                 // Port in network (big-endian) byte order
					&expr.Verdict{Kind: expr.VerdictAccept},                                                  // Accept packet
				},
			})
		}
	}
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, fmt.Sprintf("failed to add jump rules, Err: %s", err.Error()))
	}
	n.AddDropRules(nfDropRules)
}

//lint:ignore U1000 might be useful in future
func (n *nftablesManager) removeJumpRules() {
	for _, rule := range nfJumpRules {
		r := rule.nfRule.(*nftables.Rule)
		if err := n.deleteRule(r.Table.Name, r.Chain.Name, string(r.UserData)); err != nil {
			logger.Log(0, fmt.Sprintf("failed to rm rule: %v, Err: %v ", rule.rule, err.Error()))
		}
	}
}

// genRuleKey identifies a rule by its userdata, which the kernel caps at 256
// bytes. Longer keys (long port lists, IPv6 pairs) are hashed.
func genRuleKey(rule ...string) string {
	key := strings.Join(rule, ":")
	if len(key) > 256 {
		return fmt.Sprintf("%s:%x", netmakerSignature, sha256.Sum256([]byte(key)))
	}
	return key
}

// getExprForProto matches the transport protocol, nothing for "". Unlike the IPv6
// next-header field, l4proto also finds it behind extension headers.
func (n *nftablesManager) getExprForProto(proto models.Protocol, isv4 bool) []expr.Any {
	var number byte
	switch proto {
	case schema.TCP:
		number = unix.IPPROTO_TCP
	case schema.UDP:
		number = unix.IPPROTO_UDP
	case schema.ICMP:
		number = unix.IPPROTO_ICMPV6
		if isv4 {
			number = unix.IPPROTO_ICMP
		}
	default:
		return nil
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{number}},
	}
}

func portToBytes(port uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, port)
	return b
}

// getExprForPort builds nftables expressions that match destination ports.
// Multiple ports must use a set lookup (OR); chaining Cmp/Range expressions
// would AND them and never match.
func (n *nftablesManager) getExprForPort(ports []portRange) []expr.Any {
	dport := &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseTransportHeader,
		Offset:       2, // Offset for destination port in TCP/UDP header
		Len:          2, // Port field length
	}
	if len(ports) == 1 {
		switch p := ports[0]; {
		case p == portRange{}:
			return nil
		case p.first == p.last:
			return []expr.Any{dport, &expr.Cmp{Register: 1, Op: expr.CmpOpEq, Data: portToBytes(p.first)}}
		default:
			return []expr.Any{dport, &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: portToBytes(p.first), ToData: portToBytes(p.last)}}
		}
	}
	hasRange := slices.ContainsFunc(ports, func(p portRange) bool { return p.first != p.last })

	set := &nftables.Set{
		Anonymous: true,
		Constant:  true,
		Table:     filterTable,
		KeyType:   nftables.TypeInetService,
	}
	var elements []nftables.SetElement
	if hasRange {
		// Discrete ports are encoded as [p, p+1) so they can share an interval set
		// with explicit ranges (e.g. "80,443,8000-9000").
		set.Interval = true
		// Anonymous interval sets need a leading "gap" marker from 0, matching nft(8).
		elements = append(elements, nftables.SetElement{
			Key:         portToBytes(0),
			IntervalEnd: true,
		})
		for _, s := range ports {
			elements = append(elements, nftables.SetElement{Key: portToBytes(s.first)})
			if s.last < 65535 {
				// Interval sets use a half-open range [start, endExclusive).
				elements = append(elements, nftables.SetElement{
					Key:         portToBytes(s.last + 1),
					IntervalEnd: true,
				})
			}
			// end == 65535: open-ended through the max port value (no IntervalEnd).
		}
	} else {
		for _, s := range ports {
			elements = append(elements, nftables.SetElement{Key: portToBytes(s.first)})
		}
	}

	if err := n.conn.AddSet(set, elements); err != nil {
		slog.Error("failed to add nftables port set for ACL rule", "error", err, "ports", ports)
		// Never-match expressions so a failed set does not open all ports.
		return []expr.Any{
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       2,
				Len:          2,
			},
			&expr.Cmp{Register: 1, Op: expr.CmpOpEq, Data: portToBytes(0)},
			&expr.Cmp{Register: 1, Op: expr.CmpOpEq, Data: portToBytes(65535)},
		}
	}

	return []expr.Any{
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		&expr.Lookup{
			SourceRegister: 1,
			SetName:        set.Name,
			SetID:          set.ID,
		},
	}
}

func (n *nftablesManager) InsertIngressRoutingRules(server string, ingressInfo models.IngressInfo) error {
	ruleTable := n.FetchRuleTable(server, ingressTable)
	defer n.SaveRules(server, ingressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	ingressRules, ok := ruleTable[ingressInfo.IngressID]
	if !ok {
		ingressRules = rulesCfg{
			rulesMap: make(map[string][]ruleInfo),
		}
	}
	ingressGwRoutes := n.deleteACL(ingressRules.rulesMap[staticNodeRules])
	tail := n.aclInTailHandle()
	// without the tail the drops below cannot be placed correctly
	complete := len(ingressGwRoutes) == 0 && (tail != 0 || len(ingressInfo.StaticNodeIps) == 0)
	for _, staticIP := range ingressInfo.StaticNodeIps {
		ip, ok := netip.AddrFromSlice(staticIP)
		if !ok {
			continue
		}
		for _, dst := range []bool{false, true} {
			rule, err := n.insertStaticDrop(ip.Unmap(), dst, tail)
			if err != nil {
				logger.Log(0, fmt.Sprintf("failed to add rule: %v, Err: %v ", rule.rule, err.Error()))
				complete = false
			}
			ingressGwRoutes = append(ingressGwRoutes, rule)
		}
	}
	for _, rule := range ingressInfo.Rules {
		if rule.Allow {
			acl := fwRuleToAcl(rule)
			acl.ID = "ingress:" + ingressInfo.IngressID
			// The server leaves this gateway's own clients out of AclRules, so
			// their access to its published ports is derived here.
			dnat, dnatOK := n.addDNATAclRules(acl)
			rules, rulesOK := n.insertACL(aclInputRulesChain, acl.ID, acl, nil)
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

func (n *nftablesManager) AddAclRules(server string, aclRules map[string]models.AclRule) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	for _, aclRule := range aclRules {
		n.applyAclRule(ruleTable, aclRule)
	}
}

func (n *nftablesManager) UpsertAclRule(server string, aclRule models.AclRule) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	n.applyAclRule(ruleTable, aclRule)
}

// applyAclRule replaces whatever is installed for the policy, so applying the
// same rule again never leaves duplicates. Called with the manager mutex held.
func (n *nftablesManager) applyAclRule(ruleTable ruletable, aclRule models.AclRule) {
	left := n.deleteACL(ruleTable[aclRule.ID].rulesMap[aclRule.ID])
	dnat, dnatOK := n.addDNATAclRules(aclRule)
	rules, rulesOK := n.insertACL(aclInputRulesChain, "acl:"+aclRule.ID, aclRule, nil)
	ruleTable[aclRule.ID] = aclEntry(aclRule, slices.Concat(left, dnat, rules), len(left) == 0 && dnatOK && rulesOK)
}

func (n *nftablesManager) DeleteAclRule(server, aclID string) {
	ruleTable := n.FetchRuleTable(server, aclTable)
	defer n.SaveRules(server, aclTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	removeEntry(ruleTable, aclID, n.deleteACL)
}
func (n *nftablesManager) ChangeACLFwdTarget(target string) {
	nm := ncutils.GetInterfaceName()
	v := &expr.Verdict{Kind: expr.VerdictAccept}
	if target == targetDrop {
		v = &expr.Verdict{Kind: expr.VerdictDrop}
	}

	newRuleIn := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nm),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-i", nm, "-j", target)),
	}
	newRuleOut := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclFwdRulesChain, Table: filterTable},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(nm),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-o", nm, "-j", target)),
	}
	if n.ruleExists(newRuleIn) && n.ruleExists(newRuleOut) {
		return
	}
	slog.Info("setting acl forward chain target to", "target", target)

	other := targetAccept
	if target == targetAccept {
		other = targetDrop
	}
	_ = n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey("-i", nm, "-j", other))
	_ = n.deleteRule(defaultIpTable, aclFwdRulesChain, genRuleKey("-o", nm, "-j", other))

	n.conn.AddRule(newRuleIn)
	n.conn.AddRule(newRuleOut)
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error Changing ACL TArget: %v\n", err.Error())
	}
}

func (n *nftablesManager) AddAclEgressRules(server string, egressInfo models.EgressInfo) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	egressID := egressAclPrefix + egressInfo.EgressID
	removeEntry(ruleTable, egressID, n.deleteACL)
	entry := ruleTable[egressID]
	for _, aclRule := range egressInfo.EgressFwRules {
		n.applyEgressAcl(&entry, egressID, aclRule, egressCIDRs(egressInfo.EgressGWCfg))
	}
	if entry.rulesMap == nil {
		entry.rulesMap = make(map[string][]ruleInfo) // egress without policies
	}
	ruleTable[egressID] = entry
}

// applyEgressAcl is applyAclRule for one policy of an egress ACL entry.
func (n *nftablesManager) applyEgressAcl(entry *rulesCfg, egressID string, aclRule models.AclRule, egressRanges []net.IPNet) {
	left := n.deleteACL(entry.rulesMap[aclRule.ID])
	rules, ok := n.insertACL(aclFwdRulesChain, egressID+":"+aclRule.ID, aclRule, egressRanges)
	setEgressAcl(entry, aclRule, slices.Concat(left, rules), len(left) == 0 && ok)
}

func (n *nftablesManager) UpsertAclEgressRule(server, egressID string, aclRule models.AclRule) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	entry := ruleTable[egressID]
	n.applyEgressAcl(&entry, egressID, aclRule, trackedEgressCIDRs(ruleTable, egressID))
	ruleTable[egressID] = entry
}

func (n *nftablesManager) DeleteAclEgressRule(server, egressID, aclID string) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	entry, ok := ruleTable[egressID]
	if !ok {
		return
	}
	setEgressAcl(&entry, models.AclRule{ID: aclID}, n.deleteACL(entry.rulesMap[aclID]), false)
	ruleTable[egressID] = entry
}
func (n *nftablesManager) DeleteAllAclEgressRules(server, egressID string) {
	ruleTable := n.FetchRuleTable(server, egressTable)
	defer n.SaveRules(server, egressTable, ruleTable)
	n.mux.Lock()
	defer n.mux.Unlock()
	removeEntry(ruleTable, egressID, n.deleteACL)
}

func (n *nftablesManager) ChangeACLInTarget(target string) {
	// check if rule exists with current target
	v := &expr.Verdict{
		Kind: expr.VerdictAccept,
	}
	if target == targetDrop {
		v = &expr.Verdict{
			Kind: expr.VerdictDrop,
		}
	}

	newRule := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclInputRulesChain},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(ncutils.GetInterfaceName()),
			},
			&expr.Counter{},
			v,
		},
		UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", target)),
	}
	if n.ruleExists(newRule) {
		return
	}
	slog.Info("setting acl input chain target to", "target", target)
	// delete old target and insert new rule
	oldVerdict := &expr.Verdict{
		Kind: expr.VerdictAccept,
	}
	oldTarget := targetAccept
	if target == targetAccept {
		oldVerdict = &expr.Verdict{
			Kind: expr.VerdictDrop,
		}
		oldTarget = targetDrop
	}
	oldRule := &nftables.Rule{
		Table: filterTable,
		Chain: &nftables.Chain{Name: aclInputRulesChain},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nullTerminatedString(ncutils.GetInterfaceName()),
			},
			&expr.Counter{},
			oldVerdict,
		},
		UserData: []byte(genRuleKey("-i", ncutils.GetInterfaceName(), "-j", oldTarget)),
	}
	rules, err := n.conn.GetRules(newRule.Table, newRule.Chain)
	if err != nil {
		slog.Error("Error fetching rules: %v", err.Error())
	}
	for _, rI := range rules {
		if rulesEqual(rI, oldRule) {
			logger.Log(0, "DELETING OLD TARGET ", oldTarget)
			err = n.conn.DelRule(rI)
			if err != nil {
				logger.Log(0, "failed to delete old target ", err.Error())
			}
			break
		}
	}

	n.conn.AddRule(newRule)
	// Apply the changes
	if err := n.conn.Flush(); err != nil {
		logger.Log(0, "Error Changing ACL TArget: %v\n", err.Error())
	}
}

func (n *nftablesManager) ruleExists(r *nftables.Rule) bool {
	rules, err := n.conn.GetRules(r.Table, r.Chain)
	if err != nil {
		return false
	}
	for _, rule := range rules {
		if rulesEqual(r, rule) {
			return true
		}
	}
	return false
}

// rulesEqual checks if two rules are equivalent
func rulesEqual(rule1, rule2 *nftables.Rule) bool {
	if len(rule1.Exprs) != len(rule2.Exprs) {
		return false
	}
	if string(rule1.UserData) == string(rule2.UserData) {
		return true
	}

	return false
}

func nullTerminatedString(s string) []byte {
	return []byte(s + "\x00")
}
