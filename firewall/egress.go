package firewall

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gravitl/netmaker/models"
	"golang.org/x/exp/slog"
)

// egressAclPrefix marks the ACL entries that share the egress rule table with the
// routing entries, which are keyed by the bare egress ID.
const egressAclPrefix = "acl#"

// staleRules keys the rules of a routing entry's previous configuration that could
// not be deleted.
const staleRules = "stale"

func processEgressFwRules(server string, egressUpdate map[string]models.EgressInfo) {
	ruleTable := fwCrtl.FetchRuleTable(server, egressTable)
	for _, egressInfoI := range egressUpdate {
		aclRules := egressInfoI.EgressFwRules
		egressAclID := egressAclPrefix + egressInfoI.EgressID
		egressRules, ok := ruleTable[egressAclID]
		if !ok {
			fwCrtl.AddAclEgressRules(server, egressInfoI)
			continue
		}
		ruleCfg := ruleTable[egressAclID]
		// check if there is a update
		localAclRules := make(map[string]models.AclRule)
		if ruleCfg.extraInfo != nil {
			localAclRules = ruleCfg.extraInfo.(map[string]models.AclRule)
		}
		// add new acl rules
		for _, aclRule := range aclRules {
			if _, ok := ruleTable[egressAclID].rulesMap[aclRule.ID]; !ok {
				fwCrtl.UpsertAclEgressRule(server, egressAclID, aclRule)
			} else {
				localAclRule := localAclRules[aclRule.ID]
				if aclRuleChanged(localAclRule, aclRule) {
					fwCrtl.DeleteAclEgressRule(server, egressAclID, aclRule.ID)
					fwCrtl.UpsertAclEgressRule(server, egressAclID, aclRule)
				}
			}
		}
		// check if any rules needs to be deleted
		for aclID := range egressRules.rulesMap {
			if _, ok := aclRules[aclID]; !ok {
				fwCrtl.DeleteAclEgressRule(server, egressAclID, aclID)
			}
		}
	}
	ruleTable = fwCrtl.FetchRuleTable(server, egressTable)
	for egressID := range ruleTable {
		id, ok := strings.CutPrefix(egressID, egressAclPrefix)
		if !ok {
			continue
		}
		if _, ok := egressUpdate[id]; !ok {
			fwCrtl.DeleteAllAclEgressRules(server, egressID)
		}
	}

}

// SetEgressRoutes - sets the egress route for the gateway
func SetEgressRoutes(server string, egressUpdate map[string]models.EgressInfo) error {
	fwMutex.Lock()
	defer fwMutex.Unlock()
	if fwCrtl == nil {
		return errors.New("firewall is not initialized yet")
	}
	refreshInetGuard()
	ruleTable := fwCrtl.FetchRuleTable(server, egressTable)
	for egressNodeID := range ruleTable {
		if strings.HasPrefix(egressNodeID, egressAclPrefix) {
			continue // ACL entry, reconciled by processEgressFwRules
		}
		if _, ok := egressUpdate[egressNodeID]; !ok {
			// egress GW is deleted, flush out all rules
			slog.Info("removing egress routes for deleted node", "node", egressNodeID)
			fwCrtl.RemoveRoutingRules(server, egressTable, egressNodeID)
		}
	}
	for egressNodeID, egressInfo := range egressUpdate {
		if existingRules, ok := ruleTable[egressNodeID]; !ok {
			// set up rules for the GW on first time creation
			slog.Info("setting egress routes", "node", egressNodeID)
			fwCrtl.InsertEgressRoutingRules(server, egressInfo)
			continue
		} else {
			// absent when only rules that could not be deleted are left
			egressGatewayReq, known := existingRules.extraInfo.(models.EgressGatewayRequest)
			rangesEqual := known && isEgressRangeEqual(egressGatewayReq.RangesWithMetric, egressInfo.EgressGWCfg.RangesWithMetric)
			slog.Info("checking egress range equality", "node", egressNodeID, "rangesEqual", rangesEqual)
			if !rangesEqual {
				slog.Info("egress ranges changed, removing old rules and inserting new ones", "node", egressNodeID)
				// Log the differences for debugging
				for i, oldRange := range egressGatewayReq.RangesWithMetric {
					if i < len(egressInfo.EgressGWCfg.RangesWithMetric) {
						newRange := egressInfo.EgressGWCfg.RangesWithMetric[i]
						slog.Info("range comparison", "index", i,
							"old_network", oldRange.Network, "old_nat", oldRange.Nat, "old_mode", oldRange.Mode, "old_virtualNetwork", oldRange.VirtualNetwork,
							"new_network", newRange.Network, "new_nat", newRange.Nat, "new_mode", newRange.Mode, "new_virtualNetwork", newRange.VirtualNetwork)
					}
				}
				// egress GW is deleted, flush out all rules
				fwCrtl.RemoveRoutingRules(server, egressTable, egressNodeID)
				fwCrtl.InsertEgressRoutingRules(server, egressInfo)
				// "all resources" ACLs are derived from the ranges; rebuild them
				fwCrtl.DeleteAllAclEgressRules(server, egressAclPrefix+egressNodeID)
			} else if existingRules.incomplete {
				// The ACLs depend on the ranges only and stay in place.
				slog.Info("retrying incomplete egress routes", "node", egressNodeID)
				fwCrtl.RemoveRoutingRules(server, egressTable, egressNodeID)
				fwCrtl.InsertEgressRoutingRules(server, egressInfo)
			} else {
				slog.Debug("egress ranges unchanged, skipping update", "node", egressNodeID)
			}
		}
	}
	processEgressFwRules(server, egressUpdate)
	return nil
}

// DeleteEgressGwRoutes - deletes egress routes for the gateway
func DeleteEgressGwRoutes(server string) {
	if fwCrtl == nil {
		return
	}
	fwCrtl.CleanRoutingRules(server, egressTable)
}

func key(e models.EgressRangeMetric) string {
	// Include VirtualNetwork and Mode in the key to detect changes when switching between
	// direct NAT, virtual NAT with different networks, or different virtual networks
	virtualNetwork := e.VirtualNetwork
	if virtualNetwork == "" {
		virtualNetwork = "direct"
	}
	return fmt.Sprintf("%s|%t|%s|%s", e.Network, e.Nat, e.Mode, virtualNetwork)
}

func isEgressRangeEqual(a, b []models.EgressRangeMetric) bool {
	if len(a) != len(b) {
		return false
	}

	counts := make(map[string]int)
	for _, e := range a {
		counts[key(e)]++
	}
	for _, e := range b {
		k := key(e)
		if counts[k] == 0 {
			return false
		}
		counts[k]--
	}
	return true
}
