package firewall

import (
	"reflect"

	"github.com/gravitl/netmaker/logger"
	"github.com/gravitl/netmaker/models"
)

// ApplyDesktopACLDefaults enforces default-deny inbound (and forward) on the
// mesh iface for Desktop builds. Server ACL / egress / ingress rules are not
// applied on the device — policy is enforced server-side. Outbound stays open.
func ApplyDesktopACLDefaults() {
	fwMutex.Lock()
	defer fwMutex.Unlock()
	if fwCrtl == nil {
		return
	}
	fwCrtl.ChangeACLInTarget(targetDrop)
	fwCrtl.ChangeACLFwdTarget(targetDrop)
	logger.Log(0, "desktop ACL: default deny inbound/forward (server FW rules skipped)")
}

// aclRuleChanged reports whether an installed rule differs from the desired one.
func aclRuleChanged(installed, desired models.AclRule) bool {
	return !reflect.DeepEqual(installed, desired)
}

func ProcessAclRules(server string, fwUpdate *models.FwUpdate) {
	fwMutex.Lock()
	defer fwMutex.Unlock()
	if fwCrtl == nil {
		return
	}
	refreshInetGuard()
	if fwUpdate.AllowAll {
		fwCrtl.ChangeACLInTarget(targetAccept)
		fwCrtl.ChangeACLFwdTarget(targetAccept)
	} else {
		fwCrtl.ChangeACLInTarget(targetDrop)
		fwCrtl.ChangeACLFwdTarget(targetDrop)
	}

	aclRules := fwUpdate.AclRules
	ruleTable := fwCrtl.FetchRuleTable(server, aclTable)
	if len(ruleTable) == 0 && len(aclRules) > 0 {
		fwCrtl.AddAclRules(server, aclRules)
		return
	}
	// add new acl rules
	for _, aclRule := range aclRules {
		if _, ok := ruleTable[aclRule.ID]; !ok {
			fwCrtl.UpsertAclRule(server, aclRule)
		} else {
			// check if there is a update
			ruleCfg := ruleTable[aclRule.ID]
			var localAclRule models.AclRule
			if ruleCfg.extraInfo != nil {
				localAclRule = ruleCfg.extraInfo.(models.AclRule)
			}
			if aclRuleChanged(localAclRule, aclRule) {
				fwCrtl.DeleteAclRule(server, aclRule.ID)
				fwCrtl.UpsertAclRule(server, aclRule)
			}
		}
	}
	// check if any rules needs to be deleted
	for aclID := range ruleTable {
		if _, ok := aclRules[aclID]; !ok {
			fwCrtl.DeleteAclRule(server, aclID)
		}
	}
}
