package firewall

import (
	"maps"
	"net"
	"slices"
	"testing"

	"github.com/gravitl/netmaker/models"
)

// recordingFirewall keeps the egress rule table like the real backends do and
// records the ACL calls made by the reconciliation code.
type recordingFirewall struct {
	firewallController
	table ruletable
	calls []string
}

func (f *recordingFirewall) FetchRuleTable(string, string) ruletable { return f.table }

func (f *recordingFirewall) InsertEgressRoutingRules(_ string, e models.EgressInfo) error {
	f.calls = append(f.calls, "route+ "+e.EgressID)
	f.table[e.EgressID] = rulesCfg{extraInfo: e.EgressGWCfg}
	return nil
}

func (f *recordingFirewall) RemoveRoutingRules(_, _, key string) error {
	f.calls = append(f.calls, "route- "+key)
	delete(f.table, key)
	return nil
}

func (f *recordingFirewall) AddAclEgressRules(_ string, e models.EgressInfo) {
	f.calls = append(f.calls, "acl+ "+e.EgressID)
	entry := rulesCfg{rulesMap: map[string][]ruleInfo{}, extraInfo: maps.Clone(e.EgressFwRules)}
	for id := range e.EgressFwRules {
		entry.rulesMap[id] = nil
	}
	f.table[egressAclPrefix+e.EgressID] = entry
}

func (f *recordingFirewall) UpsertAclEgressRule(_, key string, r models.AclRule) {
	f.calls = append(f.calls, "rule+ "+key+" "+r.ID)
	f.table[key].rulesMap[r.ID] = nil
	f.table[key].extraInfo.(map[string]models.AclRule)[r.ID] = r
}

func (f *recordingFirewall) DeleteAclEgressRule(_, key, id string) {
	f.calls = append(f.calls, "rule- "+key+" "+id)
	delete(f.table[key].rulesMap, id)
}

func (f *recordingFirewall) DeleteAllAclEgressRules(_, key string) {
	f.calls = append(f.calls, "acl- "+key)
	delete(f.table, key)
}

func mustCIDR(s string) net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return *n
}

func TestSetEgressRoutesReconcilesACLs(t *testing.T) {
	previous := fwCrtl
	t.Cleanup(func() { fwCrtl = previous })
	fw := &recordingFirewall{table: ruletable{}}
	fwCrtl = fw

	desired := func(network string, rules ...models.AclRule) map[string]models.EgressInfo {
		info := models.EgressInfo{EgressID: "gw", EgressFwRules: map[string]models.AclRule{}}
		info.EgressGWCfg.RangesWithMetric = []models.EgressRangeMetric{{Network: network}}
		for _, r := range rules {
			info.EgressFwRules[r.ID] = r
		}
		return map[string]models.EgressInfo{"gw": info}
	}
	rule := func(id, dst6 string) models.AclRule {
		return models.AclRule{ID: id, IP6List: []net.IPNet{mustCIDR("fd64::1/128")}, Dst6: []net.IPNet{mustCIDR(dst6)}}
	}
	steps := []struct {
		name   string
		update map[string]models.EgressInfo
		want   []string
	}{
		{"first delivery", desired("172.31.16.0/24", rule("a", "fd00:1::/64")), []string{"route+ gw", "acl+ gw"}},
		{"identical redelivery leaves rules in place", desired("172.31.16.0/24", rule("a", "fd00:1::/64")), nil},
		{"same number of Dst6 entries, different range", desired("172.31.16.0/24", rule("a", "fd00:2::/64")),
			[]string{"rule- acl#gw a", "rule+ acl#gw a"}},
		{"policy added", desired("172.31.16.0/24", rule("a", "fd00:2::/64"), rule("b", "::/0")), []string{"rule+ acl#gw b"}},
		{"policy removed", desired("172.31.16.0/24", rule("b", "::/0")), []string{"rule- acl#gw a"}},
		{"range change rebuilds derived ACLs", desired("172.31.17.0/24", rule("b", "::/0")),
			[]string{"route- gw", "route+ gw", "acl- acl#gw", "acl+ gw"}},
		{"egress removed", nil, []string{"route- gw", "acl- acl#gw"}},
	}
	for _, step := range steps {
		fw.calls = nil
		if err := SetEgressRoutes("server", step.update); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(fw.calls, step.want) {
			t.Fatalf("%s: got %q, want %q", step.name, fw.calls, step.want)
		}
	}
	if len(fw.table) != 0 {
		t.Fatalf("entries left behind: %v", fw.table)
	}
}
