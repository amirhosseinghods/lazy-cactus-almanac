package route

import (
	"testing"

	"nasnet-panel/internal/handler/firewall"
	"nasnet-panel/pkg/routeros"
)

func TestInternetModePlace(t *testing.T) {
	rules := []map[string]string{
		{".id": "*1", "chain": "prerouting", "action": "mark-routing", "comment": firewall.DeviceRoutePrefix + "C8:4A:A0:05:2B:A1"},
		{".id": "*2", "chain": "prerouting", "action": "accept"},
		{".id": "*3", "chain": "prerouting", "action": "mark-routing", "comment": vpnSitesRuleComment},
		{".id": "*4", "chain": "prerouting", "action": "mark-routing", "comment": foreignSitesRuleComment},
	}
	cases := []struct {
		name  string
		rules []map[string]string
		mode  string
		want  string
	}{
		{"vpn goes after the VPN sites rule", rules, modeVPN, "*4"},
		{"direct goes ahead of every list, behind devices", rules, modeDirect, "*3"},
		{"vpn without a VPN sites rule", append(rules[:2:2], rules[3]), modeVPN, "*4"},
		{"vpn with the VPN sites rule last", rules[:3], modeVPN, ""},
		{"vpn ahead of a Starlink list that comes first", []map[string]string{rules[0], rules[3], rules[2]}, modeVPN, "*4"},
	}
	for _, c := range cases {
		if got := internetModePlace(c.rules, c.mode); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSitesRulePlace(t *testing.T) {
	mark := func(id, comment string) routeros.MangleRule {
		return routeros.MangleRule{ID: id, Chain: "prerouting", Action: "mark-routing", Comment: comment}
	}
	device := mark("*0", firewall.DeviceRoutePrefix+"C8:4A:A0:05:2B:A1")
	rules := []routeros.MangleRule{
		device,
		{ID: "*1", Chain: "prerouting", Action: "accept"},
		mark("*2", vpnSitesRuleComment),
		mark("*3", allViaVPNComment),
		mark("*4", "Split-DOM"),
	}
	if got, _ := sitesRulePlace(rules, siteRoutes[0]); got != "*4" {
		t.Fatalf("Starlink rule with all-via-VPN on: got %q, want *4", got)
	}
	if got, _ := sitesRulePlace(rules[:3], siteRoutes[0]); got != "*2" {
		t.Fatalf("Starlink rule normally, behind devices: got %q, want *2", got)
	}
	if _, exists := sitesRulePlace(rules, siteRoutes[1]); !exists {
		t.Fatal("VPN sites rule exists but was not found")
	}
	direct := []routeros.MangleRule{device, mark("*5", allDirectComment), mark("*4", "Split-DOM")}
	if got, _ := sitesRulePlace(direct, siteRoutes[1]); got != "*4" {
		t.Fatalf("VPN sites rule with all-direct on: got %q, want *4", got)
	}
}

func TestIsBlackhole(t *testing.T) {
	stale := map[string]string{"gateway": "", "comment": iranVPNRouteComment + "old-l2tp-client"}
	if isBlackhole(stale) {
		t.Fatal("a deleted client's route must not count as the blackhole, or it is never cleaned up")
	}
	if !isBlackhole(map[string]string{"comment": iranVPNBlackholeComment}) || !isBlackhole(map[string]string{"blackhole": "true"}) {
		t.Fatal("the blackhole route was not recognised")
	}
}
