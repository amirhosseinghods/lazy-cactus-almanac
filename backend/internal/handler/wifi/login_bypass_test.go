package wifi

import (
	"strings"
	"testing"
)

func TestNormalizeBypassDevice(t *testing.T) {
	mac, name, err := normalizeBypassDevice(" c8-4a-a0-05-2b-a1 ", "  پلی   استیشن \n")
	if err != nil || mac != "C8:4A:A0:05:2B:A1" || name != "پلی استیشن" {
		t.Fatalf("got %q %q %v", mac, name, err)
	}
	if _, _, err := normalizeBypassDevice("not-a-mac", ""); err == nil {
		t.Fatal("bad MAC accepted")
	}
	if _, _, err := normalizeBypassDevice("00:00:00:00:fe:80:00:00", ""); err == nil {
		t.Fatal("8-byte MAC accepted")
	}
	_, long, _ := normalizeBypassDevice("02:00:00:00:00:01", strings.Repeat("د", 70))
	if n := len([]rune(long)); n != 60 {
		t.Fatalf("name cut to %d letters, want 60", n)
	}
	if !routerOSID.MatchString("*1A") || routerOSID.MatchString("*1,*2") {
		t.Fatal("ID check wrong")
	}
}

func TestDeviceRoutePlace(t *testing.T) {
	rules := []map[string]string{
		{".id": "*1", "chain": "prerouting", "action": "accept", "dst-address-list": "LOCAL-IP"},
		{".id": "*2", "chain": "prerouting", "action": "accept", "hotspot": "from-client,!auth"},
		{".id": "*3", "chain": "prerouting", "action": "mark-routing"},
	}
	if got := deviceRoutePlace(rules); got != "*2" {
		t.Fatalf("ahead of the hotspot rule: got %q, want *2", got)
	}
	if got := deviceRoutePlace([]map[string]string{rules[0], rules[2]}); got != "*3" {
		t.Fatalf("no hotspot rule: got %q, want *3", got)
	}
	if !validRoute("direct") || validRoute("") || validRoute("starlink") {
		t.Fatal("validRoute accepts only home, vpn and direct")
	}
}
