package firewall

import (
	"strings"

	"nasnet-panel/internal/handler/plugin"
	"nasnet-panel/pkg/routeros"
)

// Rules the panel adds to send traffic a chosen way regardless of the split
// lists: one device (route per device, in the wifi package) or the whole home
// network (internet mode, in the route package). Device rules come first, so a
// device's own choice beats the home network's mode.
const (
	// DeviceRoutePrefix starts the comment of a device's rules; the MAC follows.
	DeviceRoutePrefix = "Device-Route "
	// VPNOutList and ForeignOutList are the interface lists of the VPN and Starlink uplinks.
	VPNOutList     = "VPN-WAN"
	ForeignOutList = "Foreign-WAN"
	// IranVPNTable is the routing table of the VPNs ticked for Iranian sites.
	IranVPNTable = "to-Iran-VPN"
	// IranSitesSuffix ends the comment of the rule that, next to a mode or
	// device rule, sends Iranian IPs the way chosen for Iranian sites.
	IranSitesSuffix = " (Iranian sites)"
	// HandAddedVPNList holds the user's own Iranian sites, which always go
	// through the main VPN whatever is ticked for other Iranian sites.
	HandAddedVPNList = "Manual-VPN-Sites"
	manglePath       = "/ip/firewall/mangle"
)

// IranSitesOut are the only ways Iranian IPs may leave: VPN tunnels and the
// V2Ray containers. Never Starlink, so its IP never reaches an Iranian server.
var IranSitesOut = []string{"=out-interface-list=" + VPNOutList, "=out-interface=" + plugin.ContainersBridge}

// IranSitesMark is the table Iranian sites go through: the ticked VPNs, or
// the main VPN when none is ticked.
func IranSitesMark(client *routeros.Client) string {
	routes, err := client.GetAll("/ip/route", "?=routing-table="+IranVPNTable, "?=dst-address=0.0.0.0/0")
	if err == nil {
		for _, r := range routes {
			if r["dynamic"] != "true" && r["blackhole"] != "true" && r["gateway"] != "" {
				return IranVPNTable
			}
		}
	}
	return "to-VPN"
}

// AddRouteRules sends traffic matching match to mark, except its Iranian IPs,
// which a rule just ahead sends the way chosen for Iranian sites, and the
// user's own Iranian sites, which a rule ahead of that keeps on the main VPN.
// All go before the rule with ID before ("" adds them at the end).
func AddRouteRules(client *routeros.Client, comment string, match []string, mark, before string) error {
	rule := func(comment, mark, before string, extra ...string) []string {
		args := append([]string{"=chain=prerouting", "=action=mark-routing", "=new-routing-mark=" + mark,
			"=passthrough=no", "=comment=" + comment}, match...)
		if before != "" {
			args = append(args, "=place-before="+before)
		}
		return append(args, extra...)
	}
	id, err := client.Add(manglePath, rule(comment, mark, before)...)
	if err != nil {
		return err
	}
	iranID, err := client.Add(manglePath, rule(comment+IranSitesSuffix, IranSitesMark(client), id, "=dst-address-list="+DomesticAddressList)...)
	if err != nil {
		return err
	}
	// The user's own Iranian sites come first, so they keep the main VPN.
	_, err = client.Add(manglePath, rule(comment+IranSitesSuffix, "to-VPN", iranID, "=dst-address-list="+HandAddedVPNList)...)
	return err
}

// SetIranSitesMark points every mode and device rule for Iranian IPs at mark.
func SetIranSitesMark(client *routeros.Client, mark string) error {
	rules, err := client.GetAll(manglePath, "?=dst-address-list="+DomesticAddressList)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if strings.HasSuffix(r["comment"], IranSitesSuffix) && r["new-routing-mark"] != mark {
			if _, err := client.Set(manglePath, "=.id="+r[".id"], "=new-routing-mark="+mark); err != nil {
				return err
			}
		}
	}
	return nil
}

// IsDeviceRoute reports whether a rule comment belongs to a device's route.
func IsDeviceRoute(comment string) bool {
	return strings.HasPrefix(comment, DeviceRoutePrefix)
}

// FirstRoutingMark returns the first prerouting routing-mark rule that is not
// a device's, from index from on; "" means none (add at the end).
func FirstRoutingMark(rules []map[string]string, from int) string {
	for _, r := range rules[from:] {
		if r["chain"] == "prerouting" && r["action"] == "mark-routing" && !IsDeviceRoute(r["comment"]) {
			return r[".id"]
		}
	}
	return ""
}

// AllowDomesticOut adds forward accepts, just ahead of the drop of Iranian
// IPs, that let traffic matching match reach Iranian IPs out each of outs
// (such as "=out-interface-list=VPN-WAN"). Everything else stays blocked.
func AllowDomesticOut(client *routeros.Client, comment string, match, outs []string) error {
	drops, err := client.GetAll("/ip/firewall/filter", "?=chain=forward", "?=action=drop", "?=dst-address-list="+DomesticAddressList)
	if err != nil {
		return err
	}
	for _, out := range outs {
		args := append([]string{"=chain=forward", "=action=accept", "=dst-address-list=" + DomesticAddressList, out, "=comment=" + comment}, match...)
		if len(drops) > 0 {
			args = append(args, "=place-before="+drops[0][".id"])
		}
		if _, err := client.Add("/ip/firewall/filter", args...); err != nil {
			return err
		}
	}
	return nil
}

// RemoveByComment removes every mangle and filter rule with this comment,
// with its Iranian sites rule.
func RemoveByComment(client *routeros.Client, comment string) error {
	for _, cm := range []string{comment, comment + IranSitesSuffix} {
		for _, path := range []string{manglePath, "/ip/firewall/filter"} {
			rules, err := client.GetAll(path, "?=comment="+cm)
			if err != nil {
				return err
			}
			for _, r := range rules {
				if _, err := client.Remove(path, "=.id="+r[".id"]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
