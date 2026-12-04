package firewall

import (
	"strings"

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
)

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

// RemoveByComment removes every mangle and filter rule with this comment.
func RemoveByComment(client *routeros.Client, comment string) error {
	for _, path := range []string{"/ip/firewall/mangle", "/ip/firewall/filter"} {
		rules, err := client.GetAll(path, "?=comment="+comment)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if _, err := client.Remove(path, "=.id="+r[".id"]); err != nil {
				return err
			}
		}
	}
	return nil
}
