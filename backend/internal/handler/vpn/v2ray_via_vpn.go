package vpn

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"nasnet-panel/pkg/routeros"
)

// A V2Ray client can be chained behind the main VPN (to-VPN): its container
// reaches its proxy server through the VPN, and the panel downloads its
// subscription through the VPN too, so neither the proxy nor the subscription
// server ever sees the Starlink IP. With the VPN down, to-VPN's blackhole
// drops the traffic; nothing falls back to Starlink.
const (
	panelViaVPNList    = "Nasnet-Panel-via-VPN"
	panelViaVPNComment = "Nasnet-Panel via VPN"
	// The base config's rule that sends the panel's own traffic out Starlink.
	panelForeignComment = "Nasnet-Panel outbound via foreign"
	domesticList        = "DOMAddList"
	vpnOutList          = "VPN-WAN"
	panelViaVPNHold     = "00:15:00"
)

// IsChainedV2Ray reports a V2Ray client chained behind the main VPN; it must
// never become the main VPN's gateway, or its own traffic would loop into it.
func IsChainedV2Ray(client *routeros.Client, name string) bool {
	if !isV2RayClientName(name) {
		return false
	}
	meta, err := readV2RayMeta(client, name)
	return err == nil && meta.ViaVPN
}

// v2rayOutboundMark is the table a V2Ray container's own traffic goes through.
func v2rayOutboundMark(viaVPN bool) string {
	if viaVPN {
		return "to-VPN"
	}
	return "to-Foreign"
}

// allowV2RayIranOut lets a chained container reach an Iranian proxy server
// out the VPN; the firewall otherwise drops Iranian IPs off the domestic link.
func allowV2RayIranOut(client *routeros.Client, name, ip string) error {
	return addIranAccept(client, v2rayRoutingComment(name), "=src-address="+ip)
}

// addIranAccept lets traffic matching src reach Iranian IPs out the VPN only,
// just ahead of the drop of Iranian IPs.
func addIranAccept(client *routeros.Client, comment, src string) error {
	args := []string{"=chain=forward", "=action=accept", src, "=dst-address-list=" + domesticList,
		"=out-interface-list=" + vpnOutList, "=comment=" + comment}
	drops, err := client.GetAll("/ip/firewall/filter", "?=chain=forward", "?=action=drop", "?=dst-address-list="+domesticList)
	if err != nil {
		return err
	}
	if len(drops) > 0 {
		args = append(args, "=place-before="+drops[0][".id"])
	}
	_, err = client.Add("/ip/firewall/filter", args...)
	return err
}

// removeV2RayRules removes a client's mangle and filter rules. Addresses held
// for its subscription expire on their own.
func removeV2RayRules(client *routeros.Client, name string) error {
	for _, path := range []string{"/ip/firewall/mangle", "/ip/firewall/filter"} {
		rules, err := client.GetAll(path, "?=comment="+v2rayRoutingComment(name))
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

// viaVPNHTTPClient returns an HTTP client whose connections leave through the
// main VPN: before each dial it puts the server's IPv4 addresses on a list
// that a mangle rule, ahead of the panel's Starlink rule, sends to to-VPN.
// Only IPv4 is dialed, since the rule does not cover IPv6.
func viaVPNHTTPClient(client *routeros.Client) (*http.Client, error) {
	if err := ensurePanelViaVPNRule(client); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if err := holdForVPN(client, ip.String()); err != nil {
				return nil, err
			}
		}
		var last error = errors.New("no IPv4 address for " + host)
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	return &http.Client{Transport: tr}, nil
}

// holdForVPN puts ip on the panel's via-VPN list for a while, or renews it,
// so it cannot expire in the middle of a download.
func holdForVPN(client *routeros.Client, ip string) error {
	found, err := client.GetAll("/ip/firewall/address-list", "?=list="+panelViaVPNList, "?=address="+ip)
	if err != nil {
		return err
	}
	if len(found) > 0 {
		_, err = client.Set("/ip/firewall/address-list", "=.id="+found[0][".id"], "=timeout="+panelViaVPNHold)
		return err
	}
	_, err = client.Add("/ip/firewall/address-list", "=list="+panelViaVPNList, "=address="+ip,
		"=timeout="+panelViaVPNHold, "=comment="+panelViaVPNComment)
	return err
}

// ensurePanelViaVPNRule adds, once, the rules that send the panel's traffic to
// listed IPs through the VPN: a mangle rule ahead of every routing mark (so no
// list can send it out Starlink) and a forward accept for a subscription
// server in Iran. It fails when the panel's own rule is missing rather than
// guess the panel's address.
func ensurePanelViaVPNRule(client *routeros.Client) error {
	panel, err := client.GetAll("/ip/firewall/mangle", "?=comment="+panelForeignComment)
	if err != nil {
		return err
	}
	if len(panel) == 0 || panel[0]["src-address"] == "" {
		return errors.New("the panel's own routing rule is missing, so its address is unknown")
	}
	src := "=src-address=" + panel[0]["src-address"]
	existing, err := client.GetAll("/ip/firewall/mangle", "?=comment="+panelViaVPNComment)
	if err != nil {
		return err
	}
	if len(existing) == 0 {
		args := []string{"=chain=prerouting", "=action=mark-routing", "=new-routing-mark=to-VPN", "=passthrough=no",
			src, "=dst-address-list=" + panelViaVPNList, "=comment=" + panelViaVPNComment}
		if before, err := firstRoutingMark(client); err != nil {
			return err
		} else if before != "" {
			args = append(args, "=place-before="+before)
		}
		if _, err := client.Add("/ip/firewall/mangle", args...); err != nil {
			return err
		}
	}
	accepts, err := client.GetAll("/ip/firewall/filter", "?=comment="+panelViaVPNComment)
	if err != nil || len(accepts) > 0 {
		return err
	}
	return addIranAccept(client, panelViaVPNComment, src)
}

// firstRoutingMark is the first prerouting routing mark, device rules aside,
// so a rule placed before it beats every list.
func firstRoutingMark(client *routeros.Client) (string, error) {
	rules, err := client.GetAll("/ip/firewall/mangle", "?=chain=prerouting", "?=action=mark-routing")
	if err != nil {
		return "", err
	}
	for _, r := range rules {
		if !strings.HasPrefix(r["comment"], "Device-Route ") {
			return r[".id"], nil
		}
	}
	return "", nil
}
