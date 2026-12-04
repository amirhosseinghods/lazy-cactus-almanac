package route

import (
	"errors"
	"net/http"
	"sync"

	"nasnet-panel/internal/handler/common"
	"nasnet-panel/internal/handler/firewall"
	"nasnet-panel/internal/handler/plugin"
	"nasnet-panel/pkg/routeros"

	"github.com/labstack/echo/v4"
)

// The internet mode says how the home (Split) network goes out:
//   - split: the normal lists. Foreign sites through the VPN, Iranian sites
//     blocked except those on the hand-added list, which go through a VPN.
//   - vpn: every site, Iranian and foreign, through the main VPN (to-VPN).
//     One mangle rule, just after the hand-added Iranian sites rule so those
//     keep their chosen VPNs. Iranian IPs may leave only out VPN interfaces,
//     so with the VPN down nothing leaks out Starlink: to-VPN's blackhole holds it.
//   - direct: every site, Iranian and foreign, straight out Starlink (to-Foreign)
//     with its real IP, ahead of every list.
//
// Devices with their own route (wifi package) sit ahead of all of these.
const (
	modeSplit        = "split"
	modeVPN          = "vpn"
	modeDirect       = "direct"
	allViaVPNComment = "All-Traffic-via-VPN"
	allDirectComment = "All-Traffic-Direct"
	splitLANList     = "Split-LAN"
	manglePath       = "/ip/firewall/mangle"
)

var modeMu sync.Mutex

// HandleGetInternetMode reports how the home network goes out
// @Summary Get Internet Mode
// @Tags Route
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Produce json
// @Success 200 {object} common.Response{data=InternetModeResponse}
// @Failure 500 {object} common.Response
// @Router /api/route/internet-mode [get].
func HandleGetInternetMode(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	mode, err := internetMode(client)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the firewall", err)
	}
	return common.SuccessResponse(c, http.StatusOK, "Internet mode retrieved", InternetModeResponse{Mode: mode})
}

func internetMode(client *routeros.Client) (string, error) {
	for _, m := range [][2]string{{modeVPN, allViaVPNComment}, {modeDirect, allDirectComment}} {
		rules, err := client.GetAll(manglePath, "?=comment="+m[1])
		if err != nil {
			return "", err
		}
		if len(rules) > 0 {
			return m[0], nil
		}
	}
	return modeSplit, nil
}

// HandleSetInternetMode sets how the home network goes out
// @Summary Set Internet Mode
// @Description split: the normal lists (Iranian sites blocked except the hand-added ones).
// @Description vpn: every site, Iranian and foreign, through the main VPN; blocked while it is down.
// @Description direct: every site, Iranian and foreign, straight out Starlink with its real IP.
// @Tags Route
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Param body body SetInternetModeRequest true "Mode"
// @Accept json
// @Produce json
// @Success 200 {object} common.Response{data=InternetModeResponse}
// @Failure 400 {object} common.Response
// @Failure 500 {object} common.Response
// @Router /api/route/internet-mode [put].
func HandleSetInternetMode(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	var req SetInternetModeRequest
	if err := c.Bind(&req); err != nil || (req.Mode != modeSplit && req.Mode != modeVPN && req.Mode != modeDirect) {
		return common.ErrorResponse(c, http.StatusBadRequest, "mode must be split, vpn or direct", errors.New("bad mode"))
	}
	// One change at a time, so two tabs never leave both modes' rules behind.
	modeMu.Lock()
	defer modeMu.Unlock()
	// Clear both first: the modes never run together, and setting one twice never duplicates rules.
	if err := clearInternetMode(client); err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to clear the old rules", err)
	}
	if req.Mode != modeSplit {
		if err := addInternetMode(client, req.Mode); err != nil {
			_ = clearInternetMode(client)
			return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to change the internet mode", err)
		}
	}
	return common.SuccessResponse(c, http.StatusOK, "Internet mode updated", InternetModeResponse{Mode: req.Mode})
}

func clearInternetMode(client *routeros.Client) error {
	if err := firewall.RemoveByComment(client, allViaVPNComment); err != nil {
		return err
	}
	if err := firewall.RemoveByComment(client, allDirectComment); err != nil {
		return err
	}
	return setIranDNS(client, "Domestic")
}

// iranDNSComment marks the setup's forwarder that sends .ir names to the
// domestic DNS. Without the domestic link that server is unreachable, so in
// the vpn and direct modes .ir names are asked the same way as the traffic goes.
const iranDNSComment = "Forward .ir TLD queries via domestic DNS"

func setIranDNS(client *routeros.Client, forwarder string) error {
	entries, err := client.GetAll("/ip/dns/static", "?=comment="+iranDNSComment)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e["forward-to"] == forwarder {
			continue
		}
		if _, err := client.Set("/ip/dns/static", "=.id="+e[".id"], "=forward-to="+forwarder); err != nil {
			return err
		}
	}
	return nil
}

func addInternetMode(client *routeros.Client, mode string) error {
	comment, mark, dns := allViaVPNComment, "to-VPN", "VPN"
	outs := []string{"=out-interface-list=" + firewall.VPNOutList, "=out-interface=" + plugin.ContainersBridge}
	if mode == modeDirect {
		comment, mark, dns = allDirectComment, "to-Foreign", "Foreign"
		outs = []string{"=out-interface-list=" + firewall.ForeignOutList}
	}
	if err := setIranDNS(client, dns); err != nil {
		return err
	}
	// Filter accepts first, so the mangle rule never sends Iranian sites at a drop.
	if err := firewall.AllowDomesticOut(client, comment, []string{"=src-address-list=" + splitLANList}, outs); err != nil {
		return err
	}
	rules, err := client.GetAll(manglePath)
	if err != nil {
		return err
	}
	args := []string{"=chain=prerouting", "=action=mark-routing", "=new-routing-mark=" + mark, "=passthrough=no",
		"=src-address-list=" + splitLANList, "=comment=" + comment}
	if before := internetModePlace(rules, mode); before != "" {
		args = append(args, "=place-before="+before)
	}
	_, err = client.Add(manglePath, args...)
	return err
}

// internetModePlace picks the rule to insert before. "vpn" goes right after
// the hand-added Iranian sites rule; "direct" ahead of every list. Device
// rules always stay in front.
func internetModePlace(rules []map[string]string, mode string) string {
	if mode == modeVPN {
		for i, r := range rules {
			if r["comment"] == foreignSitesRuleComment {
				return r[".id"] // the Starlink list must not beat "all through the VPN"
			}
			if r["comment"] == vpnSitesRuleComment {
				return firewall.FirstRoutingMark(rules, i+1)
			}
		}
	}
	return firewall.FirstRoutingMark(rules, 0)
}
