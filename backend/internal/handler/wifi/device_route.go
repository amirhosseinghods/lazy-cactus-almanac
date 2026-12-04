package wifi

import (
	"errors"
	"net/http"

	"nasnet-panel/internal/handler/common"
	"nasnet-panel/internal/handler/firewall"
	"nasnet-panel/internal/handler/plugin"
	"nasnet-panel/pkg/routeros"

	"github.com/labstack/echo/v4"
)

// A device on the login bypass list can have its own route, ahead of the
// home network's internet mode: "home" follows the mode, "vpn" sends all its
// traffic (Iranian sites too) through the main VPN, "direct" sends all of it
// straight out Starlink. A mangle rule picks the route by the device's MAC
// address, and filter accepts let its Iranian traffic out that way only.
const (
	routeHome   = "home"
	routeVPN    = "vpn"
	routeDirect = "direct"
	manglePath  = "/ip/firewall/mangle"
)

func deviceRouteComment(mac string) string { return firewall.DeviceRoutePrefix + mac }

// deviceRoutes maps a device rule's comment to its route.
func deviceRoutes(client *routeros.Client) (map[string]string, error) {
	rules, err := client.GetAll(manglePath, "?=chain=prerouting", "?=action=mark-routing")
	if err != nil {
		return nil, err
	}
	routes := map[string]string{}
	for _, r := range rules {
		if !firewall.IsDeviceRoute(r["comment"]) {
			continue
		}
		routes[r["comment"]] = routeVPN
		if r["new-routing-mark"] == "to-Foreign" {
			routes[r["comment"]] = routeDirect
		}
	}
	return routes, nil
}

// setDeviceRoute replaces the device's rules with the ones for route.
func setDeviceRoute(client *routeros.Client, mac, route string) error {
	comment := deviceRouteComment(mac)
	if err := firewall.RemoveByComment(client, comment); err != nil || route == routeHome {
		return err
	}
	mark, outs := "to-VPN", []string{"=out-interface-list=" + firewall.VPNOutList, "=out-interface=" + plugin.ContainersBridge}
	if route == routeDirect {
		mark, outs = "to-Foreign", []string{"=out-interface-list=" + firewall.ForeignOutList}
	}
	if err := firewall.AllowDomesticOut(client, comment, []string{"=src-mac-address=" + mac}, outs); err != nil {
		_ = firewall.RemoveByComment(client, comment)
		return err
	}
	rules, err := client.GetAll(manglePath)
	if err != nil {
		_ = firewall.RemoveByComment(client, comment)
		return err
	}
	args := []string{"=chain=prerouting", "=action=mark-routing", "=new-routing-mark=" + mark, "=passthrough=no",
		"=src-mac-address=" + mac, "=comment=" + comment}
	if before := deviceRoutePlace(rules); before != "" {
		args = append(args, "=place-before="+before)
	}
	if _, err := client.Add(manglePath, args...); err != nil {
		_ = firewall.RemoveByComment(client, comment)
		return err
	}
	return nil
}

// deviceRoutePlace puts device rules ahead of the hotspot rule and every
// routing mark, so a device's own choice wins over the lists and the mode.
func deviceRoutePlace(rules []map[string]string) string {
	for _, r := range rules {
		if r["chain"] == "prerouting" && (r["action"] == "mark-routing" || r["hotspot"] != "") {
			return r[".id"]
		}
	}
	return ""
}

func validRoute(route string) bool {
	return route == routeHome || route == routeVPN || route == routeDirect
}

// HandleSetLoginBypassRoute picks how one device on the list goes out
// @Summary Set Login Bypass Device Route
// @Description home follows the home network's internet mode; vpn sends all of the device's
// @Description traffic through the main VPN; direct sends all of it straight out Starlink.
// @Tags WiFi
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Param id path string true "IP binding ID"
// @Param body body SetLoginBypassRouteRequest true "Route"
// @Accept json
// @Produce json
// @Success 200 {object} common.Response{data=LoginBypassResponse}
// @Failure 400 {object} common.Response
// @Failure 404 {object} common.Response
// @Failure 500 {object} common.Response
// @Router /api/wifi/login-bypass/{id}/route [put].
func HandleSetLoginBypassRoute(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	id := c.Param("id")
	var req SetLoginBypassRouteRequest
	if err := c.Bind(&req); err != nil || !routerOSID.MatchString(id) || !validRoute(req.Route) {
		return common.ErrorResponse(c, http.StatusBadRequest, "route must be home, vpn or direct", errors.New("bad request"))
	}
	found, err := client.GetAll(ipBindingPath, "?=.id="+id, "?=type=bypassed")
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	if len(found) == 0 || found[0]["mac-address"] == "" {
		return common.ErrorResponse(c, http.StatusNotFound, "That device is not on the list", errors.New("not found"))
	}
	if err := setDeviceRoute(client, found[0]["mac-address"], req.Route); err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to change the device's route", err)
	}
	resp, err := loginBypass(client)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	return common.SuccessResponse(c, http.StatusOK, "Device route updated", resp)
}
