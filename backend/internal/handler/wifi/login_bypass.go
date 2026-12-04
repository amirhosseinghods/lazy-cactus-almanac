package wifi

import (
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"

	"nasnet-panel/internal/handler/common"
	"nasnet-panel/pkg/routeros"

	"github.com/labstack/echo/v4"
)

// Devices that cannot open the Wi-Fi login page (a PlayStation, a TV, a
// printer) get a hotspot IP binding of type "bypassed" for their MAC
// address, so they reach the internet without logging in. The comment holds
// the name the user gave the device.
const ipBindingPath = "/ip/hotspot/ip-binding"

// routerOSID matches one RouterOS item ID; a comma list would remove several.
var routerOSID = regexp.MustCompile(`^\*[0-9A-Fa-f]+$`)

// normalizeBypassDevice checks a MAC address and tidies the name: one line,
// at most 60 letters (counted as letters, so Persian names stay valid).
func normalizeBypassDevice(rawMAC, rawName string) (string, string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(rawMAC))
	if err != nil || len(mac) != 6 {
		return "", "", errors.New("bad MAC address")
	}
	name := strings.Join(strings.Fields(rawName), " ")
	if r := []rune(name); len(r) > 60 {
		name = string(r[:60])
	}
	return strings.ToUpper(mac.String()), name, nil
}

// HandleListLoginBypass lists the devices that skip the Wi-Fi login page
// @Summary List Login Bypass Devices
// @Tags WiFi
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Produce json
// @Success 200 {object} common.Response{data=LoginBypassResponse}
// @Failure 500 {object} common.Response
// @Router /api/wifi/login-bypass [get].
func HandleListLoginBypass(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	resp, err := loginBypass(client)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	return common.SuccessResponse(c, http.StatusOK, "Login bypass list retrieved", resp)
}

func loginBypass(client *routeros.Client) (LoginBypassResponse, error) {
	servers, err := client.GetAll("/ip/hotspot")
	if err != nil {
		return LoginBypassResponse{}, err
	}
	bindings, err := client.GetAll(ipBindingPath, "?=type=bypassed")
	if err != nil {
		return LoginBypassResponse{}, err
	}
	routes, err := deviceRoutes(client)
	if err != nil {
		return LoginBypassResponse{}, err
	}
	resp := LoginBypassResponse{Devices: []LoginBypassDevice{}}
	for _, sv := range servers {
		resp.LoginPage = resp.LoginPage || sv["disabled"] != "true"
	}
	for _, b := range bindings {
		if b["dynamic"] == "true" || b["mac-address"] == "" {
			continue
		}
		route := routes[deviceRouteComment(b["mac-address"])]
		if route == "" {
			route = routeHome
		}
		resp.Devices = append(resp.Devices, LoginBypassDevice{ID: b[".id"], MACAddress: b["mac-address"], Name: b["comment"], Route: route})
	}
	return resp, nil
}

// HandleAddLoginBypass lets a device skip the Wi-Fi login page
// @Summary Add Login Bypass Device
// @Description A device already bound by MAC is switched to bypassed and renamed instead of added twice.
// @Tags WiFi
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Param body body AddLoginBypassRequest true "Device"
// @Accept json
// @Produce json
// @Success 200 {object} common.Response{data=LoginBypassResponse}
// @Failure 400 {object} common.Response
// @Failure 500 {object} common.Response
// @Router /api/wifi/login-bypass [post].
func HandleAddLoginBypass(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	var req AddLoginBypassRequest
	if err := c.Bind(&req); err != nil {
		return common.ErrorResponse(c, http.StatusBadRequest, "Invalid request body", err)
	}
	mac, name, err := normalizeBypassDevice(req.MACAddress, req.Name)
	if req.Route == "" {
		req.Route = routeHome
	}
	if err == nil && !validRoute(req.Route) {
		err = errors.New("bad route")
	}
	if err != nil {
		return common.ErrorResponse(c, http.StatusBadRequest, "Enter a MAC address like AA:BB:CC:DD:EE:FF", err)
	}

	existing, err := client.GetAll(ipBindingPath, "?=mac-address="+mac)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	static := ""
	for _, b := range existing {
		if b["dynamic"] != "true" {
			static = b[".id"]
		}
	}
	if static != "" {
		// A blocked or regular binding for this MAC becomes bypassed: the user asked for this device.
		_, err = client.Set(ipBindingPath, "=.id="+static, "=type=bypassed", "=comment="+name)
	} else {
		_, err = client.Add(ipBindingPath, "=mac-address="+mac, "=type=bypassed", "=server=all", "=comment="+name)
	}
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to let the device skip the login page", err)
	}
	if err := setDeviceRoute(client, mac, req.Route); err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to set the device's route", err)
	}
	resp, err := loginBypass(client)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	return common.SuccessResponse(c, http.StatusOK, "Device skips the login page", resp)
}

// HandleRemoveLoginBypass makes a device use the Wi-Fi login page again
// @Summary Remove Login Bypass Device
// @Tags WiFi
// @Security BasicAuth
// @Param X-RouterOS-Host header string true "RouterOS host address"
// @Param id path string true "IP binding ID"
// @Produce json
// @Success 200 {object} common.Response{data=LoginBypassResponse}
// @Failure 400 {object} common.Response
// @Failure 404 {object} common.Response
// @Failure 500 {object} common.Response
// @Router /api/wifi/login-bypass/{id} [delete].
func HandleRemoveLoginBypass(c echo.Context) error {
	client, err := common.GetRouterOSClient(c)
	if err != nil {
		return err
	}
	id := c.Param("id")
	if !routerOSID.MatchString(id) {
		return common.ErrorResponse(c, http.StatusBadRequest, "Invalid device ID", errors.New("bad id"))
	}
	found, err := client.GetAll(ipBindingPath, "?=.id="+id, "?=type=bypassed")
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	if len(found) == 0 {
		return common.ErrorResponse(c, http.StatusNotFound, "That device is not on the list", errors.New("not found"))
	}
	// Its own route goes with it; it follows the home network's mode again.
	if err := setDeviceRoute(client, found[0]["mac-address"], routeHome); err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to clear the device's route", err)
	}
	if _, err := client.Remove(ipBindingPath, "=.id="+id); err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to remove the device", err)
	}
	resp, err := loginBypass(client)
	if err != nil {
		return common.ErrorResponse(c, http.StatusInternalServerError, "Failed to read the login bypass list", err)
	}
	return common.SuccessResponse(c, http.StatusOK, "Device uses the login page again", resp)
}
