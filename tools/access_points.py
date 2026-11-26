from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_device_typed, odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"

def _format_radio(r: dict) -> dict:
    return {
        "radio_number":         r.get("radioNumber"),
        "band":                 r.get("band"),
        "status":               r.get("status"),
        "channel":              r.get("channel"),
        "bandwidth":            r.get("bandwidth"),
        "power":                r.get("power"),
        "mode":                 r.get("mode"),
        "client_count":         r.get("clientCount"),
        "channel_quality":      r.get("channelQuality"),
        "channel_utilization":  r.get("channelUtilization"),
        "tx_utilization":       r.get("txUtilization"),
        "rx_utilization":       r.get("rxUtilization"),
        "non_wifi_interference": r.get("nonWifiInterference"),
        "noise_floor":          r.get("noiseFloor"),
        "mac":                  r.get("macAddress"),
    }

def _format_wlan(w: dict) -> dict:
    return {
        "name":           w.get("wlanName"),
        "security":       w.get("security"),
        "security_level": w.get("securityLevel"),
        "band":           w.get("band"),
        "status":         w.get("status"),
        "vlan":           w.get("vlan"),
    }

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_points(
        site_id: str = "",
        site_name: str = "",
        serial_number: str = "",
        device_name: str = "",
        status: str = "",
        model: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of access points from Aruba Central with their latest stats.
        Optional filters:
        - site_id: filter by site ID
        - site_name: filter by site name
        - serial_number: filter by AP serial number
        - device_name: filter by AP name
        - status: ONLINE or OFFLINE
        - model: filter by AP model (e.g. 'AP-635')
        - sort: sort field + direction (e.g. 'deviceName desc')
        - limit: max number of APs (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each AP with model, IP, status, client count, WLAN count,
        CPU/memory utilization and power consumption.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            filters = []
            if site_id:
                filters.append(f"siteId eq '{odata_quote(site_id)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if serial_number:
                filters.append(f"serialNumber eq '{odata_quote(serial_number)}'")
            if device_name:
                filters.append(f"deviceName eq '{odata_quote(device_name)}'")
            if status:
                filters.append(f"status eq '{odata_quote(status)}'")
            if model:
                filters.append(f"model eq '{odata_quote(model)}'")
            if filters:
                params["filter"] = " and ".join(filters)
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/aps", params=params)
            items = data.get("items", [])

            aps = [{
                "name":            a.get("deviceName"),
                "serial":          a.get("serialNumber"),
                "model":           a.get("model"),
                "function":        a.get("deviceFunction"),
                "ip":              a.get("ipv4"),
                "mac":             a.get("macAddress"),
                "status":          a.get("status"),
                "site":            a.get("siteName"),
                "deployment":      a.get("deployment"),
                "firmware":        a.get("firmwareVersion"),
                "client_count":    a.get("clientCount"),
                "wlan_count":      a.get("wlanCount"),
                "cpu_pct":         a.get("cpuUtilization"),
                "memory_pct":      a.get("memoryUtilization"),
                "power_w":         a.get("powerConsumption"),
            } for a in items]

            result = {
                "total": data.get("total", len(aps)),
                "returned": len(aps),
                "access_points": select_fields(aps, fields),
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_details(serial_number: str) -> str:
        """
        Retrieve detailed information about a specific access point.
        Required:
        - serial_number: AP serial number (e.g. 'CNABCD1234')
        Returns MAC, status, model, firmware, uplink, country code,
        band selection, radios, ports and broadcast WLANs.
        Accepts an AP serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/aps/{path_seg(serial)}")

            result = {
                "name":              data.get("deviceName"),
                "serial":            data.get("serialNumber"),
                "mac":               data.get("macAddress"),
                "model":             data.get("model"),
                "status":            data.get("status"),
                "firmware":          data.get("firmwareVersion"),
                "ip":                data.get("ipv4"),
                "public_ip":         data.get("publicIpv4"),
                "default_gateway":   data.get("defaultGateway"),
                "country_code":      data.get("countryCode"),
                "deployment":        data.get("deployment"),
                "band_selection":    data.get("bandSelection"),
                "negotiated_power":  data.get("negotiatedPower"),
                "uplink_in_use":     data.get("currentUplinkInUse"),
                "last_reboot_reason": data.get("lastRebootReason"),
                "notes":             data.get("notes"),
                "radios":            [_format_radio(r) for r in data.get("radios", [])],
                "wlans":             [_format_wlan(w) for w in data.get("wlans", [])],
                "port_count":        len(data.get("ports", [])),
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_radios(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the radios of a specific access point with their RF metrics.
        Required:
        - serial_number: AP serial number (e.g. 'CNABCD1234')
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each radio with band, channel, power, client count,
        channel quality/utilization, noise floor and interference.
        Accepts an AP serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/aps/{path_seg(serial)}/radios")
            radios = [_format_radio(r) for r in data.get("items", [])]
            return to_json({
                "serial": serial,
                "total": data.get("total", len(radios)),
                "returned": len(radios),
                "radios": select_fields(radios, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_wlans(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the WLANs (SSIDs) broadcast by a specific access point.
        Required:
        - serial_number: AP serial number (e.g. 'CNABCD1234')
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each WLAN with security type, security level, band,
        status (ENABLED/DISABLED) and VLAN.
        Accepts an AP serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/aps/{path_seg(serial)}/wlans")
            wlans = [_format_wlan(w) for w in data.get("items", [])]
            return to_json({
                "serial": serial,
                "total": data.get("total", len(wlans)),
                "returned": len(wlans),
                "wlans": select_fields(wlans, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"