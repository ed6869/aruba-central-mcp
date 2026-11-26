from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_device_serial
from tools.utils import normalize_mac

MON_API_BASE = "/network-monitoring/v1"

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_site_topology(site_id: str) -> str:
        """
        Retrieve the Layer 2 topology of a site from Aruba Central:
        devices, links between them, and isolated device count.
        Required:
        - site_id: site scope ID (use get_site_scope_id to resolve from a site name)
        Returns the list of devices (with health, type, status), the links
        between them (source/destination ports, speed, health), and the
        number of isolated devices.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/topology/{path_seg(site_id)}")

            devices = [{
                "name":            d.get("name"),
                "serial":          d.get("serial"),
                "type":            d.get("type"),
                "function":        d.get("deviceFunction"),
                "model":           d.get("model"),
                "ip":              d.get("ipv4"),
                "mac":             d.get("mac"),
                "status":          d.get("status"),
                "health":          d.get("health"),
                "health_reason":   d.get("healthReason"),
                "deployment":      d.get("deployment"),
                "internet":        d.get("internet"),
            } for d in data.get("devices", [])]

            links = [{
                "from":            l.get("from"),
                "to":              l.get("to"),
                "from_ports":      [p.get("name") for p in l.get("fromPortList", [])],
                "to_ports":        [p.get("name") for p in l.get("toPortList", [])],
                "speed_bps":       l.get("speed"),
                "edge_type":       l.get("edgeType"),
                "stp_state":       l.get("stpState"),
                "health":          l.get("health"),
            } for l in data.get("links", [])]

            result = {
                "site_id":                site_id,
                "device_count":           len(devices),
                "link_count":             len(links),
                "isolated_devices_count": data.get("isolatedDevicesCount"),
                "isolated_health":        data.get("isolatedHealth"),
                "devices":                devices,
                "links":                  links,
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_neighbours(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the LLDP/CDP neighbours of a device from Aruba Central.
        Shows which devices are physically connected to each local port.
        Required:
        - serial_number: device serial number (e.g. 'SG03KW500G') or device name.
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
          For a stack, use the conductor's own serial, not the stack ID.
        Returns each neighbour with its name, type (Switch, Gateway, AP,
        Client, Unmanaged), the local port and the remote port.
        """
        try:
            serial, err = await resolve_device_serial(auth, serial_number)
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/neighbours/{path_seg(serial)}")

            neighbours = [{
                "name":        n.get("name"),
                "serial":      n.get("serial"),
                "type":        n.get("type"),
                "local_port":  n.get("localPort"),
                "remote_port": n.get("toPort"),
                "health":      n.get("health"),
                "site":        n.get("siteName"),
            } for n in data.get("neighbours", [])]

            result = {
                "serial":          serial,
                "neighbour_count": len(neighbours),
                "returned": len(neighbours),
                "neighbours": select_fields(neighbours, fields),
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_isolated_devices(site_id: str, fields: str = "") -> str:
        """
        Retrieve the isolated devices of a site from Aruba Central — devices
        that are not connected to the rest of the topology (no detected link).
        Required:
        - site_id: site scope ID (use get_site_scope_id to resolve from a site name)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns the list of isolated devices, useful to spot cabling or
        discovery issues.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/isolated-devices/{path_seg(site_id)}")

            devices = [{
                "name":          d.get("name"),
                "serial":        d.get("serial"),
                "type":          d.get("type"),
                "function":      d.get("deviceFunction"),
                "model":         d.get("model"),
                "ip":            d.get("ipv4"),
                "mac":           d.get("mac"),
                "status":        d.get("status"),
                "health":        d.get("health"),
            } for d in data.get("devices", data.get("isolatedDevices", []))]

            result = {
                "site_id":     site_id,
                "total":       len(devices),
                "returned": len(devices),
                "devices": select_fields(devices, fields),
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_unmanaged_device(mac: str, site_id: str) -> str:
        """
        Retrieve details about an unmanaged device seen in a site's topology
        (a neighbour not managed by Central, e.g. a third-party or legacy device).
        Required:
        - mac: MAC address of the unmanaged device (any format: aa:bb:cc:dd:ee:ff,
          aabbccddeeff, aa-bb-cc-dd-ee-ff, or the 'tpd_<mac>' serial returned by
          get_device_neighbours for an Unmanaged neighbour).
        - site_id: site scope ID where the device is seen (use get_site_scope_id).
        Returns the device name, vendor, type, status, serial, description and
        its supported/enabled capabilities.
        """
        try:
            norm_mac = normalize_mac(mac)
            data = await auth.get(
                f"{MON_API_BASE}/unmanaged-device/{path_seg(norm_mac)}",
                params={"site-id": site_id.strip()},
            )
            return to_json({
                "mac":            data.get("mac"),
                "name":           data.get("name"),
                "serial":         data.get("serial"),
                "type":           data.get("type"),
                "status":         data.get("status"),
                "vendor":         data.get("vendor"),
                "description":    data.get("description"),
                "supported_capability": data.get("supportedCapability"),
                "enabled_capability":   data.get("enabledCapability"),
            })
        except Exception as e:
            return f"Error: {str(e)}"