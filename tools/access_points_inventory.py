from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import resolve_device_typed, odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_bssids(
        site_id: str = "",
        site_name: str = "",
        serial_number: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of BSSIDs from Aruba Central.
        A BSSID is a radio's broadcast identity for a given WLAN.
        Optional filters:
        - site_id: filter by site ID
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        - site_name: filter by site name
        - serial_number: filter by AP serial number
        - sort: sort field + direction (e.g. 'deviceName desc')
        - limit: max number of BSSIDs (1-1000, default 100)
        Returns each BSSID with its AP, radio number/band, WLAN name and client count.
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
            if filters:
                params["filter"] = " and ".join(filters)
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/bssids", params=params)
            items = data.get("items", [])

            bssids = [{
                "bssid":            b.get("bssid"),
                "ap_name":          b.get("deviceName"),
                "ap_serial":        b.get("serialNumber"),
                "radio_number":     b.get("radioNumber"),
                "radio_mac":        b.get("radioMacAddress"),
                "wlan_name":        b.get("wlanName"),
                "client_count":     b.get("clientCount"),
                "site":             b.get("siteName"),
                "cluster_id":       b.get("clusterId"),
            } for b in items]

            return to_json({
                "total": data.get("total", len(bssids)),
                "returned": len(bssids),
                "bssids": select_fields(bssids, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_swarms(
        site_id: str = "",
        site_name: str = "",
        cluster_name: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of swarms (Instant AP clusters) from Aruba Central.
        A swarm is a cluster of Instant APs managed by a conductor AP.
        Optional filters:
        - site_id: filter by site ID
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        - site_name: filter by site name
        - cluster_name: filter by cluster name
        - sort: sort field + direction (e.g. 'clusterName desc')
        - limit: max number of swarms (1-1000, default 100)
        Returns each swarm with cluster name, conductor AP, IP and firmware version.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            filters = []
            if site_id:
                filters.append(f"siteId eq '{odata_quote(site_id)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if cluster_name:
                filters.append(f"clusterName eq '{odata_quote(cluster_name)}'")
            if filters:
                params["filter"] = " and ".join(filters)
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/swarms", params=params)
            items = data.get("items", [])

            swarms = [{
                "cluster_name":      s.get("clusterName"),
                "cluster_id":        s.get("clusterId"),
                "conductor_name":    s.get("conductorDeviceName"),
                "conductor_serial":  s.get("conductorSerialNumber"),
                "public_ip":         s.get("publicIpAddress"),
                "firmware":          s.get("firmwareVersion"),
                "site":              s.get("siteName"),
            } for s in items]

            return to_json({
                "total": data.get("total", len(swarms)),
                "returned": len(swarms),
                "swarms": select_fields(swarms, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_swarm_details(cluster_id: str) -> str:
        """
        Retrieve detailed information about a specific swarm (Instant AP cluster).
        Required:
        - cluster_id: swarm cluster ID
        Returns cluster name, conductor AP, member count, IP and firmware version.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/swarms/{path_seg(cluster_id)}")
            return to_json({
                "cluster_name":     data.get("clusterName"),
                "cluster_id":       data.get("clusterId"),
                "conductor_name":   data.get("conductorDeviceName"),
                "conductor_serial": data.get("conductorSerialNumber"),
                "members_count":    data.get("membersCount"),
                "public_ip":        data.get("publicIpAddress"),
                "firmware":         data.get("firmwareVersion"),
                "site_id":          data.get("siteId"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_ports(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the ethernet ports of a specific access point.
        Required:
        - serial_number: AP serial number (e.g. 'CNABCD1234')
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each port with name, status, speed, duplex, connector type,
        VLAN mode (Access/Trunk), native/access VLAN and allowed VLANs.
        Accepts an AP serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/aps/{path_seg(serial)}/ports")
            ports = [{
                "name":          p.get("name"),
                "port_index":    p.get("portIndex"),
                "status":        p.get("status"),
                "speed":         p.get("speed"),
                "duplex":        p.get("duplex"),
                "connector":     p.get("connector"),
                "vlan_mode":     p.get("vlanMode"),
                "native_vlan":   p.get("nativeVlan"),
                "access_vlan":   p.get("accessVlan"),
                "allowed_vlan":  p.get("allowedVlan"),
                "mac":           p.get("macAddress"),
            } for p in data.get("items", [])]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(ports)),
                "returned": len(ports),
                "ports": select_fields(ports, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_access_point_tunnels(
        serial_number: str,
        site_id: str = "",
        status: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve the tunnels of a specific access point.
        Required:
        - serial_number: AP serial number (e.g. 'CNABCD1234')
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Optional:
        - site_id: filter by site ID
        - status: filter by tunnel status (e.g. 'Up')
        - limit: max number of tunnels (1-1000, default 100)
        Returns each tunnel with name, status, encapsulation type,
        source and destination. May be empty if the AP has no tunnels.
        Accepts an AP serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "ACCESS_POINT")
            if err:
                return f"Error: {err}"
            params = {"limit": clamp_limit(limit, maximum=1000)}
            if site_id:
                params["site-id"] = site_id
            if status:
                params["filter"] = f"status eq '{odata_quote(status)}'"

            data = await auth.get(
                f"{MON_API_BASE}/aps/{path_seg(serial)}/tunnels",
                params=params
            )
            items = data.get("items", [])

            if not items:
                return to_json({
                    "serial": serial_number,
                    "total": 0,
                    "tunnels": [],
                    "note": "No tunnels configured on this access point.",
                })

            tunnels = [{
                "name":              t.get("tunnelName"),
                "status":            t.get("status"),
                "encapsulation":     t.get("encapsulationType"),
                "source_ip":         t.get("sourceIpAddress"),
                "destination_name":  t.get("destinationName"),
                "destination_ip":    t.get("destinationIpAddress"),
                "uptime_ms":         t.get("uptimeInMillis"),
            } for t in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(tunnels)),
                "returned": len(tunnels),
                "tunnels": select_fields(tunnels, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"