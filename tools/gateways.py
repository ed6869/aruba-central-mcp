import urllib.parse
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json

from mcp.server.fastmcp import FastMCP
from auth import CentralAuth
from tools.utils import resolve_device_typed, odata_quote, clamp_limit

MON_API_BASE = "/network-monitoring/v1"


def _q(value: str) -> str:
    """URL-encode a path segment (cluster names, serials)."""
    return urllib.parse.quote(value.strip(), safe="")


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateways(
        site_id: str = "",
        site_name: str = "",
        model: str = "",
        status: str = "",
        cluster_name: str = "",
        clustered: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of gateways from Aruba Central.
        Optional filters:
        - site_id: filter by site ID
        - site_name: filter by site name
        - model: filter by model (e.g. 'A7210', 'A9004')
        - status: ONLINE or OFFLINE (case-insensitive)
        - cluster_name: filter by exact cluster name
        - clustered: 'yes' returns only gateways that belong to a cluster,
          'no' returns only standalone gateways (derived from the cluster
          field, since the API 'mode' field is not populated)
        - sort: sort field + direction (e.g. 'deviceName desc')
        - limit: max number of gateways (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        Returns each gateway with model, IP, status, firmware, role,
        cluster, in_cluster flag, CPU/memory utilization and site.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            filters = []
            if site_id:
                filters.append(f"siteId eq '{odata_quote(site_id)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if model:
                filters.append(f"model eq '{odata_quote(model)}'")
            if status:
                # API stores capitalized values (Online/Offline); normalize
                # the user input so the case-sensitive filter matches.
                filters.append(f"status eq '{odata_quote(status.strip().capitalize())}'")
            if cluster_name:
                filters.append(f"clusterName eq '{odata_quote(cluster_name)}'")
            if filters:
                params["filter"] = " and ".join(filters)
            if sort:
                params["sort"] = sort

            data = await auth.get(f"{MON_API_BASE}/gateways", params=params)
            items = data.get("items", [])

            gateways = [{
                "name":         g.get("deviceName"),
                "serial":       g.get("serialNumber"),
                "model":        g.get("model"),
                "ip":           g.get("ipAddress"),
                "mac":          g.get("macAddress"),
                "status":       g.get("status"),
                "role":         g.get("role"),
                "mode":         g.get("mode"),
                "cluster":      g.get("clusterName"),
                "in_cluster":   bool(g.get("clusterName")),
                "device_function": g.get("deviceFunction"),
                "site":         g.get("siteName"),
                "site_id":      g.get("siteId"),
                "firmware":     g.get("firmwareVersion"),
                "cpu_util":     g.get("cpuUtilization"),
                "memory_util":  g.get("memoryUtilization"),
                "uptime_ms":    g.get("uptimeInMillis"),
                "reboot_reason": g.get("rebootReason"),
            } for g in items]

            # Derived cluster-membership filter (API 'mode' field is null).
            want = clustered.strip().lower()
            if want in ("yes", "true", "1"):
                gateways = [g for g in gateways if g["in_cluster"]]
            elif want in ("no", "false", "0"):
                gateways = [g for g in gateways if not g["in_cluster"]]

            return to_json({
                "total": len(gateways) if want in (
                    "yes", "true", "1", "no", "false", "0"
                ) else data.get("total", len(gateways)),
                "returned": len(gateways),
                "gateways": select_fields(gateways, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_details(serial_number: str) -> str:
        """
        Retrieve detailed information about a specific gateway.
        Required:
        - serial_number: gateway serial number
        Returns model, status, role, mode, cluster, firmware, IP,
        CPU/memory utilization, uptime and last reboot reason.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}")
            return to_json({
                "name":          data.get("deviceName"),
                "serial":        data.get("serialNumber"),
                "model":         data.get("model"),
                "status":        data.get("status"),
                "role":          data.get("role"),
                "mode":          data.get("mode"),
                "cluster":       data.get("clusterName"),
                "device_function": data.get("deviceFunction"),
                "ip":            data.get("ipAddress"),
                "mac":           data.get("macAddress"),
                "mac_range":     data.get("macRange"),
                "firmware":      data.get("firmwareVersion"),
                "cpu_util":      data.get("cpuUtilization"),
                "memory_util":   data.get("memoryUtilization"),
                "uptime_ms":     data.get("uptimeInMillis"),
                "reboot_reason": data.get("rebootReason"),
                "site":          data.get("siteName"),
                "site_id":       data.get("siteId"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_ports(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the physical ports of a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each port with admin/oper state, health, speed, duplex,
        VLAN, throughput, usage and error counters (CRC, collisions,
        runts, giants).
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/ports")
            items = data.get("items", [])

            ports = [{
                "name":           p.get("name"),
                "port_number":    p.get("portNumber"),
                "admin_state":    p.get("adminState"),
                "oper_state":     p.get("operState"),
                "health":         p.get("health"),
                "health_reasons": p.get("healthReasons", []),
                "port_type":      p.get("portType"),
                "connector_type": p.get("connectorType"),
                "speed":          p.get("speed"),
                "duplex":         p.get("duplex"),
                "mtu":            p.get("mtu"),
                "vlan":           p.get("vlan"),
                "mac":            p.get("macAddress"),
                "throughput":     p.get("throughput"),
                "usage":          p.get("usage"),
                "total_packets":  p.get("totalPackets"),
                "broadcast_packets": p.get("broadcastPackets"),
                "multicast_packets": p.get("multicastPackets"),
                "crc_errors":     p.get("crcErrors"),
                "collisions":     p.get("collisions"),
                "runts":          p.get("runts"),
                "giants":         p.get("giants"),
            } for p in items]

            return to_json({
                "serial": serial_number,
                "count": data.get("count", len(ports)),
                "returned": len(ports),
                "ports": select_fields(ports, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_uplinks(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the WAN uplinks of a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each uplink with its link tag, status, WAN status,
        private/public IP, VLAN, backup flag, throughput and usage.
        Use the link_tag with get_gateway_uplink_probes for probe details.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/uplinks")
            items = data.get("items", [])

            uplinks = [{
                "link_tag":       u.get("linkTag"),
                "status":         u.get("status"),
                "link_status":    u.get("linkStatus"),
                "wan_status":     u.get("wanStatus"),
                "type":           u.get("type"),
                "vlan_id":        u.get("vlanId"),
                "private_ip":     u.get("privateIpAddress"),
                "public_ip":      u.get("publicIpAddress"),
                "is_backup":      u.get("isBackupUplink"),
                "throughput":     u.get("throughput"),
                "usage":          u.get("usage"),
            } for u in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(uplinks)),
                "returned": len(uplinks),
                "uplinks": select_fields(uplinks, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_uplink_probes(serial_number: str, link_tag: str) -> str:
        """
        Retrieve the WAN probe target NAMES configured on a gateway uplink.
        Required:
        - serial_number: gateway serial number
        - link_tag: uplink link tag (from get_gateway_uplinks, e.g. 'sense_inet')
        Returns only the names of the health-check probes attached to that uplink
        (e.g. 'Health Check'). The underlying monitoring API does NOT expose
        per-probe quality metrics (latency, loss, jitter), so those are not
        available here.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(
                f"{MON_API_BASE}/gateways/{_q(serial)}/uplinks/{_q(link_tag)}/probes"
            )
            return to_json({
                "serial": serial_number,
                "link_tag": link_tag,
                "probes": data.get("items", []),
                "note": ("This API returns only probe target names; per-probe "
                         "latency/loss/jitter metrics are not exposed."),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_vlans(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the VLANs of a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each VLAN with id, name, type, admin/oper status,
        interfaces, IPv4 address and subnet mask.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/vlans")
            items = data.get("items", [])

            vlans = [{
                "vlan_id":       v.get("vlanId"),
                "name":          v.get("name"),
                "vlan_type":     v.get("vlanType"),
                "type":          v.get("type"),
                "admin_status":  v.get("adminStatus"),
                "status":        v.get("status"),
                "interfaces":    v.get("interfaces"),
                "ipv4":          v.get("ipv4"),
                "ipv4_subnet":   v.get("ipv4Subnet"),
                "ipv4_mask":     v.get("ipv4MaskAddr"),
            } for v in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(vlans)),
                "returned": len(vlans),
                "vlans": select_fields(vlans, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_tunnels(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the tunnels terminating on a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each tunnel with name, type, encapsulation, status,
        health, source/destination IP, uplink, VLAN, throughput, usage
        and last down reason.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/tunnels")
            items = data.get("items", [])

            tunnels = [{
                "tunnel_name":    t.get("tunnelName"),
                "type":           t.get("type"),
                "tunnel_type":    t.get("tunnelType"),
                "encapsulation":  t.get("encapsulation"),
                "mode":           t.get("mode"),
                "peer_type":      t.get("peerType"),
                "status":         t.get("status"),
                "health":         t.get("health"),
                "health_reasons": t.get("healthReasons", []),
                "gateway":        t.get("gateway"),
                "source_ip":      t.get("sourceIpAddress"),
                "destination_ip": t.get("destinationIpAddress"),
                "uplink_name":    t.get("uplinkName"),
                "vlan_id":        t.get("vlanId"),
                "mtu":            t.get("mtu"),
                "encryption":     t.get("encryption"),
                "authentication": t.get("authentication"),
                "nat_enabled":    t.get("natEnabled"),
                "throughput":     t.get("throughput"),
                "usage":          t.get("usage"),
                "dropped_packets": t.get("droppedPackets"),
                "uptime":         t.get("uptime"),
                "last_connected": t.get("lastConnected"),
                "last_down_reason": t.get("lastDownReason"),
            } for t in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(tunnels)),
                "returned": len(tunnels),
                "tunnels": select_fields(tunnels, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_dhcp_pools(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the DHCP pools served by a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each pool with name, VLAN, subnet, size, current leases,
        utilization, available addresses and lease duration.
        Note: a pool's current_leases counter and the per-client list from
        get_gateway_dhcp_clients are independent upstream aggregations and may
        diverge (different snapshots/windows); they are not expected to reconcile
        exactly.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/dhcp-pools")
            items = data.get("items", [])

            pools = [{
                "pool_name":      p.get("poolName"),
                "vlan_id":        p.get("vlanId"),
                "vlan_name":      p.get("vlanName"),
                "subnet":         p.get("subnet"),
                "pool_size":      p.get("poolSize"),
                "current_leases": p.get("currentLeases"),
                "utilization":    p.get("utilization"),
                "available_addresses": p.get("availableAddresses"),
                "lease_duration": p.get("leaseDuration"),
            } for p in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(pools)),
                "returned": len(pools),
                "dhcp_pools": select_fields(pools, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_gateway_dhcp_clients(serial_number: str, fields: str = "") -> str:
        """
        Retrieve the DHCP clients (active leases) served by a gateway.
        Required:
        - serial_number: gateway serial number
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each client with MAC, IP, host name, pool, device type,
        reservation flag, start/expiration time and remaining lease time.
        Note: this per-client snapshot and the current_leases counters from
        get_gateway_dhcp_pools are independent upstream aggregations and may
        diverge; they are not expected to reconcile exactly.
        Accepts a gateway serial number or device name.
        """
        try:
            serial, err = await resolve_device_typed(auth, serial_number, "GATEWAY")
            if err:
                return f"Error: {err}"
            data = await auth.get(f"{MON_API_BASE}/gateways/{_q(serial)}/dhcp-clients")
            items = data.get("items", [])

            clients = [{
                "mac":            c.get("macAddress"),
                "ip":             c.get("ipAddress"),
                "host_name":      c.get("hostName"),
                "pool_name":      c.get("poolName"),
                "device_type":    c.get("clientDeviceType"),
                "reservation":    c.get("reservation"),
                "infra_type":     c.get("infraType"),
                "client_serial":  c.get("clientSerial"),
                "client_site_id": c.get("clientSiteId"),
                "start_time":     c.get("startTime"),
                "expiration_time": c.get("expirationTime"),
                "remaining_time": c.get("remainingTime"),
            } for c in items]

            return to_json({
                "serial": serial_number,
                "total": data.get("total", len(clients)),
                "returned": len(clients),
                "dhcp_clients": select_fields(clients, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_cluster_members(cluster_name: str, fields: str = "") -> str:
        """
        Retrieve the gateway members of a cluster.
        Required:
        - cluster_name: cluster name (from the 'cluster' field of get_gateways)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each member with role (Leader/Member), status, model,
        firmware, IP and site.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/clusters/{_q(cluster_name)}/members")
            items = data.get("items", [])

            members = [{
                "name":          m.get("deviceName"),
                "serial":        m.get("serialNumber"),
                "role":          m.get("role"),
                "status":        m.get("status"),
                "model":         m.get("model"),
                "firmware":      m.get("firmwareVersion"),
                "ipv4":          m.get("ipv4"),
                "mac":           m.get("macAddress"),
                "site":          m.get("siteName"),
                "site_id":       m.get("siteId"),
                "last_seen_at":  m.get("lastSeenAt"),
            } for m in items]

            return to_json({
                "cluster": cluster_name,
                "total": data.get("total", len(members)),
                "returned": len(members),
                "members": select_fields(members, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_cluster_vlan_mismatch(cluster_name: str) -> str:
        """
        Retrieve the VLAN consistency status across a cluster.
        Required:
        - cluster_name: cluster name
        Returns the number of gateways with consistent (good) and
        mismatched (poor) VLAN configuration.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/clusters/{_q(cluster_name)}/vlan-mismatch")
            return to_json({
                "cluster": cluster_name,
                "good": data.get("good"),
                "poor": data.get("poor"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_cluster_tunnels(cluster_name: str, fields: str = "") -> str:
        """
        Retrieve the tunnels of a cluster, with a derived health summary.
        Required:
        - cluster_name: cluster name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns each tunnel with health, status, gateway, role,
        encapsulation, source/destination, mode and uptime, plus a
        summary of tunnel health (total / up / down / good / poor).
        Note: the dedicated 'tunnels-health' and 'status-summary' routes
        do not exist in the API; this summary is derived from the tunnel
        list.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/clusters/{_q(cluster_name)}/tunnels")
            items = data.get("items", [])

            tunnels = [{
                "tunnel_name":    t.get("tunnelName"),
                "status":         t.get("status"),
                "health":         t.get("health"),
                "health_reasons": t.get("healthReasons", []),
                "encapsulation":  t.get("encapsulation"),
                "mode":           t.get("mode"),
                "gateway":        t.get("gateway"),
                "gateway_role":   t.get("gatewayRole"),
                "source_ip":      t.get("sourceIpAddress"),
                "destination_ip": t.get("destinationIpAddress"),
                "destination_name": t.get("destinationName"),
                "destination_serial": t.get("destinationSerial"),
                "uptime":         t.get("uptime"),
            } for t in items]

            summary = {
                "total": len(tunnels),
                "up":    sum(1 for t in tunnels if (t["status"] or "").lower() == "up"),
                "down":  sum(1 for t in tunnels if (t["status"] or "").lower() == "down"),
                "good":  sum(1 for t in tunnels if (t["health"] or "").lower() == "good"),
                "poor":  sum(1 for t in tunnels if (t["health"] or "").lower() == "poor"),
            }

            return to_json({
                "cluster": cluster_name,
                "summary": summary,
                "returned": len(tunnels),
                "tunnels": select_fields(tunnels, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_cluster_capacity_trends(cluster_name: str, fields: str = "") -> str:
        """
        Retrieve the client capacity trends of a cluster over time.
        Required:
        - cluster_name: cluster name
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        Returns time-series samples of active/standby client counts,
        the cluster max client capacity and active/standby percentages.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/clusters/{_q(cluster_name)}/capacity-trends")
            graphs = data if isinstance(data, list) else [data]

            trends = []
            for g in graphs:
                graph = g.get("graph", {}) if isinstance(g, dict) else {}
                trends.append({
                    "keys":    graph.get("keys"),
                    "samples": graph.get("samples"),
                })

            # A non-existent cluster still returns 200, but with samples whose
            # data values are all None. Treat "no real values anywhere" as
            # cluster-not-found instead of returning a payload full of Nones.
            has_data = False
            for t in trends:
                for s in (t.get("samples") or []):
                    vals = s.get("data") if isinstance(s, dict) else None
                    if vals and any(v is not None for v in vals):
                        has_data = True
                        break
                if has_data:
                    break
            if not has_data:
                return (f"No capacity-trend data for cluster '{cluster_name}' "
                        "(cluster not found or no data). Check the cluster name "
                        "(see the 'cluster' field from get_gateways).")

            return to_json({
                "cluster": cluster_name,
                "returned": len(trends),
                "trends": select_fields(trends, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"
