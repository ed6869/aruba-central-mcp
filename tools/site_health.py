from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import clamp_limit

MON_API_BASE = "/network-monitoring/v1"

def _flatten_health(health: dict) -> dict:
    """Convert {groups:[{name,value}]} into {name: value}."""
    if not health:
        return {}
    return {g.get("name"): g.get("value") for g in health.get("groups", [])}

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_sites_health(limit: int = 100, offset: int = 0, fields: str = "") -> str:
        """
        Retrieve the aggregated health of all sites from Aruba Central.
        Optional:
        - limit: max number of sites (default 100)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        - offset: pagination offset (default 0)
        Returns each site with its overall health score breakdown
        (Good/Fair/Poor percentages), device and client counts with health,
        active alert counts, location and address. Useful for a network-wide
        health overview.
        """
        try:
            data = await auth.get(
                f"{MON_API_BASE}/sites-health",
                params={"limit": clamp_limit(limit, maximum=1000), "offset": offset}
            )
            items = data.get("items", [])

            sites = []
            for s in items:
                addr = s.get("address", {})
                alerts = s.get("alerts", {})
                sites.append({
                    "site_name":      s.get("siteName"),
                    "site_id":        s.get("id"),
                    "health":         _flatten_health(s.get("health")),
                    "device_count":   s.get("devices", {}).get("count"),
                    "device_health":  _flatten_health(s.get("devices", {}).get("health")),
                    "client_count":   s.get("clients", {}).get("count"),
                    "client_health":  _flatten_health(s.get("clients", {}).get("health")),
                    "alert_count":    alerts.get("totalCount"),
                    "top_reasons":    [r.get("reason") for r in s.get("reasons", [])],
                    "city":           addr.get("city"),
                    "country":        addr.get("country"),
                })

            return to_json({
                "total": data.get("total", len(sites)),
                "returned": len(sites),
                "sites": select_fields(sites, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_site_health(site_id: str) -> str:
        """
        Retrieve the detailed health of a specific site from Aruba Central.
        Required:
        - site_id: site scope ID (use get_site_scope_id to resolve from a site name)
        Returns the overall health breakdown plus health per device type
        (Access Points, Switches, Gateways) and per client type (Wired/Wireless),
        along with the reasons explaining any degraded health.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/site-health/{path_seg(site_id)}")

            device_types = [{
                "name":   dt.get("name"),
                "health": _flatten_health(dt.get("health")),
            } for dt in data.get("deviceTypes", [])]

            client_types = [{
                "name":   ct.get("name"),
                "health": _flatten_health(ct.get("health")),
            } for ct in data.get("clientTypes", [])]

            reasons = [{
                "reason": r.get("reason"),
                "health": r.get("health"),
                "count":  r.get("data", {}).get("count"),
            } for r in data.get("reasons", [])]

            result = {
                "site_id":       site_id,
                "overall_health": _flatten_health(data.get("health")),
                "device_types":  device_types,
                "client_types":  client_types,
                "reasons":       reasons,
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_tenant_device_health() -> str:
        """
        Retrieve the tenant-wide device health summary from Aruba Central.
        Returns, for each device type (Access Points, Switches, Gateways,
        etc.), the number of devices in Good / Fair / Poor health across the
        whole tenant. Useful for a single-glance fleet device health overview.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/tenant-device-health")
            device_types = [{
                "name":   dt.get("name"),
                "health": _flatten_health(dt.get("health")),
            } for dt in data.get("deviceTypes", [])]
            return to_json({"device_types": device_types})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_tenant_client_health() -> str:
        """
        Retrieve the tenant-wide client health summary from Aruba Central.
        Returns, for each client type (Wired, Wireless, Remote), the number
        of clients in Good / Fair / Poor health across the whole tenant.
        Useful for a single-glance fleet client health overview.
        """
        try:
            data = await auth.get(f"{MON_API_BASE}/tenant-client-health")
            client_types = [{
                "name":   ct.get("name"),
                "health": _flatten_health(ct.get("health")),
            } for ct in data.get("clientTypes", [])]
            return to_json({"client_types": client_types})
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_sites_device_health(limit: int = 100, offset: int = 0, fields: str = "") -> str:
        """
        Retrieve the device health per site across the whole tenant.
        Optional:
        - limit: max number of sites (default 100)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        - offset: pagination offset (default 0)
        Returns each site with, per device type (Access Points, Switches,
        Gateways, Bridges, Edge VMs), the count of devices in Good / Fair /
        Poor health. Useful to spot which sites have unhealthy devices.
        """
        try:
            data = await auth.get(
                f"{MON_API_BASE}/sites-device-health",
                params={"limit": clamp_limit(limit, maximum=1000), "offset": offset}
            )
            items = data.get("items", [])
            sites = [{
                "site_name":   s.get("siteName"),
                "site_id":     s.get("id"),
                "device_types": [{
                    "name":   dt.get("name"),
                    "health": _flatten_health(dt.get("health")),
                } for dt in s.get("deviceTypes", [])],
            } for s in items]
            return to_json({
                "total": data.get("total", len(sites)),
                "returned": len(sites),
                "sites": select_fields(sites, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_sites_client_health(limit: int = 100, offset: int = 0, fields: str = "") -> str:
        """
        Retrieve the client health per site across the whole tenant.
        Optional:
        - limit: max number of sites (default 100)
        - fields: comma-separated fields to return (e.g. 'name,status'); omit for all.
        - offset: pagination offset (default 0)
        Returns each site with, per client type (Wired, Wireless, Remote),
        the count of clients in Good / Fair / Poor health. Useful to spot
        which sites have unhealthy clients.
        """
        try:
            data = await auth.get(
                f"{MON_API_BASE}/sites-client-health",
                params={"limit": clamp_limit(limit, maximum=1000), "offset": offset}
            )
            items = data.get("items", [])
            sites = [{
                "site_name":   s.get("siteName"),
                "site_id":     s.get("id"),
                "client_types": [{
                    "name":   ct.get("name"),
                    "health": _flatten_health(ct.get("health")),
                } for ct in s.get("clientTypes", [])],
            } for s in items]
            return to_json({
                "total": data.get("total", len(sites)),
                "returned": len(sites),
                "sites": select_fields(sites, fields),
            })
        except Exception as e:
            return f"Error: {str(e)}"