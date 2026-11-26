from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import odata_quote, clamp_limit


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_alerts(
        status: str = "",
        category: str = "",
        device_type: str = "",
        site_id: str = "",
        type_id: str = "",
        sort: str = "",
        next_page: str = "",
        limit: int = 20,
        fields: str = "",
    ) -> str:
        """
        Retrieve alerts from Aruba Central. Optional filters:
        - status: Active, Deferred, Cleared
        - fields: comma-separated fields to return (e.g. 'severity,name'); omit for all.
        - category: Clients, System, LAN, WLAN, WAN, Cluster, Routing, Security
        - device_type: Access Point, Gateway, Switch, Bridge
        - site_id: Aruba Central site ID
        - type_id: alert type identifier
        - sort: field + 'asc'/'desc' (e.g. 'createdAt desc'); fields: createdAt,
          severity, status, name, priority. Direction is lowercased automatically.
        - next_page: pagination cursor returned by the API
        - limit: number of alerts to return (1-100)
        Filtering by severity or time window is not supported by the API.
        """

        try:

            params = {
                "limit": clamp_limit(limit, maximum=100)
            }

            #
            # Pagination
            #

            if next_page:
                params["next"] = next_page

            #
            # Sorting (API only accepts a lowercase asc/desc direction)
            #

            if sort:
                parts = sort.strip().split()
                if len(parts) == 2 and parts[1].lower() in ("asc", "desc"):
                    parts[1] = parts[1].lower()
                params["sort"] = " ".join(parts)

            #
            # OData filters
            #

            filters = []

            if status:
                filters.append(f"status eq '{odata_quote(status)}'")

            if category:
                filters.append(f"category eq '{odata_quote(category)}'")

            if device_type:
                filters.append(f"deviceType eq '{odata_quote(device_type)}'")

            if site_id:
                filters.append(f"siteId eq '{odata_quote(site_id)}'")

            if type_id:
                filters.append(f"typeId eq '{odata_quote(type_id)}'")

            if filters:
                params["filter"] = " and ".join(filters)

            #
            # API Call
            #

            data = await auth.get(
                "/network-notifications/v1/alerts",
                params=params
            )

            items = data.get("items", [])

            #
            # Normalized response
            #

            result = {
                "count": data.get("count", 0),
                "total": data.get("total", 0),
                "next": data.get("next", ""),
                "returned": len(items),
                "alerts": select_fields([
                    {
                        "id": a.get("id"),
                        "name": a.get("name"),
                        "severity": a.get("severity"),
                        "priority": a.get("priority"),
                        "status": a.get("status"),
                        "category": a.get("category"),
                        "device_type": a.get("deviceType"),
                        "site_name": a.get("siteName"),
                        "summary": a.get("summary"),
                        "created_at": a.get("createdAt"),
                        "updated_at": a.get("updatedAt"),
                        "cleared_reason": a.get("clearedReason"),
                    }
                    for a in items
                ], fields)
            }

            return to_json(result)

        except Exception as e:
            return f"Error: {str(e)}"