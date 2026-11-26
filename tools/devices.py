from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import odata_quote, clamp_limit

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_devices(
        device_type: str = "",
        site_name: str = "",
        status: str = "",
        model: str = "",
        firmware_version: str = "",
        serial_number: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of network devices from Aruba Central (APs, switches, gateways).
        Optional filters:
        - device_type: AP, SWITCH or GATEWAY
        - site_name: filter by site name
        - status: ONLINE or OFFLINE
        - model: filter by device model
        - firmware_version: filter by firmware version
        - serial_number: filter by serial number
        - sort: sort field + direction (e.g. 'deviceName asc')
        - limit: max number of devices to return (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            if sort:
                # /devices only supports sorting on these fields, and only a
                # lowercase asc/desc direction. Validate the field and normalize
                # the direction so 'deviceName DESC' works and 'Name desc' gives
                # a clear message instead of a raw 400.
                parts = sort.strip().split()
                field = parts[0] if parts else ""
                valid_fields = {"deviceName", "serialNumber", "model", "status"}
                if field and field not in valid_fields:
                    return (f"Error: invalid sort field '{field}'. Valid sort "
                            "fields: deviceName, serialNumber, model, status "
                            "(direction asc/desc, e.g. 'deviceName desc').")
                if len(parts) == 2 and parts[1].lower() in ("asc", "desc"):
                    parts[1] = parts[1].lower()
                params["sort"] = " ".join(parts)
            filters = []
            if device_type:
                filters.append(f"deviceType eq '{odata_quote(device_type)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if status:
                # The API only accepts uppercase status values (ONLINE/OFFLINE);
                # normalize so 'Online'/'offline' also work.
                filters.append(f"status eq '{odata_quote(status.strip().upper())}'")
            if model:
                filters.append(f"model eq '{odata_quote(model)}'")
            if firmware_version:
                filters.append(f"firmwareVersion eq '{odata_quote(firmware_version)}'")
            if serial_number:
                filters.append(f"serialNumber eq '{odata_quote(serial_number)}'")
            if filters:
                params["filter"] = " and ".join(filters)

            data = await auth.get("/network-monitoring/v1/devices", params=params)
            items = data.get("devices", data.get("items", []))
            result = {
                "total": data.get("total", 0),
                "returned": len(items),
                "devices": select_fields([{
                    "name": d.get("deviceName"),
                    "serial": d.get("serialNumber"),
                    "mac": d.get("macAddress"),
                    "type": d.get("deviceType"),
                    "model": d.get("model"),
                    "ip": d.get("ipv4"),
                    "status": d.get("status"),
                    "site": d.get("siteName"),
                    "firmware": d.get("firmwareVersion"),
                    "uptime_ms": d.get("uptimeInMillis"),
                    "config_status": d.get("configStatus"),
                    "deployment": d.get("deployment"),
                } for d in items], fields)
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_inventory(
        device_type: str = "",
        site_name: str = "",
        model: str = "",
        serial_number: str = "",
        is_provisioned: str = "",
        site_assigned: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve device inventory from Aruba Central (including unprovisioned devices).
        Optional filters:
        - device_type: ACCESS_POINT, SWITCH or GATEWAY
        - site_name: filter by site name
        - model: filter by device model
        - serial_number: filter by serial number
        - is_provisioned: Yes or No
        - site_assigned: ASSIGNED or UNASSIGNED
        - sort: sort field + direction (e.g. 'deviceName asc')
        - limit: max number of devices to return (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=1000)}
            if sort:
                params["sort"] = sort
            if site_assigned:
                params["site-assigned"] = site_assigned
            filters = []
            if device_type:
                filters.append(f"deviceType eq '{odata_quote(device_type)}'")
            if site_name:
                filters.append(f"siteName eq '{odata_quote(site_name)}'")
            if model:
                filters.append(f"model eq '{odata_quote(model)}'")
            if serial_number:
                filters.append(f"serialNumber eq '{odata_quote(serial_number)}'")
            if is_provisioned:
                filters.append(f"isProvisioned eq '{odata_quote(is_provisioned)}'")
            if filters:
                params["filter"] = " and ".join(filters)

            data = await auth.get("/network-monitoring/v1/device-inventory", params=params)
            items = data.get("items", [])
            result = {
                "total": data.get("total", 0),
                "returned": len(items),
                "devices": select_fields([{
                    "name": d.get("deviceName"),
                    "serial": d.get("serialNumber"),
                    "mac": d.get("macAddress"),
                    "type": d.get("deviceType"),
                    "model": d.get("model"),
                    "ip": d.get("ipv4"),
                    "site": d.get("siteName"),
                    "status": d.get("status"),
                    "provisioned": d.get("isProvisioned"),
                    "deployment": d.get("deployment"),
                    "function": d.get("deviceFunction"),
                    "group": d.get("deviceGroupName"),
                    "firmware": d.get("firmwareVersion"),
                } for d in items], fields)
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_config_managed_devices(
        managed: str = "",
        device_type: str = "",
        limit: int = 1000,
    ) -> str:
        """
        Report which devices are config-managed by Aruba Central versus
        monitoring-only. Config-managed means isProvisioned == 'Yes' (Central owns
        its config); monitoring-only (isProvisioned == 'No', usually deviceFunction
        '-') are only observed - which is why config GET tools return little for them.
        Optional:
        - managed: 'yes' (config-managed only), 'no' (monitoring-only), empty (both).
        - device_type: ACCESS_POINT, SWITCH or GATEWAY to restrict scope.
        - limit: max devices to scan from inventory (default 1000).
        Returns a summary (counts overall and per type) plus the device lists.
        """
        try:
            params = {"limit": clamp_limit(limit, default=1000, maximum=1000)}
            filters = []
            if device_type:
                filters.append(f"deviceType eq '{odata_quote(device_type)}'")
            if filters:
                params["filter"] = " and ".join(filters)

            data = await auth.get("/network-monitoring/v1/device-inventory", params=params)
            items = data.get("items", [])

            def row(d):
                return {
                    "name":     d.get("deviceName"),
                    "serial":   d.get("serialNumber"),
                    "type":     d.get("deviceType"),
                    "model":    d.get("model"),
                    "site":     d.get("siteName"),
                    "function": d.get("deviceFunction"),
                    "group":    d.get("deviceGroupName"),
                }

            config_managed = [d for d in items if d.get("isProvisioned") == "Yes"]
            monitoring_only = [d for d in items if d.get("isProvisioned") != "Yes"]

            def by_type(lst):
                out = {}
                for d in lst:
                    t = d.get("deviceType") or "UNKNOWN"
                    out[t] = out.get(t, 0) + 1
                return out

            summary = {
                "total":                   len(items),
                "config_managed":          len(config_managed),
                "monitoring_only":         len(monitoring_only),
                "config_managed_by_type":  by_type(config_managed),
                "monitoring_only_by_type": by_type(monitoring_only),
            }

            result = {"summary": summary}
            want = managed.strip().lower()
            if want in ("yes", "y", "true", "managed"):
                result["config_managed"] = [row(d) for d in config_managed]
            elif want in ("no", "n", "false", "monitoring", "monitoring-only"):
                result["monitoring_only"] = [row(d) for d in monitoring_only]
            else:
                result["config_managed"] = [row(d) for d in config_managed]
                result["monitoring_only"] = [row(d) for d in monitoring_only]

            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"