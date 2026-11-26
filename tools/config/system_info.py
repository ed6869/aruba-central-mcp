from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import is_missing_object_error, to_json
from auth import CentralAPIError, CentralAuth
from tools.utils import resolve_scope_and_persona, CONFIG_API_BASE

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_system_info(serial_number: str) -> str:
        """
        Retrieve system information (hostname, description) of a device.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G' or 'SW-PARIS-01')
        Returns hostname-alias, sys-description and other system info fields.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        try:
            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"

            data = await auth.get(
                f"{CONFIG_API_BASE}/system-info/sys-system-info-profile",
                params={
                    "view-type":       "LOCAL",
                    "scope-id":        scope_id,
                    "device-function": persona,
                }
            )
            if not data:
                return f"No system-info profile found for device '{serial_number}'."

            return to_json({
                "serial":      device.get("serialNumber"),
                "name":        device.get("deviceName"),
                "scope_id":    scope_id,
                "persona":     persona,
                "system_info": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def set_device_system_info(
        serial_number: str,
        hostname: str = "",
        sys_description: str = "",
    ) -> str:
        """
        Create or update the System Information profile (hostname / description) of a
        device in New Central. Backed by the New Central config API
        PATCH/POST /network-config/v1alpha1/system-info/{profile} with query params
        object-type=LOCAL, scope-id=<device scope>, device-function=<persona>
        (operationId updateSystemInfoProfileByID).
        Required:
        - serial_number: device serial number or device name
        Optional (at least one required):
        - hostname: device hostname. Alphanumeric plus dot (.), underscore (_) and
          dash (-). Max 63 chars for CX switches (up to 128 for other device types).
        - sys_description: device description (1-64 chars, CX switches only).
        """
        try:
            if not hostname and not sys_description:
                return "Error: at least one of hostname or sys_description must be provided."
            if hostname and len(hostname) > 63:
                return "Error: hostname must be at most 63 characters (CX switch limit)."
            if sys_description and len(sys_description) > 64:
                return "Error: sys_description must be at most 64 characters."

            scope_id, persona, device, err = await resolve_scope_and_persona(auth, serial_number)
            if err:
                return f"Error: {err}"
            if not persona:
                return (f"Error: device '{serial_number}' is not config-managed by "
                        f"Aruba Central (no resolved device-function); cannot push "
                        f"system information.")

            # 'name' identifies the profile in the New Central schema; the demo
            # uses the default local profile 'sys-system-info-profile'.
            payload = {"name": "sys-system-info-profile"}
            if hostname:
                payload["hostname"] = hostname
            if sys_description:
                payload["sys-description"] = sys_description

            params = {
                "object-type":     "LOCAL",
                "scope-id":        scope_id,
                "device-function": persona,
            }

            try:
                data = await auth.patch(
                    f"{CONFIG_API_BASE}/system-info/sys-system-info-profile",
                    params=params,
                    payload=payload,
                )
            except CentralAPIError as e:
                if not is_missing_object_error(e):
                    raise
                data = await auth.post(
                    f"{CONFIG_API_BASE}/system-info/sys-system-info-profile",
                    params=params,
                    payload=payload,
                )

            return to_json({
                "serial":   device.get("serialNumber"),
                "name":     device.get("deviceName"),
                "scope_id": scope_id,
                "persona":  persona,
                "applied":  payload,
                "response": data,
            })
        except Exception as e:
            return f"Error: {str(e)}"