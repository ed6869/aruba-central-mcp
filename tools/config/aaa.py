from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import fetch_config_hierarchy


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_aaa_profiles(serial_number: str) -> str:
        """
        Retrieve the AAA profiles that apply to a device across its full scope
        hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns AAA profiles grouped by scope. Each profile describes authentication
        (dot1x-auth, mac-auth, server groups, auth-precedence), authorization
        (roles), and security-violation settings. The org scope usually holds the
        built-in defaults (default-dot1x, default-mac-auth, ...) while site or
        collection scopes hold custom 802.1X / MAC-auth profiles.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config. Configuration applied
        outside Central (e.g. via device CLI) does not appear here.
        """
        return await fetch_config_hierarchy(auth, serial_number, "aaa-profile", "aaa_profiles")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_server_groups(serial_number: str) -> str:
        """
        Retrieve the AAA server groups that apply to a device across its full scope
        hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name
        Returns server-group profiles (the RADIUS/TACACS server sets referenced by
        AAA profiles, e.g. an ISE server group). Empty if none are configured at
        any reachable scope.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "server-groups", "server_groups")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_auth_servers(serial_number: str) -> str:
        """
        Retrieve the authentication servers (RADIUS/TACACS) that apply to a device
        across its full scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name
        Returns auth-server profiles (host, port, type). Empty if none are
        configured at any reachable scope.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "auth-servers", "auth_servers")
