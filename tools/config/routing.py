from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import fetch_config_hierarchy


async def _routing_get(auth: CentralAuth, serial_number: str, endpoint: str, label: str) -> str:
    """Read a routing config endpoint across the device's full scope hierarchy."""
    return await fetch_config_hierarchy(auth, serial_number, endpoint, label)


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_static_routes(serial_number: str) -> str:
        """
        Retrieve the static route configuration of a device.
        Required:
        - serial_number: device serial number or device name (e.g. 'CP0070889' or 'Berlin-GW1')
        Returns the static-route profiles, including default-gateway entries
        (dg-name, forwarding-type, ipv4-address) and named static routes.
        Empty if no static routes are configured on the device.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "static-route", "static_routes")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_ospf(serial_number: str) -> str:
        """
        Retrieve the OSPFv2 (IPv4) configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns OSPF process/area/interface profiles. Empty if OSPFv2 is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "ospfv2", "ospfv2")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_ospfv3(serial_number: str) -> str:
        """
        Retrieve the OSPFv3 (IPv6) configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns OSPFv3 process/area/interface profiles. Empty if OSPFv3 is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "ospfv3", "ospfv3")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_bgp(serial_number: str) -> str:
        """
        Retrieve the BGP configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns BGP profiles (AS number, neighbors, address-families, networks).
        Empty if BGP is not configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "bgp", "bgp")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_vrfs(serial_number: str) -> str:
        """
        Retrieve the VRF (Virtual Routing and Forwarding) configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns the configured VRF profiles. Empty if no VRFs are configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "vrfs", "vrfs")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_route_maps(serial_number: str) -> str:
        """
        Retrieve the route-map configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns route-map profiles (match/set clauses). Empty if none are configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "route-maps", "route_maps")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_prefix_lists(serial_number: str) -> str:
        """
        Retrieve the IP prefix-list configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns prefix-list profiles used in routing policy. Empty if none are configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "prefix-lists", "prefix_lists")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_community_lists(serial_number: str) -> str:
        """
        Retrieve the BGP community-list configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns community-list profiles used in BGP policy. Empty if none are configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "community-lists", "community_lists")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_aspath_lists(serial_number: str) -> str:
        """
        Retrieve the BGP AS-path list configuration of a device.
        Required:
        - serial_number: device serial number or device name
        Returns AS-path access-list profiles used in BGP policy. Empty if none are configured.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy for this scope, NOT the device running/operational config. Config
        applied outside Central (e.g. via device CLI) will not appear here.
        """
        return await _routing_get(auth, serial_number, "aspath-lists", "aspath_lists")
