"""Aruba Central (New Central) MCP server - MONITORING profile.

Read-only operational tools (inventory, health, clients, Wi-Fi, switches,
gateways, events, audit, routing, trends, firmware, licenses) plus the
non-disruptive troubleshooting tests (ping, traceroute, show commands).
One process / container = one customer tenant. Configuration: see settings.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from auth import CentralAuth  # noqa: E402
from mcp_app import add_health_route, configure_logging, harden_tools, new_server, serve  # noqa: E402
from settings import ConfigError, load_dotenv_if_present, load_settings  # noqa: E402
from tools.devices import register as register_devices  # noqa: E402
from tools.clients import register as register_clients  # noqa: E402
from tools.sites import register as register_sites  # noqa: E402
from tools.scope import register as register_scope  # noqa: E402
from tools.alerts import register as register_alerts  # noqa: E402
from tools.interfaces import register as register_interfaces  # noqa: E402
from tools.topology import register as register_topology  # noqa: E402
from tools.access_points import register as register_access_points  # noqa: E402
from tools.access_points_inventory import register as register_ap_inventory  # noqa: E402
from tools.access_points_trends import register as register_ap_trends  # noqa: E402
from tools.applications import register as register_applications  # noqa: E402
from tools.site_health import register as register_site_health  # noqa: E402
from tools.firewall import register as register_firewall  # noqa: E402
from tools.switches import register as register_switches  # noqa: E402
from tools.gateways import register as register_gateways  # noqa: E402
from tools.wlans import register as register_wlans  # noqa: E402
from tools.troubleshooting import register as register_troubleshooting  # noqa: E402
from tools.troubleshooting_tasks import register as register_troubleshooting_tasks  # noqa: E402
from tools.events_audit import register as register_events_audit  # noqa: E402
from tools.routing_monitoring import register as register_routing_monitoring  # noqa: E402
from tools.services_insights import register as register_services_insights  # noqa: E402
from tools.device_trends import register as register_device_trends  # noqa: E402
from tools.api_catalog import register as register_api_catalog  # noqa: E402

SERVER_NAME = "aruba-central-monitoring"


def create_server(settings, auth):
    """Build the FastMCP server with every tool of this profile registered."""
    mcp = new_server(SERVER_NAME, settings)
    register_devices(mcp, auth)
    register_clients(mcp, auth)
    register_sites(mcp, auth)
    register_scope(mcp, auth)
    register_alerts(mcp, auth)
    register_interfaces(mcp, auth)
    register_topology(mcp, auth)
    register_access_points(mcp, auth)
    register_ap_inventory(mcp, auth)
    register_ap_trends(mcp, auth)
    register_applications(mcp, auth)
    register_site_health(mcp, auth)
    register_firewall(mcp, auth)
    register_switches(mcp, auth)
    register_gateways(mcp, auth)
    register_wlans(mcp, auth)
    register_troubleshooting(mcp, auth)
    register_troubleshooting_tasks(mcp, auth)
    register_events_audit(mcp, auth)
    register_routing_monitoring(mcp, auth)
    register_services_insights(mcp, auth)
    register_device_trends(mcp, auth)
    register_api_catalog(mcp, auth)
    harden_tools(mcp)
    add_health_route(mcp, SERVER_NAME)
    return mcp


def main():
    load_dotenv_if_present()
    try:
        settings = load_settings(require_mcp_auth=True, default_port=8001)
    except ConfigError as e:
        print(f"[{SERVER_NAME}] {e}", file=sys.stderr)
        sys.exit(2)
    configure_logging(settings.log_level)
    auth = CentralAuth(settings)
    serve(create_server(settings, auth), settings, auth)


if __name__ == "__main__":
    main()
