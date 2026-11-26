"""Aruba Central (New Central) MCP server - CONFIG profile (read + write).

Configuration tools (read + write), disruptive device actions (port / PoE
bounce, cable test, reboot) and the shared read-only helpers they need.
One process / container = one customer tenant. Configuration: see settings.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from auth import CentralAuth  # noqa: E402
from mcp_app import add_health_route, configure_logging, harden_tools, new_server, serve  # noqa: E402
from settings import ConfigError, load_dotenv_if_present, load_settings  # noqa: E402
from tools.scope import register as register_scope  # noqa: E402
from tools.devices import register as register_devices  # noqa: E402
from tools.sites import register as register_sites  # noqa: E402
from tools.sites import register_writes as register_site_writes  # noqa: E402
from tools.persona import register as register_persona  # noqa: E402
from tools.troubleshooting_tasks import register as register_troubleshooting_tasks  # noqa: E402
from tools.config.system_info import register as register_system_info  # noqa: E402
from tools.config.vlans import register as register_vlans  # noqa: E402
from tools.config.interfaces import register as register_interfaces_config  # noqa: E402
from tools.config.subinterfaces import register as register_subinterfaces  # noqa: E402
from tools.config.port_profiles import register as register_port_profiles  # noqa: E402
from tools.config.routing import register as register_routing  # noqa: E402
from tools.config.services import register as register_services  # noqa: E402
from tools.config.aaa import register as register_aaa  # noqa: E402
from tools.config.security import register as register_security  # noqa: E402
from tools.config.wireless import register as register_wireless  # noqa: E402
from tools.config.nac import register as register_nac  # noqa: E402
from tools.config.system import register as register_config_system  # noqa: E402
from tools.config.device_actions import register as register_device_actions  # noqa: E402

SERVER_NAME = "aruba-central-config"


def create_server(settings, auth):
    """Build the FastMCP server with every tool of this profile registered."""
    mcp = new_server(SERVER_NAME, settings)
    register_scope(mcp, auth)
    register_devices(mcp, auth)
    register_sites(mcp, auth)
    register_site_writes(mcp, auth)
    register_persona(mcp, auth)
    register_system_info(mcp, auth)
    register_vlans(mcp, auth)
    register_interfaces_config(mcp, auth)
    register_subinterfaces(mcp, auth)
    register_port_profiles(mcp, auth)
    register_routing(mcp, auth)
    register_services(mcp, auth)
    register_aaa(mcp, auth)
    register_security(mcp, auth)
    register_wireless(mcp, auth)
    register_nac(mcp, auth)
    register_config_system(mcp, auth)
    register_troubleshooting_tasks(mcp, auth)
    register_device_actions(mcp, auth)
    harden_tools(mcp)
    add_health_route(mcp, SERVER_NAME)
    return mcp


def main():
    load_dotenv_if_present()
    try:
        settings = load_settings(require_mcp_auth=True, default_port=8002)
    except ConfigError as e:
        print(f"[{SERVER_NAME}] {e}", file=sys.stderr)
        sys.exit(2)
    configure_logging(settings.log_level)
    auth = CentralAuth(settings)
    serve(create_server(settings, auth), settings, auth)


if __name__ == "__main__":
    main()
