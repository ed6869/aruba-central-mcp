from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from auth import CentralAuth
from tools.utils import fetch_config_hierarchy


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_identity_stores(serial_number: str) -> str:
        """
        Retrieve the NAC identity stores that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns identity-store profiles grouped by scope. An identity store is a
        source of user/device identities used by Central NAC during authentication
        (e.g. a named-MPSK store, a MAC-address store, Entra ID / Azure AD, an
        OpenID-Connect provider). Each store has an id (the UUID referenced by
        auth-profiles / authz-policies), a name and an id-store-type.
        Note: client secrets / credentials are masked ('***'). This reflects the
        configuration intent stored in Aruba Central's hierarchy, NOT the device
        running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "identity-stores", "identity_stores")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_auth_profiles(serial_number: str) -> str:
        """
        Retrieve the NAC authentication profiles applying to a device across its
        full scope hierarchy (device, site, site-collection, org/global), grouped
        by scope.
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        An auth-profile defines how clients authenticate in Central NAC: auth-type
        (EAP / MAC-auth / captive portal / MPSK), the identity-stores queried, the
        networks/SSIDs it applies to, and EAP/server settings (distinct from the
        switch 'aaa-profile'). Private keys, passphrases and certificates are masked
        or collapsed. Reflects config intent in Central's hierarchy, NOT running config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "auth-profiles", "auth_profiles")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_authz_policies(serial_number: str) -> str:
        """
        Retrieve the NAC authorization policies that apply to a device across its
        full scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns authz-policy objects grouped by scope. An authorization policy is an
        ordered set of rules (conditions on identity-store attributes -> result
        role/enforcement) evaluated after authentication to decide what access a
        client gets. Each policy has a policy-id, name, position and conditions.
        These are the Central NAC authorization rules (distinct from the L2/L3
        security 'policies' returned by get_policies).
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "authz-policies", "authz_policies")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_portals(serial_number: str) -> str:
        """
        Retrieve the captive/guest portals that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns portal profiles grouped by scope. A portal is the captive-portal /
        guest web login experience used by Central NAC (login page, terms,
        authentication method such as OpenID/guest). Each portal has a portal-id,
        name and presentation/auth settings; it is referenced by guest auth-profiles
        and roles.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "portals", "portals")
