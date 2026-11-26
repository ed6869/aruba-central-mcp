from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import fetch_config_hierarchy, fetch_config_hierarchy_data


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_certificates(serial_number: str) -> str:
        """
        Retrieve the certificate-store entries that apply to a device across its
        full scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns certificate metadata grouped by scope: name, type (CA_CERT,
        server/identity cert, ...), format, MD5/SHA1 checksums and issuer. Use this
        to audit which trust anchors and identity certificates Central pushes.
        Note: certificate bodies (PEM) are collapsed and any private key is masked;
        only metadata/checksums are returned. This reflects the configuration
        intent stored in Aruba Central's hierarchy, NOT the device running config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "certificate-store", "certificates")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_expiring_certificates(serial_number: str, threshold_days: int = 60) -> str:
        """
        List certificates applying to a device (across its full scope hierarchy)
        that expire within a given number of days - an audit filter over
        get_certificates on 'days-until-expiry'.
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Optional:
        - threshold_days: return certificates expiring within this many days
          (default 60); already-expired certs are always included.
        Returns matches sorted by soonest expiry (name, scope, type, issuer,
        valid-to, days-until-expiry); a cert at several scopes is reported once.
        Reflects config intent in Central's hierarchy, NOT running config.
        """
        data = await fetch_config_hierarchy_data(auth, serial_number, "certificate-store", "certificates")
        if "error" in data:
            return f"Error: {data['error']}"

        scope_key = next((k for k in data if k.endswith("_by_scope")), None)
        if scope_key is None:
            # propagate the conventional "no certificates configured" message
            return to_json(data)

        seen: set = set()
        matches: list = []
        for block in data[scope_key]:
            scope_type = block.get("scope_type")
            scope_name = block.get("scope_name")
            for cert in block.get("profiles", []):
                name = cert.get("name")
                if name in seen:
                    continue
                seen.add(name)
                days = cert.get("days-until-expiry")
                if not isinstance(days, int):
                    continue
                if days <= threshold_days:
                    matches.append(
                        {
                            "name": name,
                            "scope_type": scope_type,
                            "scope_name": scope_name,
                            "type": cert.get("type"),
                            "issuer": cert.get("issuer"),
                            "valid-to": cert.get("valid-to"),
                            "days-until-expiry": days,
                        }
                    )

        matches.sort(key=lambda c: c["days-until-expiry"])
        result = {
            "serial": data.get("serial"),
            "name": data.get("name"),
            "threshold_days": threshold_days,
        }
        if matches:
            result["expiring_certificates"] = matches
        else:
            result["message"] = (
                f"No certificate expires within {threshold_days} days across any scope."
            )
            result["expiring_certificates"] = []
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_switch_system(serial_number: str) -> str:
        """
        Retrieve the switch-system profiles that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns switch-system profiles grouped by scope. A switch-system profile
        holds device-wide system settings: timezone, USB port state, transceiver
        policy, control-plane access-list logging, and similar global switch
        options.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "switch-system", "switch_system")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_role_gpids(serial_number: str) -> str:
        """
        Retrieve the role-to-GPID mappings that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns role-gpid entries grouped by scope: each maps a role name to its
        global policy id (gpid) used internally to enforce the role's policies on
        the fabric. Useful to correlate a role (see get_roles) with the gpid that
        appears in client/enforcement data.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "role-gpids", "role_gpids")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_app_recognition(serial_number: str) -> str:
        """
        Retrieve the application-recognition (ARC / AppRF) profiles that apply to a
        device across its full scope hierarchy (device, site, site-collection,
        org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'AP-635-Filipe')
        Returns ARC profiles grouped by scope: DPI / web-content-classification
        (webcc) enablement, firewall visibility, application performance monitoring
        and limit-exceed action. This is the engine behind application-category
        policy rules (e.g. blocking the GAMING or TUNNELING categories).
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "arc", "app_recognition")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_captive_portals(serial_number: str) -> str:
        """
        Retrieve the captive-portal profiles that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'AP-635-Filipe')
        Returns captive-portal profiles grouped by scope: external portal URL,
        HTTPS usage and presentation settings used to redirect guest clients. This
        is the device-side captive-portal config (distinct from the NAC 'portals'
        objects returned by get_portals).
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "captive-portal", "captive_portals")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_fingerprinting(serial_number: str) -> str:
        """
        Retrieve the device-fingerprinting profiles that apply to a device across
        its full scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns device-fingerprinting profiles grouped by scope: which probes
        (LLDP, CDP, DHCP, HTTP parameters, ...) are used to classify connected
        endpoints for profiling / NAC.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(
            auth, serial_number, "devicefingerprinting-profile", "device_fingerprinting"
        )
