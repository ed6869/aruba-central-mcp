from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import (
    fetch_config_hierarchy_data,
    resolve_device_record,
    odata_quote,
    clamp_limit,
    DEVICE_FUNCTION_MAP,
    DEVICE_TYPE_PERSONAS,
    GLOBAL_PERSONAS,
    CONFIG_API_BASE,
    HIERARCHY_API_BASE,
    SCOPE_API_BASE,
)

# Config profile types that can be drilled into with get_profile_details. These
# match the 'profile-type' values returned by get_device_effective_config and the
# config-store endpoint names. (Kept for input validation / hinting only.)
PROFILE_TYPES = [
    "aliases", "arc", "auth-profiles", "auth-servers", "authz-policies",
    "certificate-store", "client-iptracker", "devicefingerprinting",
    "devicefingerprinting-profile", "dns", "identity-stores", "layer2-vlan",
    "named-vlan", "net-services", "ntp", "overlay-wlan", "policies",
    "policy-groups", "portals", "role-gpids", "roles", "server-groups", "snmp",
    "switch-system", "wlan-ssids",
]

# Identity field varies by profile type: most use 'name', wlan-ssids use 'ssid',
# some use 'profile-name'/'id'. Used to filter a profile by its display name.
def _profile_identity(prof: dict):
    for k in ("name", "ssid", "profile-name", "id"):
        v = prof.get(k)
        if v is not None:
            return v
    return None


def _profile_identifiers(prof: dict):
    """
    All identifiers a user might use to reference a profile. Besides the primary
    name, a layer2-vlan profile is commonly referenced by its VLAN ID (which is
    how get_device_effective_config lists it), so accept that too.
    """
    ids = []
    for k in ("name", "ssid", "profile-name", "id"):
        v = prof.get(k)
        if v is not None:
            ids.append(str(v))
    vlan = prof.get("vlan")
    if vlan is not None:
        ids.append(str(vlan))
    return ids

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_site_collections(limit: int = 100) -> str:
        """
        Retrieve all site collections from Aruba Central.
        Returns scopeId, scopeName, siteCount and deviceCount for each collection.
        - limit: max number of collections to return (default 100)
        """
        try:
            data = await auth.get(
                f"{SCOPE_API_BASE}/site-collections",
                params={"limit": clamp_limit(limit, maximum=1000)}
            )
            items = data.get("items", [])
            result = {
                "total": data.get("total", 0),
                "site_collections": [{
                    "scope_id": s.get("scopeId"),
                    "scope_name": s.get("scopeName"),
                    "site_count": s.get("siteCount"),
                    "device_count": s.get("deviceCount"),
                    "description": s.get("description"),
                } for s in items]
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_site_scope_id(site_name: str) -> str:
        """
        Resolve the scope ID of a site from its name.
        Required:
        - site_name: site name (e.g. 'Paris-HQ'). Matching is case-insensitive
          and surrounding whitespace is ignored.
        Returns scopeId, collectionName and site details.
        """
        try:
            data = await auth.get(f"{SCOPE_API_BASE}/sites")
            items = data.get("items", [])
            target = (site_name or "").strip()
            target_low = target.lower()
            all_names = []
            exact = None
            ci_match = None
            for site in items:
                name = site.get("scopeName", "")
                all_names.append(name)
                if name == target:
                    exact = site
                    break
                if ci_match is None and name.strip().lower() == target_low:
                    ci_match = site
            match = exact or ci_match
            if match:
                return to_json({
                    "scope_id": match.get("scopeId"),
                    "scope_name": match.get("scopeName"),
                    "scope_type": "site",
                    "collection": match.get("collectionName"),
                    "city": match.get("city"),
                    "country": match.get("country"),
                    "device_count": match.get("deviceCount"),
                })
            return f"Site '{site_name}' not found. Available sites: {all_names}"
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_scope_id(serial_number: str) -> str:
        """
        Resolve the scope ID of a device from its serial number.
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G')
        Returns scopeId, deviceName, site and type of the device.
        Note: scopeId is different from siteId — use scopeId for config APIs.
        """
        try:
            d, err = await resolve_device_record(auth, serial_number)
            if err:
                return err
            return to_json({
                "scope_id": d.get("scopeId"),
                "device_name": d.get("deviceName"),
                "serial": d.get("serialNumber"),
                "site": d.get("siteName"),
                "site_id": d.get("siteId"),
                "type": d.get("deviceType"),
                "model": d.get("model"),
                "provisioned": d.get("isProvisioned"),
            })
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_global_scope_id(serial_number: str) -> str:
        """
        Resolve the global (org) scope ID using a device serial number as seed.
        Two-step process:
          1. Resolve device scope_id from serial number
          2. Traverse hierarchy to find org scope
        Required:
        - serial_number: device serial number or device name (e.g. 'SG03KW500G')
        Returns the org scopeId and full hierarchy.
        """
        try:
            device, err = await resolve_device_record(auth, serial_number)
            if err:
                return err
            scope_id = device.get("scopeId")

            data = await auth.get(
                f"{HIERARCHY_API_BASE}/hierarchy",
                params={"id": scope_id, "type": "device"}
            )
            items = data.get("items", [])
            if not items:
                return "No hierarchy found."
            hierarchy = items[0].get("hierarchy", [])

            for h in hierarchy:
                if h.get("scopeType") == "org":
                    return to_json({
                        "scope_id": h.get("scopeId"),
                        "scope_type": "org",
                        "scope_name": h.get("scopeName") or "global",
                        "hierarchy": [{
                            "scope_id": x.get("scopeId"),
                            "scope_type": x.get("scopeType"),
                            "scope_name": x.get("scopeName"),
                        } for x in hierarchy]
                    })
            return f"Global (org) scope not found in hierarchy: {hierarchy}"
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_scope_hierarchy(
        scope_id: str,
        scope_type: str
    ) -> str:
        """
        Retrieve the full hierarchy for a given scope in Aruba Central.
        Required:
        - scope_id: scopeId of the resource
        - scope_type: one of device, site, site-collection, device-groups, org
        Returns the full hierarchy chain from the given scope up to org level.
        Example: get_scope_hierarchy(scope_id='355942358933', scope_type='site')
        """
        try:
            data = await auth.get(
                f"{HIERARCHY_API_BASE}/hierarchy",
                params={"id": scope_id, "type": scope_type}
            )
            items = data.get("items", [])
            if not items:
                return "No hierarchy found."

            hierarchy = None
            for item in items:
                h = item.get("hierarchy", [])
                if any(x.get("scopeType") == "site" for x in h):
                    hierarchy = h
                    break
            if not hierarchy:
                hierarchy = items[0].get("hierarchy", [])

            result = {
                "scope_id": scope_id,
                "scope_type": scope_type,
                "hierarchy": [{
                    "scope_id": h.get("scopeId"),
                    "scope_type": h.get("scopeType"),
                    "scope_name": h.get("scopeName"),
                } for h in hierarchy]
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_config_assignments(
        scope_id: str,
        device_function: str = ""
    ) -> str:
        """
        Retrieve configuration assignments for a scope. Resolve the scope_id first
        with get_device_scope_id / get_site_scope_id / get_global_scope_id.
        Required:
        - scope_id: scope ID (device, site, site-collection or org level)
        Optional:
        - device_function: exact identifier - ACCESS_SWITCH, CORE_SWITCH, AGG_SWITCH
          (switches); CAMPUS_AP, MICROBRANCH_AP (APs); BRANCH_GW, MOBILITY_GW, VPNC
          (gateways). Do NOT use generic values (SWITCH/AP/GATEWAY). Omitted =
          all device functions.
        """
        try:
            params = {"scope-id": scope_id}
            if device_function:
                params["device-function"] = device_function

            data = await auth.get(
                f"{CONFIG_API_BASE}/config-assignments",
                params=params
            )
            assignments = data.get("config-assignment", [])

            grouped = {}
            for a in assignments:
                fn = a.get("device-function", "unknown")
                if fn not in grouped:
                    grouped[fn] = []
                grouped[fn].append({
                    "profile_type": a.get("profile-type"),
                    "profile_instance": a.get("profile-instance"),
                    "scope_type": a.get("scope-type"),
                })

            result = {
                "scope_id": scope_id,
                "device_function_filter": device_function or "all",
                "total": len(assignments),
                "assignments_by_function": grouped
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_device_effective_config(serial_number: str) -> str:
        """
        Retrieve a device's effective configuration by aggregating config
        assignments from every level of its hierarchy (device, site,
        site-collection, org/global) - one config-assignments call per scope rather
        than scanning each config endpoint. Returns the assigned library profiles
        grouped by scope and profile type (deduplicated).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Relevant personas are inferred from the device (exact persona if classified,
        else all personas of its deviceType); global personas are always included so
        NAC/global profiles appear. Works for config-managed and monitoring-only
        devices. Reflects config intent in Central's hierarchy, NOT running config.
        """
        try:
            # Step 1 — resolve device (by serial, then name)
            data = await auth.get(
                "/network-monitoring/v1/device-inventory",
                params={"filter": f"serialNumber eq '{odata_quote(serial_number.strip())}'"}
            )
            devices = data.get("items", [])
            if not devices:
                data = await auth.get(
                    "/network-monitoring/v1/device-inventory",
                    params={"filter": f"deviceName eq '{odata_quote(serial_number.strip())}'"}
                )
                devices = data.get("items", [])
            if not devices:
                return f"Error: Device '{serial_number}' not found (tried serial and name)."
            device = devices[0]
            scope_id = device.get("scopeId")
            device_function_raw = device.get("deviceFunction", "")
            device_type = device.get("deviceType", "")
            persona = DEVICE_FUNCTION_MAP.get(device_function_raw, "")

            # Step 2 — relevant personas (device-specific ∪ global)
            if persona:
                device_personas = [persona]
            else:
                device_personas = DEVICE_TYPE_PERSONAS.get(device_type, [])
            relevant = set(device_personas) | set(GLOBAL_PERSONAS)

            # Step 3 — hierarchy chain
            data = await auth.get(
                f"{HIERARCHY_API_BASE}/hierarchy",
                params={"id": scope_id, "type": "device"}
            )
            items = data.get("items", [])
            hierarchy = items[0].get("hierarchy", []) if items else [
                {"scopeId": scope_id, "scopeType": "device",
                 "scopeName": device.get("deviceName")}
            ]

            result = {
                "device": {
                    "serial":   device.get("serialNumber"),
                    "name":     device.get("deviceName"),
                    "type":     device_type,
                    "model":    device.get("model"),
                    "site":     device.get("siteName"),
                    "function": device_function_raw,
                    "config_managed": device.get("isProvisioned") == "Yes",
                    "personas": sorted(relevant),
                },
                "effective_config": {},
            }

            total_profiles = 0
            # Step 4 — per scope, read assignments (no device-function filter) and
            # keep those matching the relevant personas, grouped by profile type.
            for h in hierarchy:
                scope_type = h.get("scopeType")
                sid = h.get("scopeId")
                scope_name = h.get("scopeName") or ("global" if scope_type == "org" else scope_type)

                try:
                    data = await auth.get(
                        f"{CONFIG_API_BASE}/config-assignments",
                        params={"scope-id": sid},
                    )
                except Exception:
                    continue
                assignments = data.get("config-assignment", [])

                profiles_by_type = {}
                for a in assignments:
                    if a.get("device-function") not in relevant:
                        continue
                    ptype = a.get("profile-type")
                    pinst = a.get("profile-instance")
                    bucket = profiles_by_type.setdefault(ptype, [])
                    if pinst and pinst not in bucket:
                        bucket.append(pinst)

                if not profiles_by_type:
                    continue

                count = sum(len(v) for v in profiles_by_type.values())
                total_profiles += count
                result["effective_config"][scope_type] = {
                    "scope_id":   sid,
                    "scope_name": scope_name,
                    "total":      count,
                    "profiles":   profiles_by_type,
                }

            result["profile_count_total"] = total_profiles
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_profile_details(
        serial_number: str, profile_type: str, profile_name: str = ""
    ) -> str:
        """
        Retrieve the full content of a config-library profile applying to a device,
        across its scope hierarchy. Drill-down companion of
        get_device_effective_config (which lists which profiles apply); this shows
        the actual settings inside one.
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        - profile_type: profile-type to inspect, exactly as listed by
          get_device_effective_config (e.g. 'roles', 'policies', 'wlan-ssids',
          'aaa-profile', 'layer2-vlan', 'switch-system', ...).
        Optional:
        - profile_name: exact name to return just one profile (recommended; output
          can be large). If omitted, all profiles of that type at every scope.
        Returns content grouped by scope. Secrets are masked and PEM bodies
        collapsed. Reflects config intent in Central's hierarchy, NOT running config.
        """
        ptype = profile_type.strip()
        if ptype not in PROFILE_TYPES:
            return to_json({
                "error": f"Unknown profile_type '{ptype}'.",
                "valid_profile_types": PROFILE_TYPES,
                "hint": "Use get_device_effective_config to see which profile "
                        "types and names apply to this device.",
            })

        raw = await fetch_config_hierarchy_data(auth, serial_number, ptype, "profiles")
        if "error" in raw:
            return f"Error: {raw['error']}"
        data = raw

        scope_key = next((k for k in data if k.endswith("_by_scope")), None)
        if scope_key is None:
            # conventional "no <type> configured" message — pass through
            return to_json(data)

        if not profile_name:
            # no filter: return the full per-scope content as-is
            return to_json(data)

        wanted = profile_name.strip()
        by_scope = []
        available = []
        for block in data[scope_key]:
            matched = []
            for prof in block.get("profiles", []):
                pname = _profile_identity(prof)
                if pname is not None:
                    available.append(pname)
                if wanted in _profile_identifiers(prof):
                    matched.append(prof)
            if matched:
                by_scope.append({
                    "scope_type": block.get("scope_type"),
                    "scope_name": block.get("scope_name"),
                    "scope_id": block.get("scope_id"),
                    "profiles": matched,
                })

        result = {
            "serial": data.get("serial"),
            "name": data.get("name"),
            "profile_type": ptype,
            "profile_name": wanted,
        }
        if by_scope:
            result["profile_by_scope"] = by_scope
        else:
            result["message"] = (
                f"No '{ptype}' profile named '{wanted}' applies to this device."
            )
            result["available_names"] = sorted(set(available))
        return to_json(result)
