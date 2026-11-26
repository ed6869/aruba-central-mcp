from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import fetch_config_hierarchy, fetch_config_hierarchy_data


def _contains_role(obj, role: str) -> bool:
    """True if a 'role' field anywhere inside obj equals role."""
    if isinstance(obj, dict):
        if obj.get("role") == role:
            return True
        return any(_contains_role(v, role) for v in obj.values())
    if isinstance(obj, list):
        return any(_contains_role(v, role) for v in obj)
    return False


def _matched_rules(policy: dict, role: str) -> list:
    """Return the individual policy-rule entries that reference the role."""
    rules = []
    sp = policy.get("security-policy") or {}
    for r in sp.get("policy-rule", []) or []:
        if _contains_role(r, role):
            rules.append(r)
    return rules


def _collect_roles(obj, out: set) -> None:
    """Collect every 'role' value found anywhere inside obj into out."""
    if isinstance(obj, dict):
        v = obj.get("role")
        if isinstance(v, str):
            out.add(v)
        for val in obj.values():
            _collect_roles(val, out)
    elif isinstance(obj, list):
        for val in obj:
            _collect_roles(val, out)


def _collect_key_values(obj, key: str, out: set) -> None:
    """Collect every value of the given key found anywhere inside obj."""
    if isinstance(obj, dict):
        v = obj.get(key)
        if isinstance(v, str):
            out.add(v)
        for val in obj.values():
            _collect_key_values(val, key, out)
    elif isinstance(obj, list):
        for val in obj:
            _collect_key_values(val, key, out)


def _parse_hierarchy(data):
    """Normalize a fetch_config_hierarchy_data dict -> (meta, [(block, profiles)])."""
    if not isinstance(data, dict) or "error" in data:
        return None, []
    key = next((k for k in data if k.endswith("_by_scope")), None)
    blocks = []
    if key:
        for block in data[key]:
            blocks.append((block, block.get("profiles", [])))
    return data, blocks


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_roles(serial_number: str) -> str:
        """
        Retrieve the user/client roles that apply to a device across its full scope
        hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns role profiles grouped by scope. A role is the identity/authorization
        object assigned to authenticated clients (e.g. a dot1x or captive-portal
        role); it ties a client to the security policies, VLAN and access rules that
        apply to it. The org/global scope usually holds shared/default roles, while
        site or device scopes hold roles local to a WLAN/SSID or location.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config. Configuration applied
        outside Central (e.g. via device CLI) does not appear here.
        """
        return await fetch_config_hierarchy(auth, serial_number, "roles", "roles")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_policies(serial_number: str) -> str:
        """
        Retrieve the security/access policies that apply to a device across its full
        scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns policy profiles grouped by scope. Each policy is an ordered set of
        rules (source role/address, destination, service, action allow/deny) used to
        permit or block traffic for the roles that reference it. Built-in defaults
        (sys_allow_all, sys_deny_all, ...) live at the org/global scope; custom
        policies may appear at site or device scopes.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config. Configuration applied
        outside Central (e.g. via device CLI) does not appear here.
        """
        return await fetch_config_hierarchy(auth, serial_number, "policies", "policies")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_net_services(serial_number: str) -> str:
        """
        Retrieve the network service definitions that apply to a device across its
        full scope hierarchy (device, site, site-collection, org/global).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Returns net-service profiles grouped by scope. Each net-service names a
        protocol/port (or port range) - e.g. 'tcp443' = TCP/443, 'svc-dns', 'any' -
        and is referenced by policy rules to match traffic. Most are built-in
        services living at the org/global scope. Use this to resolve which
        protocol/ports a security policy actually permits or denies.
        Note: this reflects the configuration intent stored in Aruba Central's
        hierarchy, NOT the device running/operational config.
        """
        return await fetch_config_hierarchy(auth, serial_number, "net-services", "net_services")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_role_policies(serial_number: str, role_name: str) -> str:
        """
        Show how a role is enforced by listing every security/access policy whose
        rules reference it, across the device's full scope hierarchy. In New Central
        a role is just a named tag; its behaviour lives in the POLICIES referencing
        it (rule source/destination).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        - role_name: exact role name (e.g. 'corp-802.1x')
        Returns the role's gpid (if any) and referencing policies grouped per match
        (scope, type, matched rule: position, allow/deny, source/dest, condition).
        Resolve named net-services with get_net_services. Reflects config intent in
        Central's hierarchy, NOT running config.
        """
        result = {
            "serial": None,
            "name": None,
            "role_name": role_name,
            "gpid": None,
        }

        # Best-effort: resolve the role's gpid from the role-gpids store.
        gdata = await fetch_config_hierarchy_data(
            auth, serial_number, "role-gpids", "role_gpids"
        )
        if "error" not in gdata:
            result["serial"] = gdata.get("serial")
            result["name"] = gdata.get("name")
            gkey = next((k for k in gdata if k.endswith("_by_scope")), None)
            if gkey:
                for block in gdata[gkey]:
                    for entry in block.get("profiles", []):
                        if entry.get("name") == role_name:
                            result["gpid"] = entry.get("gpid")
                            break

        # Model A (gateway-style): the role itself carries an ordered policies[]
        # list (role -> policies). Capture it from the roles store.
        attached = []
        rdata = await fetch_config_hierarchy_data(auth, serial_number, "roles", "roles")
        if "error" not in rdata:
            if result["serial"] is None:
                result["serial"] = rdata.get("serial")
                result["name"] = rdata.get("name")
            rkey = next((k for k in rdata if k.endswith("_by_scope")), None)
            if rkey:
                for block in rdata[rkey]:
                    for role in block.get("profiles", []):
                        if role.get("name") != role_name:
                            continue
                        pols = role.get("policies") or []
                        if pols:
                            attached.append({
                                "scope_type": block.get("scope_type"),
                                "scope_name": block.get("scope_name"),
                                "policies": sorted(
                                    ({"name": p.get("name"),
                                      "position": p.get("position")} for p in pols),
                                    key=lambda x: (x["position"] is None, x["position"]),
                                ),
                            })
        result["attached_policies"] = attached

        # Model B (switch-style): find policies whose rules reference the role.
        pdata = await fetch_config_hierarchy_data(auth, serial_number, "policies", "policies")
        if "error" in pdata:
            return f"Error: {pdata['error']}"
        if result["serial"] is None:
            result["serial"] = pdata.get("serial")
            result["name"] = pdata.get("name")

        pkey = next((k for k in pdata if k.endswith("_by_scope")), None)
        referencing = []
        if pkey:
            for block in pdata[pkey]:
                for policy in block.get("profiles", []):
                    if not _contains_role(policy, role_name):
                        continue
                    rules = _matched_rules(policy, role_name)
                    referencing.append({
                        "policy_name": policy.get("name"),
                        "policy_type": policy.get("type"),
                        "scope_type": block.get("scope_type"),
                        "scope_name": block.get("scope_name"),
                        "description": policy.get("description"),
                        "matched_rules": rules,
                    })

        result["policies_referencing"] = referencing
        if not attached and not referencing:
            result["message"] = (
                f"No policy is attached to or references role '{role_name}' at any "
                "scope. The role may be unused, or enforced outside Central (CLI)."
            )
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_policy_usage(serial_number: str, policy_name: str) -> str:
        """
        Show where a security/access policy is used (inverse of get_role_policies):
        the roles that attach it and the roles it targets, across the device's full
        scope hierarchy. Reports used_by_roles (roles whose policies[] include it,
        with position) and targets_roles (roles its own ADDRESS_ROLE rules act on).
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        - policy_name: exact policy name (e.g. 'allowall', 'logon-control')
        Returns the policy's scope(s), used_by_roles and targets_roles - to assess
        blast radius before editing/deleting, or to find unused policies. Reflects
        config intent in Central's hierarchy, NOT running config.
        """
        result = {
            "serial": None,
            "name": None,
            "policy_name": policy_name,
        }

        # used_by_roles: roles whose policies[] list includes this policy.
        used_by = []
        rdata = await fetch_config_hierarchy_data(auth, serial_number, "roles", "roles")
        if "error" not in rdata:
            result["serial"] = rdata.get("serial")
            result["name"] = rdata.get("name")
            rkey = next((k for k in rdata if k.endswith("_by_scope")), None)
            if rkey:
                for block in rdata[rkey]:
                    for role in block.get("profiles", []):
                        for p in role.get("policies") or []:
                            if p.get("name") == policy_name:
                                used_by.append({
                                    "role": role.get("name"),
                                    "position": p.get("position"),
                                    "scope_type": block.get("scope_type"),
                                    "scope_name": block.get("scope_name"),
                                })
        result["used_by_roles"] = used_by

        # The policy's own definition: locate it and collect roles it targets.
        pdata = await fetch_config_hierarchy_data(auth, serial_number, "policies", "policies")
        if "error" in pdata:
            return f"Error: {pdata['error']}"
        if result["serial"] is None:
            result["serial"] = pdata.get("serial")
            result["name"] = pdata.get("name")

        pkey = next((k for k in pdata if k.endswith("_by_scope")), None)
        defined_at = []
        targets = set()
        if pkey:
            for block in pdata[pkey]:
                for policy in block.get("profiles", []):
                    if policy.get("name") != policy_name:
                        continue
                    defined_at.append({
                        "scope_type": block.get("scope_type"),
                        "scope_name": block.get("scope_name"),
                        "policy_type": policy.get("type"),
                    })
                    _collect_roles(policy, targets)
        result["defined_at"] = defined_at
        result["targets_roles"] = sorted(targets)

        if not defined_at:
            result["note"] = (
                f"Policy '{policy_name}' was not found in the policies store for "
                "this device's scopes (it may be referenced but defined elsewhere)."
            )
        if not used_by and not targets:
            result["message"] = (
                f"No role attaches or is targeted by policy '{policy_name}'."
            )
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_unused_config(serial_number: str, config_type: str = "all") -> str:
        """
        Find configuration objects in a device's scope hierarchy not referenced by
        any other object - candidate orphans. Covers roles, policies, net-services.
        Required:
        - serial_number: device serial number or device name (e.g. 'Paris-Access2')
        Optional:
        - config_type: 'all' (default), 'roles', 'policies' or 'net-services'.
        Reference model (bidirectional): a role is 'used' if a policy rule targets
        it (ADDRESS_ROLE) OR it attaches a policy; a policy is 'used' if a role
        attaches it OR its rules target a role; a net-service is 'used' if a policy
        rule matches it. Returns defined names, unused (orphan) names and counts.
        CAVEATS: (1) the API does not expose role use via SSID/NAC or policy use via
        switch ports/profiles, so 'unused' objects may still be applied; (2)
        built-in/system objects (sys_* policies, default roles) appear unused by
        construction. Treat as candidates to review, NOT safe-to-delete. Reflects
        config intent in Central's hierarchy, NOT running config.
        """
        wanted = config_type.strip().lower()
        valid = {"all", "roles", "policies", "net-services"}
        if wanted not in valid:
            return to_json({"error": f"Unknown config_type '{config_type}'.",
                        "valid": sorted(valid)})

        # Load the three stores once.
        pol_data = await fetch_config_hierarchy_data(auth, serial_number, "policies", "policies")
        role_data = await fetch_config_hierarchy_data(auth, serial_number, "roles", "roles")
        ns_data = await fetch_config_hierarchy_data(auth, serial_number, "net-services", "net_services")

        # If every store failed to resolve, the device itself is unreachable /
        # unknown — surface an explicit error instead of an empty "0 orphans" report.
        errs = [d["error"] for d in (pol_data, role_data, ns_data) if "error" in d]
        if len(errs) == 3:
            return f"Error: {errs[0]}"

        pol_meta, pol_blocks = _parse_hierarchy(pol_data)
        role_meta, role_blocks = _parse_hierarchy(role_data)
        ns_meta, ns_blocks = _parse_hierarchy(ns_data)

        # Reference sets.
        referenced_roles: set = set()
        referenced_net_services: set = set()
        policies_that_target: set = set()  # policy 'used' if it targets any role
        for _b, profs in pol_blocks:
            for policy in profs:
                pname = policy.get("name")
                roles_here: set = set()
                _collect_roles(policy, roles_here)
                referenced_roles |= roles_here
                if pname and roles_here:
                    policies_that_target.add(pname)
                _collect_key_values(policy, "net-service", referenced_net_services)

        referenced_policies: set = set()
        defined_roles: set = set()
        roles_that_attach: set = set()  # role 'used' if it attaches any policy
        for _b, profs in role_blocks:
            for role in profs:
                rn = role.get("name")
                if rn:
                    defined_roles.add(rn)
                attached = [p for p in (role.get("policies") or []) if p.get("name")]
                if rn and attached:
                    roles_that_attach.add(rn)
                for p in attached:
                    referenced_policies.add(p["name"])

        # Bidirectional 'used' closure.
        used_roles = referenced_roles | roles_that_attach
        used_policies = referenced_policies | policies_that_target

        defined_policies = {
            p.get("name") for _b, profs in pol_blocks for p in profs if p.get("name")
        }
        defined_net_services = {
            n.get("name") for _b, profs in ns_blocks for n in profs if n.get("name")
        }

        meta = pol_meta or role_meta or ns_meta or {}
        result = {
            "serial": meta.get("serial"),
            "name": meta.get("name"),
            "config_type": wanted,
            "caveat": (
                "'used' is bidirectional (role: targeted OR attaches policies; "
                "policy: attached OR targets roles). Role assignment via SSID/NAC "
                "and policy application via switch ports are still not visible to "
                "the config API, and built-in sys_*/default objects may appear "
                "here by construction; review before deleting."
            ),
        }

        def _section(defined: set, referenced: set):
            unused = sorted(defined - referenced)
            return {
                "defined_count": len(defined),
                "unused_count": len(unused),
                "unused": unused,
            }

        if wanted in ("all", "roles"):
            result["roles"] = _section(defined_roles, used_roles)
        if wanted in ("all", "policies"):
            result["policies"] = _section(defined_policies, used_policies)
        if wanted in ("all", "net-services"):
            result["net_services"] = _section(defined_net_services, referenced_net_services)
        return to_json(result)
