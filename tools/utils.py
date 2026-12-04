# tools/utils.py

import contextvars
import re
import urllib.parse
import json
import asyncio
import ipaddress


class ODataValueError(ValueError):
    """Raised when a user-supplied OData filter value is not safe to send."""


# Single quote (the OData literal delimiter) and ASCII control characters are
# forbidden in a filter value. The upstream Aruba API does NOT honor OData
# quote-doubling ('') — it re-tokenizes inside the literal — so escaping cannot
# be trusted to neutralize an embedded quote. We therefore reject these
# characters outright instead of escaping them. A value with no quote/control
# char can never break out of the `field eq '<value>'` literal (the upstream
# validates it as a plain value), so this fully closes the injection surface.
_ODATA_FORBIDDEN = re.compile(r"['\x00-\x1f\x7f]")


def odata_quote(value) -> str:
    """
    Validate a value for safe inclusion inside an OData string literal
    (`field eq '<value>'`) and return it unchanged.

    Single quotes and control characters are rejected with a clear error, since
    the upstream API does not honor OData quote-doubling and would otherwise
    mis-parse an embedded quote (allowing filter bypass / injection). Use this
    for any user-controlled value interpolated into an OData filter.
    """
    s = str(value)
    if _ODATA_FORBIDDEN.search(s):
        raise ODataValueError(
            "Invalid filter value: single quotes and control characters are "
            "not allowed in a filter value."
        )
    return s


def clamp_limit(limit, default: int = 100, maximum: int = 1000) -> int:
    """
    Normalize a user-supplied `limit` to the range [1 .. maximum]. Non-integer or
    <= 0 values fall back to `default`. Prevents raw upstream 400s on limit=0,
    negative, or oversized values for list endpoints.
    """
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return default
    if n <= 0:
        return default
    return min(n, maximum)


DEVICE_FUNCTION_MAP = {
    "Access Switch":                 "ACCESS_SWITCH",
    "Aggregation Switch":            "AGG_SWITCH",
    "Core Switch":                   "CORE_SWITCH",
    "Campus Access Point":           "CAMPUS_AP",
    "Microbranch Access Point":      "MICROBRANCH_AP",
    "Mobility Gateway":              "MOBILITY_GW",
    "Branch Gateway":                "BRANCH_GW",
    "Bridge":                        "BRIDGE",
    "Hybrid Network Access Control": "HYBRID_NAC",
}

# Candidate config personas per deviceType. Used when a device has no resolved
# persona (deviceFunction '-', i.e. monitoring-only / not classified) so we can
# still show every config-assignment that could apply to that hardware class.
DEVICE_TYPE_PERSONAS = {
    "SWITCH":       ["ACCESS_SWITCH", "AGG_SWITCH", "CORE_SWITCH",
                     "AOSS_ACCESS_SWITCH", "AOSS_AGG_SWITCH", "AOSS_CORE_SWITCH"],
    "ACCESS_POINT": ["CAMPUS_AP", "MICROBRANCH_AP"],
    "GATEWAY":      ["MOBILITY_GW", "BRANCH_GW", "VPNC"],
    "BRIDGE":       ["BRIDGE"],
}

# Personas that carry global / shared / NAC profiles applying to all devices
# (e.g. auth-profiles, identity-stores, global policies). Always included so the
# effective view is complete.
GLOBAL_PERSONAS = ["SERVICE_PERSONA", "ALL"]


# Authoritative set of valid config device-function (persona) codes for write /
# assignment operations. Derived from the known persona constants so it stays in
# sync. Used to reject typos and generic values (SWITCH/AP/GATEWAY) before they
# reach the API.
VALID_DEVICE_FUNCTIONS = (
    set(DEVICE_FUNCTION_MAP.values())
    | {p for ps in DEVICE_TYPE_PERSONAS.values() for p in ps}
)


def validate_vlan_id(vlan_id):
    """
    Return None if `vlan_id` is a valid 802.1Q VLAN id (1-4094), else a clear
    error message. Guards write tools against raw upstream 400s on 0/4095/huge/
    non-numeric ids.
    """
    try:
        n = int(vlan_id)
    except (TypeError, ValueError):
        return f"Invalid VLAN ID '{vlan_id}': must be an integer between 1 and 4094."
    if not 1 <= n <= 4094:
        return f"Invalid VLAN ID {vlan_id}: must be between 1 and 4094."
    return None


def validate_device_function(device_function):
    """
    Return None if `device_function` is a recognized persona code, else a clear
    error listing the valid values. Rejects empty input and generic values like
    SWITCH / AP / GATEWAY that the assignment API does not accept.
    """
    if device_function in VALID_DEVICE_FUNCTIONS:
        return None
    return (
        f"Invalid device_function '{device_function}'. Must be one of: "
        f"{', '.join(sorted(VALID_DEVICE_FUNCTIONS))} "
        f"(do NOT use generic values like SWITCH, AP or GATEWAY)."
    )


def validate_trunk_ranges(ranges):
    """
    Return None if every entry in `ranges` is a valid VLAN id ('N') or VLAN range
    ('N-M') with 1 <= N <= M <= 4094, else a clear error message. Guards
    set_interface_trunk against raw upstream 400s on malformed/out-of-range trunk
    members (the native VLAN is bounds-checked separately).
    """
    if not isinstance(ranges, list):
        return "Invalid trunk_vlan_ranges: must be a list of '<vlan>' or '<lo>-<hi>' strings."
    for r in ranges:
        s = str(r).strip()
        if "-" in s:
            lo, _, hi = s.partition("-")
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                return f"Invalid trunk range '{r}': must be '<vlan>' or '<lo>-<hi>' with integers."
            if not (1 <= lo_i <= 4094 and 1 <= hi_i <= 4094):
                return f"Invalid trunk range '{r}': VLAN ids must be between 1 and 4094."
            if lo_i > hi_i:
                return f"Invalid trunk range '{r}': low bound must not exceed high bound."
        else:
            try:
                n = int(s)
            except ValueError:
                return f"Invalid trunk VLAN '{r}': must be an integer between 1 and 4094."
            if not 1 <= n <= 4094:
                return f"Invalid trunk VLAN '{r}': must be between 1 and 4094."
    return None


def validate_ssid_name(name):
    """
    Return None if `name` is a valid WLAN ESSID, else a clear error message.
    An ESSID is 1-32 characters and (per 802.11) must not contain control
    characters. Guards create/update_wlan_ssid before the request leaves.
    """
    if not isinstance(name, str) or not name.strip():
        return "ssid_name is required (1-32 characters)."
    if len(name) > 32:
        return "ssid_name must be at most 32 characters."
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in name):
        return "ssid_name must not contain control characters."
    return None


def validate_wpa_passphrase(passphrase):
    """
    Return None if `passphrase` is a valid WPA personal pre-shared key, else a
    clear error message. A WPA-PSK/SAE passphrase is 8-63 printable ASCII
    characters. Guards personal-mode SSIDs before the secret reaches the API.
    """
    if not isinstance(passphrase, str) or passphrase == "":
        return "passphrase is required for a personal (PSK/SAE) SSID."
    if not 8 <= len(passphrase) <= 63:
        return "passphrase must be between 8 and 63 characters."
    if any(ord(c) < 0x20 or ord(c) > 0x7e for c in passphrase):
        return "passphrase must contain only printable ASCII characters (0x20-0x7e)."
    return None


def validate_profile_name(name, label="name"):
    """
    Return None if `name` is a valid Aruba config profile name, else a clear
    error message. A profile name is 1-63 characters with no whitespace or
    control characters (Central rejects those). Guards library write tools
    (ntp/dns/...) before the request leaves.
    """
    if not isinstance(name, str) or not name.strip():
        return f"{label} is required (1-63 characters)."
    if len(name) > 63:
        return f"{label} must be at most 63 characters."
    if any(c.isspace() for c in name) or any(ord(c) < 0x20 or ord(c) == 0x7f for c in name):
        return f"{label} must not contain whitespace or control characters."
    return None


def validate_ipv4(addr, label="address"):
    """
    Return None if `addr` is a valid IPv4 address, else a clear error message.
    Guards ntp/dns/server write tools against raw upstream 400s on malformed IPs.
    """
    if not isinstance(addr, str) or not addr.strip():
        return f"{label} is required."
    try:
        ipaddress.IPv4Address(addr.strip())
    except ValueError:
        return f"Invalid {label} '{addr}': must be a valid IPv4 address."
    return None


def validate_port_profile_name(name, label="name"):
    """
    Return None if `name` is a valid switch port-profile / interface-profile name,
    else a clear error message. Unlike validate_profile_name, this ALLOWS spaces
    (Central has built-in profiles like 'Access-switch profile'); it only enforces
    1-63 characters and forbids control characters. Guards port-profile write tools.
    """
    if not isinstance(name, str) or not name.strip():
        return f"{label} is required (1-63 characters)."
    if len(name) > 63:
        return f"{label} must be at most 63 characters."
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in name):
        return f"{label} must not contain control characters."
    return None


def validate_port_range(rng, label="port_range"):
    """
    Return None if `rng` is a valid switch port or port range, else a clear error
    message. A value is a single port ('5') or an inclusive range ('1-12') of
    positive integers with low <= high. Guards interface-profile port-map edits
    against malformed port references before the request leaves.
    """
    if not isinstance(rng, str) or not rng.strip():
        return f"{label} is required (e.g. '5' or '1-12')."
    s = rng.strip()
    if "-" in s:
        lo, _, hi = s.partition("-")
        try:
            lo_i, hi_i = int(lo), int(hi)
        except ValueError:
            return f"Invalid {label} '{rng}': must be '<port>' or '<lo>-<hi>' with integers."
        if lo_i < 1 or hi_i < 1:
            return f"Invalid {label} '{rng}': port numbers must be positive."
        if lo_i > hi_i:
            return f"Invalid {label} '{rng}': low bound must not exceed high bound."
    else:
        try:
            n = int(s)
        except ValueError:
            return f"Invalid {label} '{rng}': must be a port number or '<lo>-<hi>' range."
        if n < 1:
            return f"Invalid {label} '{rng}': port number must be positive."
    return None


async def resolve_scope_and_persona(auth, identifier: str):
    """
    Resolve scope_id and persona from serial number or device name.
    Tries serialNumber first, then deviceName.
    """
    # Try serial number first
    data = await auth.get(
        "/network-monitoring/v1/device-inventory",
        params={"filter": f"serialNumber eq '{odata_quote(identifier.strip())}'"}
    )
    devices = data.get("items", [])

    # Fallback to deviceName
    if not devices:
        data = await auth.get(
            "/network-monitoring/v1/device-inventory",
            params={"filter": f"deviceName eq '{odata_quote(identifier.strip())}'"}
        )
        devices = data.get("items", [])

    if not devices:
        return None, None, None, f"Device '{identifier}' not found (tried serial and name)."

    # If multiple results (stack), take the first with a scopeId
    device = None
    for d in devices:
        if d.get("scopeId"):
            device = d
            break
    if not device:
        return None, None, None, f"No scopeId found for device '{identifier}'."

    scope_id = device.get("scopeId")
    persona = DEVICE_FUNCTION_MAP.get(device.get("deviceFunction", ""), "")
    # persona may stay "" when the inventory deviceFunction is '-' (the device is
    # not classified by Central, e.g. VPNCs, branch gateways, some switches).
    # This is NOT an error: GET config endpoints accept an omitted device-function
    # (the API derives the persona from the scope). Write tools must guard against
    # an empty persona explicitly before sending a request.
    return scope_id, persona, device, None


async def resolve_device_serial(auth, identifier: str):
    """
    Resolve a device identifier (serial number OR device name) to its serial
    number. Returns (serial, err). Lets monitoring tools that build a
    /switches/{serial} style URL accept a friendly device name like other tools.
    """
    device, err = await resolve_device_record(auth, identifier)
    if err:
        return None, err
    return device.get("serialNumber", (identifier or "").strip()), None


async def resolve_device_records(auth, identifier: str):
    """
    Resolve a device identifier (serial number OR device name) to ALL the
    matching device-inventory records. Returns (records, err). Tries an exact
    serialNumber match, then exact deviceName, then a case-insensitive deviceName
    scan (the API filter is case-sensitive and rejects tolower()). A name can
    match several records (stack members, or distinct devices named alike), so
    tools that act on a device can detect and refuse an ambiguous name.
    """
    ident = (identifier or "").strip()
    for field in ("serialNumber", "deviceName"):
        data = await auth.get(
            "/network-monitoring/v1/device-inventory",
            params={"filter": f"{field} eq '{odata_quote(ident)}'"}
        )
        items = data.get("items", [])
        if items:
            return items, None

    data = await auth.get(
        "/network-monitoring/v1/device-inventory",
        params={"limit": 1000}
    )
    low = ident.lower()
    items = [d for d in data.get("items", [])
             if (d.get("deviceName") or "").lower() == low]
    if items:
        return items, None

    return None, f"Device '{identifier}' not found (tried serial and name)."


async def resolve_device_record(auth, identifier: str):
    """
    Resolve a device identifier (serial number OR device name) to its full
    device-inventory record (the first match). Returns (device, err).
    """
    records, err = await resolve_device_records(auth, identifier)
    if err:
        return None, err
    return records[0], None


# deviceType -> human label for clear "wrong device type" messages.
_DEVICE_TYPE_LABELS = {
    "SWITCH": "switch",
    "ACCESS_POINT": "access point",
    "GATEWAY": "gateway",
    "BRIDGE": "bridge",
}


async def resolve_device_typed(auth, identifier: str, expected_type: str):
    """
    Resolve a device identifier (serial OR name) AND enforce its deviceType.
    Returns (serial, err). If the device is found but is the wrong type, returns
    a clear "Device 'X' is a <type>, not a <expected>." error instead of letting
    a type-specific endpoint return a 404 or a misleading empty/foreign payload.
    """
    device, err = await resolve_device_record(auth, identifier)
    if err:
        return None, err
    actual = device.get("deviceType", "")
    if actual != expected_type:
        want = _DEVICE_TYPE_LABELS.get(expected_type, expected_type.lower())
        got = _DEVICE_TYPE_LABELS.get(actual, actual or "unknown type")
        a_got = "an" if got[:1].lower() in "aeiou" else "a"
        a_want = "an" if want[:1].lower() in "aeiou" else "a"
        return None, f"Device '{identifier}' is {a_got} {got}, not {a_want} {want}."
    return device.get("serialNumber", (identifier or "").strip()), None



def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lower-case colon-separated form
    (aa:bb:cc:dd:ee:ff). Accepts colon, hyphen, dotted (Cisco aaaa.bbbb.cccc),
    bare (aabbccddeeff) and mixed-case input, plus the 'tpd_<mac>' serial form
    returned for unmanaged neighbours. Returns the trimmed input unchanged if it
    does not contain exactly 12 hex digits (let the API surface its own error)."""
    cleaned = (mac or "").strip()
    if cleaned.lower().startswith("tpd_"):
        cleaned = cleaned[4:]
    hex_only = "".join(c for c in cleaned if c in "0123456789abcdefABCDEF").lower()
    if len(hex_only) == 12:
        return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2))
    return (mac or "").strip()


def is_wireless_capable(device) -> bool:
    """
    True if the device can broadcast WLAN SSIDs (an access point). Switches and
    gateways are not wireless-capable, so WLAN-SSID profiles assigned to a shared
    site/org scope do not actually apply to them. Used to avoid surfacing WLAN
    config on non-AP devices that merely sit in the same scope as APs.
    """
    dtype = (device or {}).get("deviceType", "")
    persona = DEVICE_FUNCTION_MAP.get((device or {}).get("deviceFunction", ""), "")
    return dtype == "ACCESS_POINT" or persona in ("CAMPUS_AP", "MICROBRANCH_AP")


CONFIG_API_BASE = "/network-config/v1alpha1"
# Scope management (sites, site-collections, hierarchy) is served under v1;
# the v1alpha1 variants are deprecated and now return 400 upstream.
SCOPE_API_BASE = "/network-config/v1"
HIERARCHY_API_BASE = SCOPE_API_BASE


async def _scope_chain(auth, scope_id):
    """Return the hierarchy chain (device -> site -> collection -> org) for a device scope."""
    data = await auth.get(
        f"{HIERARCHY_API_BASE}/hierarchy",
        params={"id": scope_id, "type": "device"},
    )
    items = data.get("items", [])
    return items[0].get("hierarchy", []) if items else []


def _extract_profiles(data):
    """
    Extract the profile list from a config-API response. Endpoints wrap their list
    under different keys: 'profile' (dns/ntp/aaa-profile/...), 'server-group'
    (server-groups), 'auth-server' (auth-servers), etc. The response is
    {<list-key>: [...], 'metadata': {...}}, so return the first list value that is
    not metadata.
    """
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("profile"), list):
        return data["profile"]
    for key, value in data.items():
        if key == "metadata":
            continue
        if isinstance(value, list):
            return value
    return []


# Field-name heuristics for masking credentials before returning them to the LLM.
# Keys whose name marks the field (or everything nested under it) as a secret:
_SECRET_CONTAINER_HINTS = (
    "secret", "password", "passphrase", "psk", "pre-shared", "private-key",
)
# Leaf keys that always hold a secret value regardless of context:
_SECRET_VALUE_KEYS = {"plaintext-value", "ciphertext-value", "encrypted-value", "cipher-text"}
# Keys that look secret-ish but are metadata and must stay visible:
_SECRET_META_KEYS = {
    "secret-type", "key-id", "key-type", "key-name", "key-index", "key-slot",
    "key-management", "key-format", "key-version", "public-key", "keyword",
    "type", "version", "format", "id",
}
_SECRET_MASK = "***"
# A bare 'community' leaf holds an SNMP community string (a credential), EXCEPT in
# BGP config where 'community' holds a public routing community (e.g. '65000:100'
# or a well-known keyword). Mask the former, keep the latter.
_BGP_COMMUNITY_RE = re.compile(
    r"^(\d+(:\d+)?|internet|no-export|no-advertise|local-as|none|additive)$", re.I
)


def _redact_snmp_receiver(v: str) -> str:
    """
    Mask the community/receiver-name segment of an SNMP trap-receiver descriptor
    'host~port~version~receiver-name~vrf' while keeping the host/port/version/vrf
    context visible.
    """
    parts = v.split("~")
    if len(parts) == 5:
        parts[3] = _SECRET_MASK
        return "~".join(parts)
    return _SECRET_MASK


def _contains_secret_token(kl: str) -> bool:
    """
    True if a secret hint appears in the key name as a whole token (delimited by
    start/end or a non-alphanumeric char). Token matching avoids false positives
    like 'psk' inside 'mpsk' (Multi-PSK, a feature name) or 'key' inside 'monkey'.
    """
    for h in _SECRET_CONTAINER_HINTS:
        if re.search(r"(?<![a-z0-9])" + re.escape(h) + r"(?![a-z0-9])", kl):
            return True
    return False


def _key_is_secret(kl: str) -> bool:
    if kl in _SECRET_META_KEYS:
        return False
    # '*-policy' names a policy type (e.g. 'password-policy: ALPHANUMERIC'); it is
    # metadata, not a credential value.
    if kl.endswith("-policy"):
        return False
    if kl in _SECRET_VALUE_KEYS:
        return True
    if _contains_secret_token(kl):
        return True
    # treat a bare/credential 'key' as secret, but not the metadata variants above
    return kl == "key" or kl.endswith("-key") or kl.endswith("_key")


def _collapse_pem(v):
    """
    Replace a verbose PEM block (certificate or, defensively, any key material) with
    a short placeholder. PEM certificates are public, but dumping multi-KB base64
    blobs into the LLM context is wasteful; collapsing also prevents accidentally
    leaking private-key PEM that slipped past the key-name check.
    """
    if isinstance(v, str) and "-----BEGIN" in v:
        kind = "PRIVATE KEY" if "PRIVATE KEY" in v else "certificate"
        return f"<PEM {kind} omitted ({len(v)} chars)>"
    return v


def redact_secrets(obj, under_secret: bool = False):
    """
    Recursively mask credential values (RADIUS/TACACS shared secrets, passwords,
    pre-shared keys, vault plaintext-value references, ...). Returns a new
    structure; the input is not mutated. Principle of least exposure: metadata
    such as 'secret-type' stays visible, only the actual secret value is masked.
    Anything nested under a secret-named key is masked unless it is known metadata.
    """
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            key_secret = _key_is_secret(kl)
            if isinstance(v, (dict, list)):
                out[k] = redact_secrets(v, under_secret or key_secret)
            else:
                # SNMP community strings (and their echo in trap-receiver
                # descriptors) are credentials and must be masked like other
                # secrets, but a BGP 'community' value is public routing data.
                if kl == "community" and isinstance(v, str) and v and not _BGP_COMMUNITY_RE.match(v):
                    out[k] = _SECRET_MASK
                    continue
                if kl == "receiver-name" and isinstance(v, str) and v:
                    out[k] = _SECRET_MASK
                    continue
                if kl == "host-port-version-receiver-name-vrf" and isinstance(v, str) and "~" in v:
                    out[k] = _redact_snmp_receiver(v)
                    continue
                mask = key_secret or (under_secret and kl not in _SECRET_META_KEYS)
                if mask and v not in (None, "", False):
                    out[k] = _SECRET_MASK
                else:
                    out[k] = _collapse_pem(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets(i, under_secret) for i in obj]
    return obj


async def fetch_config_hierarchy_data(auth, serial_number: str, endpoint: str, label: str) -> dict:
    """
    Same as fetch_config_hierarchy but returns a dict instead of its string
    representation. Internal helper so correlation tools can consume the structure
    directly without re-parsing. On failure returns {"error": <message>}.
    """
    try:
        scope_id, _persona, device, err = await resolve_scope_and_persona(auth, serial_number)
        if err:
            return {"error": err}

        chain = await _scope_chain(auth, scope_id)
        if not chain:
            chain = [{"scopeId": scope_id, "scopeType": "device",
                      "scopeName": device.get("deviceName")}]

        # Read every scope level concurrently (device/site/collection/org)
        # instead of sequentially; gather preserves order so the hierarchy stays
        # top-down. A failed scope read yields None and is skipped.
        async def _fetch_scope(node):
            try:
                return await auth.get(
                    f"{CONFIG_API_BASE}/{endpoint}",
                    params={"view-type": "LOCAL", "scope-id": node.get("scopeId")},
                )
            except Exception:
                return None

        scope_data = await asyncio.gather(*[_fetch_scope(n) for n in chain])
        by_scope = []
        for node, data in zip(chain, scope_data):
            if data is None:
                continue
            st = node.get("scopeType")
            sn = node.get("scopeName") or ("global" if st == "org" else "")
            profiles = _extract_profiles(data)
            if profiles:
                by_scope.append({
                    "scope_type": st,
                    "scope_name": sn,
                    "scope_id":   node.get("scopeId"),
                    "profiles":   redact_secrets(profiles),
                })

        base = {
            "serial": device.get("serialNumber"),
            "name":   device.get("deviceName"),
        }
        if not by_scope:
            base["message"] = (
                f"No {label} configured at any scope (device/site/collection/org) "
                f"in Aruba Central."
            )
            base[label] = []
        else:
            base[f"{label}_by_scope"] = by_scope
        return base
    except Exception as e:
        return {"error": str(e)}


async def fetch_config_hierarchy(auth, serial_number: str, endpoint: str, label: str) -> str:
    """
    Resolve a device, then read a config-API endpoint at EVERY scope level of its
    hierarchy (device, site, site-collection, org) with view-type=LOCAL, and
    return the profiles found at each level.

    Config in New Central is defined per scope and inherited down the hierarchy:
    a profile defined at the org/global scope applies to all devices, while a
    device-scope profile is local to that device. Reading only the device scope
    misses inherited (e.g. global) configuration, so this walks the whole chain.

    IMPORTANT: this reflects the configuration intent stored in Aruba Central's
    hierarchy, NOT the device running/operational config. Configuration applied
    outside Central (e.g. via device CLI) does not appear here. device-function is
    intentionally omitted: the API derives the persona from the scope, which also
    makes this work for devices Central does not classify (deviceFunction '-').
    """
    data = await fetch_config_hierarchy_data(auth, serial_number, endpoint, label)
    if isinstance(data, dict) and "error" in data:
        return f"Error: {data['error']}"
    return to_json(data)

def to_json(obj) -> str:
    """Serialize a tool result as strict JSON (double quotes, null,
    true/false) so callers can json.loads() it. Non-serializable
    values fall back to their string form."""
    return json.dumps(obj, ensure_ascii=False, default=str)


def path_seg(value) -> str:
    """URL-encode a single path segment so a user-controlled identifier
    cannot escape it (path traversal / endpoint confusion). Legitimate ids
    (serials, numeric scope ids, profile names) contain no reserved chars
    and pass through unchanged."""
    return urllib.parse.quote(str(value).strip(), safe="")


# Per-tool-call collector of field names that select_fields could not
# resolve; mcp_app reports them to the client instead of dropping them
# silently.
UNKNOWN_FIELDS = contextvars.ContextVar("unknown_fields", default=None)

# Generic names a user (or an LLM) uses for "the time of this record".
_TIME_ALIASES = {"timestamp", "time", "date", "datetime", "when", "ts"}
_TIME_KEY_RE = re.compile(r"(_at|At|_on|timestamp|Timestamp|_time|Time)$")


def _norm_field(name):
    return str(name).lower().replace("_", "").replace("-", "")


def select_fields(items, fields):
    """Restrict each dict in `items` to the comma-separated `fields` (if given).
    Matching is case / underscore insensitive (timeAt == time_at) and generic
    time names ('timestamp', 'time', 'date'...) select the record's
    timestamp fields (created_at, timeAt, last_seen_at...). Names matching no
    field of any item are reported through UNKNOWN_FIELDS. Empty `fields`
    returns items unchanged. If NONE of the requested fields exist in an item
    (e.g. the tool nests its records one level deeper, like stack members),
    that item is returned unchanged so data is never silently dropped.
    Non-dict items pass through untouched."""
    if not fields or not str(fields).strip():
        return items
    keep = [f.strip() for f in str(fields).split(",") if f.strip()]
    if not keep:
        return items
    out, matched, seen_keys = [], set(), set()
    for it in items:
        if not isinstance(it, dict):
            out.append(it)
            continue
        seen_keys.update(it)
        by_norm = {_norm_field(k): k for k in it}
        picked = {}
        for f in keep:
            real = by_norm.get(_norm_field(f))
            if real is not None:
                picked[real] = it[real]
                matched.add(f)
            elif f.lower() in _TIME_ALIASES:
                for k in it:
                    if _TIME_KEY_RE.search(k):
                        picked[k] = it[k]
                        matched.add(f)
        out.append(picked if picked else it)
    collector = UNKNOWN_FIELDS.get()
    if collector is not None and seen_keys:
        for f in keep:
            if f not in matched:
                collector["unknown"].append(f)
        collector["available"].update(seen_keys)
    return out


def is_missing_object_error(exc) -> bool:
    """True when a PATCH failed only because the (LOCAL) object does not exist
    yet, i.e. a POST is the right fallback. Any other error (403, 429, 5xx,
    validation...) must be surfaced, not masked by a create."""
    status = getattr(exc, "status_code", None)
    detail = str(getattr(exc, "detail", "") or exc).lower()
    if status == 404:
        return True
    return status == 400 and ("not exist" in detail or "doesn't exist" in detail
                              or "does not exist" in detail or "not found" in detail)
