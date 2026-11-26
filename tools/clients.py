from datetime import datetime, timezone
from tools.utils import select_fields
from tools.utils import path_seg
from mcp.types import ToolAnnotations
from tools.utils import to_json

from mcp.server.fastmcp import FastMCP
from auth import CentralAuth
from tools.utils import normalize_mac, odata_quote, clamp_limit, ODataValueError


def _to_rfc3339(ts: str) -> str:
    """Normalize a user-supplied timestamp to RFC 3339 (the format the API
    requires). Accepts epoch seconds/ms, date-only, space-separated datetimes,
    and values missing the trailing 'Z'. Returns the input unchanged if it can't
    be parsed (let the API surface its own error)."""
    if not ts:
        return ts
    s = ts.strip()
    # Epoch seconds (10 digits) or milliseconds (13 digits).
    if s.isdigit():
        val = int(s)
        if len(s) >= 13:
            val //= 1000
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Date only -> midnight UTC.
    if len(s) == 10 and s.count("-") == 2:
        return f"{s}T00:00:00Z"
    # Space-separated date/time -> 'T'.
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    # Missing timezone designator -> assume UTC.
    if "T" in s and not (s.endswith("Z") or "+" in s[10:] or s[10:].count("-") > 0):
        s = f"{s}Z"
    return s


def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_clients(
        site_name: str = "",
        site_id: str = "",
        serial_number: str = "",
        connection_type: str = "",
        status: str = "Connected",
        wlan_name: str = "",
        vlan_id: str = "",
        role: str = "",
        sort: str = "",
        limit: int = 100,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of clients from Aruba Central.
        Optional filters:
        - site_name: filter by site name
        - site_id: filter by site ID
        - serial_number: filter by device serial number
        - connection_type: Wired or Wireless
        - status: Connected (default) or Failed
        - wlan_name: filter by SSID name
        - vlan_id: filter by VLAN ID
        - role: filter by client role
        - sort: sort field + direction (e.g. 'clientName ASC')
        - limit: max number of clients (1-1000, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        """
        # The API rejects limit outside [1..1000] with a raw 400. Normalize:
        # a non-positive or invalid value falls back to the default (100); larger
        # values are capped at the API maximum (1000).
        params = {"limit": clamp_limit(limit, maximum=1000)}
        if site_name:
            params["site-name"] = site_name
        if site_id:
            params["site-id"] = site_id
        if serial_number:
            params["serial-number"] = serial_number
        if sort:
            params["sort"] = sort
        filters = []
        try:
            if status:
                filters.append(f"status eq '{odata_quote(status)}'")
            if wlan_name:
                filters.append(f"wlanName eq '{odata_quote(wlan_name)}'")
        except ODataValueError as e:
            return f"Error: {str(e)}"
        # NOTE: connectionType / vlanId / role are NOT filtered server-side. The
        # API rejects `clientConnectionType eq 'Wired'`, `vlanId eq '83'` (numeric
        # quoted) and `role eq '...'` with a 400, so we filter these client-side
        # below instead.
        if filters:
            params["filter"] = " and ".join(filters)

        data = await auth.get("/network-monitoring/v1/clients", params=params)
        clients = data.get("items", [])
        # Client-side filtering for fields the API filter does not support.
        if connection_type:
            ct = connection_type.strip().lower()
            clients = [c for c in clients
                       if str(c.get("clientConnectionType", "")).lower() == ct]
        if vlan_id:
            clients = [c for c in clients if str(c.get("vlanId")) == str(vlan_id)]
        if role:
            clients = [c for c in clients if c.get("role") == role]
        result = {
            "total": len(clients) if (connection_type or vlan_id or role) else data.get("total", 0),
            "returned": len(clients),
            "clients": select_fields([{
                "name": c.get("clientName"),
                "mac": c.get("macAddress"),
                "ip": c.get("ipv4") or c.get("ipv6"),
                "status": c.get("status"),
                "type": c.get("clientConnectionType"),
                "site": c.get("siteName"),
                "device": c.get("connectedTo"),
                "port": c.get("port"),
                "wlan": c.get("wlanName"),
                "vlan_id": c.get("vlanId"),
                "vlan_name": c.get("vlanName"),
                "role": c.get("role"),
                "os": c.get("clientOperatingSystem"),
                "vendor": c.get("clientVendor"),
                "function": c.get("clientFunction"),
                "hostname": c.get("hostName"),
                "connected_at": c.get("connectedAt"),
            } for c in clients], fields)
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_onboarding_score(
        start_at: str = "",
        end_at: str = ""
    ) -> str:
        """
        Retrieve the wireless client onboarding score from Aruba Central.
        Returns the overall onboarding success score and a per-stage breakdown
        across the four connection stages a client goes through:
        Association, Authentication, DHCP and DNS. A low stage score points to
        where clients most often fail to get on the network.
        Optional:
        - start_at: start timestamp RFC 3339 (e.g. 2026-06-24T00:00:00Z)
        - end_at: end timestamp RFC 3339 (e.g. 2026-07-01T00:00:00Z)
        With no window the API returns its default recent window.
        NOTE: this is a TENANT-WIDE score. The endpoint does NOT support
        per-SSID, per-site or per-device filtering (those filters are ignored
        upstream), so the score cannot be scoped to or excluded by SSID.
        """
        params = {}
        norm_start = _to_rfc3339(start_at) if start_at else ""
        norm_end = _to_rfc3339(end_at) if end_at else ""
        if norm_start and norm_end:
            try:
                ds = datetime.fromisoformat(norm_start.replace("Z", "+00:00"))
                de = datetime.fromisoformat(norm_end.replace("Z", "+00:00"))
                if ds >= de:
                    return ("Error: invalid time window (start_at must be before "
                            f"end_at). Got start={norm_start}, end={norm_end}.")
            except ValueError:
                pass  # let the API surface a format error
        if norm_start:
            params["start-at"] = norm_start
        if norm_end:
            params["end-at"] = norm_end

        data = await auth.get(
            "/network-monitoring/v1/client-onboarding-score", params=params
        )
        stage_labels = {
            "assoc": "Association",
            "auth": "Authentication",
            "dhcp": "DHCP",
            "dns": "DNS",
        }
        stages = [{
            "stage": it.get("stage"),
            "label": stage_labels.get(it.get("stage"), it.get("stage")),
            "score": it.get("score"),
            "score_percentage": it.get("scorePercentage"),
        } for it in (data.get("items") or [])]
        result = {
            "overall_score": data.get("overallScore"),
            "stage_count": data.get("count"),
            "type": data.get("type"),
            "stages": stages,
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_onboarding_stage_count(
        field: str = "topwlans",
        stage: str = "",
        status: str = "FAILED",
        start_at: str = "",
        end_at: str = "",
        site_id: str = "",
        view_type: str = ""
    ) -> str:
        """
        Top onboarding counts grouped by a field, per stage and status. Unlike
        get_client_onboarding_score (a single tenant score), this breaks the
        onboarding funnel down by a dimension - most usefully by SSID.
        Params:
        - field: grouping dimension. One of:
            topwlans (SSID/ESSID), topclients (client MAC),
            topaccessdevices (AP MAC), band (radio band),
            topreasons (failure reason), topservers (auth/dhcp/dns server).
          Default 'topwlans'.
        - stage: assoc | auth | dhcp | dns. Omit to get all four stages.
        - status: FAILED (default), SUCCESS or DELAY (success but slow).
        - start_at / end_at: RFC 3339 timestamps. Default window is 3 hours.
        - site_id: optional site scope; omit for tenant-wide.
        - view_type: DEFAULT, BY_CLIENT or BY_ATTEMPTS.
        Returns, per stage, the TOP-N groups (e.g. top SSIDs) with their count.
        NOTE: only the top entries per stage are returned (not every SSID). To
        derive a per-SSID success rate, call once with status=SUCCESS and once
        with status=FAILED and combine by (stage, value).
        """
        valid_field = {"topwlans", "topclients", "topaccessdevices",
                       "band", "topreasons", "topservers"}
        valid_stage = {"assoc", "auth", "dhcp", "dns"}
        valid_status = {"FAILED", "SUCCESS", "DELAY"}
        valid_view = {"DEFAULT", "BY_CLIENT", "BY_ATTEMPTS"}
        f = (field or "topwlans").strip()
        if f not in valid_field:
            return (f"Error: invalid field '{field}'. Valid: "
                    + ", ".join(sorted(valid_field)) + ".")
        params = {"field": f}
        if stage:
            s = stage.strip().lower()
            if s not in valid_stage:
                return (f"Error: invalid stage '{stage}'. Valid: "
                        + ", ".join(sorted(valid_stage)) + ".")
            params["stage"] = s
        if status:
            st = status.strip().upper()
            if st not in valid_status:
                return (f"Error: invalid status '{status}'. Valid: "
                        + ", ".join(sorted(valid_status)) + ".")
            params["status"] = st
        if view_type:
            vt = view_type.strip().upper()
            if vt not in valid_view:
                return (f"Error: invalid view_type '{view_type}'. Valid: "
                        + ", ".join(sorted(valid_view)) + ".")
            params["view-type"] = vt
        if site_id:
            params["site-id"] = site_id
        norm_start = _to_rfc3339(start_at) if start_at else ""
        norm_end = _to_rfc3339(end_at) if end_at else ""
        if norm_start and norm_end:
            try:
                ds = datetime.fromisoformat(norm_start.replace("Z", "+00:00"))
                de = datetime.fromisoformat(norm_end.replace("Z", "+00:00"))
                if ds >= de:
                    return ("Error: invalid time window (start_at must be before "
                            f"end_at). Got start={norm_start}, end={norm_end}.")
            except ValueError:
                pass  # let the API surface a format error
        if norm_start:
            params["start-at"] = norm_start
        if norm_end:
            params["end-at"] = norm_end

        data = await auth.get(
            "/network-monitoring/v1/client-onboarding-stage/count", params=params
        )
        stages = [{
            "stage": grp.get("type"),
            "entries": [{
                "value": it.get("value"),
                "count": it.get("count"),
            } for it in (grp.get("data") or [])],
        } for grp in (data.get("items") or [])]
        result = {
            "field": f,
            "status": params.get("status", "FAILED"),
            "result_type": data.get("type"),
            "stages": stages,
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_onboarding_reasons(
        stage: str = "",
        status: str = "FAILED",
        start_at: str = "",
        end_at: str = "",
        site_id: str = "",
        view_type: str = ""
    ) -> str:
        """
        Top onboarding failure/delay reasons per stage. Explains WHY clients fail
        or are slow to onboard at each stage (association, auth, DHCP, DNS).
        Params:
        - stage: assoc | auth | dhcp | dns. Omit to get all four stages.
        - status: FAILED (default) or DELAY (successful but slow).
        - start_at / end_at: RFC 3339 timestamps. Default window is 3 hours.
        - site_id: optional site scope; omit for tenant-wide.
        - view_type: DEFAULT, BY_CLIENT or BY_ATTEMPTS.
        Returns, per stage, an ordered list of the top human-readable reasons.
        """
        valid_stage = {"assoc", "auth", "dhcp", "dns"}
        valid_status = {"FAILED", "DELAY"}
        valid_view = {"DEFAULT", "BY_CLIENT", "BY_ATTEMPTS"}
        params = {}
        if stage:
            s = stage.strip().lower()
            if s not in valid_stage:
                return (f"Error: invalid stage '{stage}'. Valid: "
                        + ", ".join(sorted(valid_stage)) + ".")
            params["stage"] = s
        if status:
            st = status.strip().upper()
            if st not in valid_status:
                return (f"Error: invalid status '{status}'. Valid: "
                        + ", ".join(sorted(valid_status)) + ".")
            params["status"] = st
        if view_type:
            vt = view_type.strip().upper()
            if vt not in valid_view:
                return (f"Error: invalid view_type '{view_type}'. Valid: "
                        + ", ".join(sorted(valid_view)) + ".")
            params["view-type"] = vt
        if site_id:
            params["site-id"] = site_id
        norm_start = _to_rfc3339(start_at) if start_at else ""
        norm_end = _to_rfc3339(end_at) if end_at else ""
        if norm_start:
            params["start-at"] = norm_start
        if norm_end:
            params["end-at"] = norm_end

        data = await auth.get(
            "/network-monitoring/v1/client-onboarding-stage/reasons", params=params
        )
        stages = [{
            "stage": grp.get("type"),
            "reasons": grp.get("reasons") or [],
        } for grp in (data.get("items") or [])]
        result = {
            "status": params.get("status", "FAILED"),
            "result_type": data.get("type"),
            "stages": stages,
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_onboarding_stage_export(
        stage: str = "",
        start_at: str = "",
        end_at: str = "",
        site_id: str = "",
        view_type: str = ""
    ) -> str:
        """
        Per-stage onboarding funnel export: totals (attempts/success/failures/
        delays) plus the top-5 failed and delayed dimensions (SSIDs, clients,
        access points, bands, reasons, DHCP/DNS/auth servers) for each stage.
        A one-call root-cause view of the onboarding funnel.
        Params:
        - stage: assoc | auth | dhcp | dns. Omit to get all four stages.
        - start_at / end_at: RFC 3339 timestamps. Default window is 3 hours.
        - site_id: optional site scope; omit for tenant-wide.
        - view_type: DEFAULT, BY_CLIENT or BY_ATTEMPTS.
        Returns per stage: summary counts + failed/delay top dimensions.
        """
        valid_stage = {"assoc", "auth", "dhcp", "dns"}
        valid_view = {"DEFAULT", "BY_CLIENT", "BY_ATTEMPTS"}
        params = {}
        if stage:
            s = stage.strip().lower()
            if s not in valid_stage:
                return (f"Error: invalid stage '{stage}'. Valid: "
                        + ", ".join(sorted(valid_stage)) + ".")
            params["stage"] = s
        if view_type:
            vt = view_type.strip().upper()
            if vt not in valid_view:
                return (f"Error: invalid view_type '{view_type}'. Valid: "
                        + ", ".join(sorted(valid_view)) + ".")
            params["view-type"] = vt
        if site_id:
            params["site-id"] = site_id
        norm_start = _to_rfc3339(start_at) if start_at else ""
        norm_end = _to_rfc3339(end_at) if end_at else ""
        if norm_start:
            params["start-at"] = norm_start
        if norm_end:
            params["end-at"] = norm_end

        data = await auth.get(
            "/network-monitoring/v1/client-onboarding-stage/export", params=params
        )

        def _dims(d):
            return {
                "ssids": d.get("wlans") or [],
                "clients": d.get("clients") or [],
                "access_devices": d.get("accessDevice") or [],
                "bands": d.get("band") or [],
                "reasons": d.get("topReasons") or [],
                "dhcp_servers": d.get("dhcpTopServers") or [],
                "dns_servers": d.get("dnsTopServers") or [],
                "auth_servers": d.get("authTopServers") or [],
            }

        stages = []
        for grp in (data.get("items") or []):
            summary, failed, delay = {}, {}, {}
            for d in (grp.get("data") or []):
                t = d.get("type")
                if t == "SUMMARY":
                    summary = {
                        "attempts": d.get("attempts"),
                        "success": d.get("success"),
                        "failures": d.get("failures"),
                        "delays": d.get("delays"),
                    }
                elif t == "FAILED":
                    failed = _dims(d)
                elif t == "DELAY":
                    delay = _dims(d)
            stages.append({
                "stage": grp.get("type"),
                "summary": summary,
                "failed": failed,
                "delay": delay,
            })
        return to_json({"stages": stages})

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_clients_trend(
        site_name: str = "",
        site_id: str = "",
        serial_number: str = "",
        group_by: str = "TYPE",
        client_type: str = "ALL",
        start_at: str = "",
        end_at: str = ""
    ) -> str:
        """
        Retrieve clients trend over a time range from Aruba Central.
        - site_name: filter by site name
        - site_id: filter by site ID
        - serial_number: filter by device serial number
        - group_by: TYPE, ROLE, VLAN, WLAN, RADIO, SECURITY, PROTOCOL (default TYPE)
        - client_type: ALL, WIRELESS or WIRED (default ALL)
        - start_at: start timestamp RFC 3339 (e.g. 2026-05-01T00:00:00Z)
        - end_at: end timestamp RFC 3339 (e.g. 2026-05-09T00:00:00Z)
        Interval between start_at and end_at must be <= 1 month.
        """
        gb = (group_by or "").strip().upper()
        ct = (client_type or "").strip().upper()
        if gb == "RADIO" and ct != "WIRELESS":
            return ("Error: group_by=RADIO requires client_type=WIRELESS "
                    "(radios only apply to wireless clients).")
        params = {"group-by": group_by, "type": client_type}
        if site_name:
            params["site-name"] = site_name
        if site_id:
            params["site-id"] = site_id
        if serial_number:
            params["serial-number"] = serial_number
        norm_start = _to_rfc3339(start_at) if start_at else ""
        norm_end = _to_rfc3339(end_at) if end_at else ""
        if norm_start and norm_end:
            try:
                ds = datetime.fromisoformat(norm_start.replace("Z", "+00:00"))
                de = datetime.fromisoformat(norm_end.replace("Z", "+00:00"))
                if ds >= de:
                    return ("Error: invalid time window (start_at must be before "
                            f"end_at). Got start={norm_start}, end={norm_end}.")
                if (de - ds).days > 31:
                    return ("Error: time window too large (must be <= 1 month). "
                            f"Got {(de - ds).days} days.")
            except ValueError:
                pass  # let the API surface a format error
        if norm_start:
            params["start-at"] = norm_start
        if norm_end:
            params["end-at"] = norm_end

        data = await auth.get("/network-monitoring/v1/clients-trend", params=params)
        # The API returns series labels under top-level 'keys' and each sample as
        # {'ts': <rfc3339>, 'data': [<count per key>]}. Map them to named counts.
        # Use `or []` because the API returns null (not []) for an empty result
        # set (e.g. RADIO grouping when no wireless clients matched).
        keys = data.get("keys") or []
        samples = data.get("samples") or []
        result = {
            "group_by": group_by,
            "type": client_type,
            "interval_mins": data.get("interval"),
            "keys": keys,
            "samples": [{
                "timestamp": s.get("ts"),
                "counts": dict(zip(keys, s.get("data") or [])) if keys else (s.get("data") or []),
            } for s in samples],
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_top_clients_by_usage(
        site_name: str = "",
        site_id: str = "",
        serial_number: str = "",
        start_at: str = "",
        end_at: str = "",
        limit: int = 5
    ) -> str:
        """
        Retrieve top N clients by usage (highest consumers first) from Aruba Central.
        - site_name: filter by site name
        - site_id: filter by site ID
        - serial_number: filter by device serial number
        - start_at: start timestamp RFC 3339
        - end_at: end timestamp RFC 3339
        - limit: number of top clients to return (1-100, default 5)
        """
        # Clamp the limit: the API rejects 0 / negative / >100 with a 400.
        try:
            lim = int(limit)
        except (TypeError, ValueError):
            lim = 5
        if lim <= 0:
            lim = 5
        lim = min(lim, 100)
        params = {"limit": lim}
        if site_name:
            params["site-name"] = site_name
        if site_id:
            params["site-id"] = site_id
        if serial_number:
            params["serial-number"] = serial_number
        if start_at:
            params["start-at"] = _to_rfc3339(start_at)
        if end_at:
            params["end-at"] = _to_rfc3339(end_at)

        data = await auth.get("/network-monitoring/v1/clients-topn-usage", params=params)
        clients = data.get("items", data.get("clients", []))
        result = {
            "clients": [{
                "name": c.get("clientName"),
                "mac": c.get("macAddress"),
                "usage_bytes": c.get("usage"),
                "site": c.get("siteName"),
                "type": c.get("clientConnectionType"),
            } for c in clients]
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_details(mac_address: str) -> str:
        """
        Retrieve details of a specific client by MAC address.
        - mac_address: MAC address of the client (required), e.g. 'aa:bb:cc:dd:ee:ff'.
          Colon, hyphen, dotted (aaaa.bbbb.cccc) and bare (aabbccddeeff) formats
          are accepted.
        """
        mac = normalize_mac(mac_address)
        data = await auth.get(f"/network-monitoring/v1/clients/{path_seg(mac)}")
        result = {
            "name": data.get("clientName"),
            "mac": data.get("macAddress"),
            "ip": data.get("ipv4") or data.get("ipv6"),
            "status": data.get("status"),
            "type": data.get("clientConnectionType"),
            "site": data.get("siteName"),
            "device": data.get("connectedTo"),
            "port": data.get("port"),
            "wlan": data.get("wlanName"),
            "vlan_id": data.get("vlanId"),
            "vlan_name": data.get("vlanName"),
            "role": data.get("role"),
            "os": data.get("clientOperatingSystem"),
            "vendor": data.get("clientVendor"),
            "hostname": data.get("hostName"),
            "connected_at": data.get("connectedAt"),
            "last_seen": data.get("lastSeenAt"),
            # Wireless radio details (present for WIRELESS clients; the API
            # exposes SNR but not RSSI).
            "snr": data.get("snr"),
            "wireless_band": data.get("wirelessBand"),
            "wireless_channel": data.get("wirelessChannel"),
            "wireless_security": data.get("wirelessSecurity"),
            "phy_type": data.get("phyType"),
            "bssid": data.get("bssid"),
            "auth_type": data.get("authenticationType"),
            "key_management": data.get("keyManagement"),
        }
        return to_json(result)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_client_mobility_trail(
        mac_address: str,
        site_name: str = "",
        site_id: str = "",
        start_at: str = "",
        end_at: str = "",
        wlan_name: str = "",
        radio_band: str = "",
        limit: int = 20
    ) -> str:
        """
        Retrieve wireless client mobility trail (roaming history) by MAC address.
        - mac_address: MAC address of the wireless client (required)
        - site_name: filter by site name
        - site_id: filter by site ID
        - start_at: start timestamp RFC 3339
        - end_at: end timestamp RFC 3339
        - wlan_name: filter by SSID name
        - radio_band: 2.4 GHz, 5 GHz or 6 GHz
        - limit: max number of mobility events (1-100, default 20)
        """
        mac = normalize_mac(mac_address)
        params = {"limit": clamp_limit(limit, default=20, maximum=100)}
        if site_name:
            params["site-name"] = site_name
        if site_id:
            params["site-id"] = site_id
        if start_at:
            params["start-at"] = _to_rfc3339(start_at)
        if end_at:
            params["end-at"] = _to_rfc3339(end_at)
        if wlan_name or radio_band:
            filters = []
            try:
                if wlan_name:
                    filters.append(f"wlanName eq '{odata_quote(wlan_name)}'")
                if radio_band:
                    filters.append(f"radioBand eq '{odata_quote(radio_band)}'")
            except ODataValueError as e:
                return f"Error: {str(e)}"
            params["filter"] = " and ".join(filters)

        data = await auth.get(
            f"/network-monitoring/v1/clients/{path_seg(mac)}/mobility-trail",
            params=params
        )
        events = data.get("mobilityTrail", data.get("items", []))
        result = {
            "mac": mac_address,
            "total": data.get("total", 0),
            "trail": [{
                "timestamp": e.get("occurredAt"),
                "ap": e.get("connectedTo"),
                "site": e.get("siteName"),
                "wlan": e.get("wlanName"),
                "band": e.get("radioBand"),
                "rssi": e.get("rssi"),
            } for e in events]
        }
        return to_json(result)