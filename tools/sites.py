from typing import Optional

from mcp.server.fastmcp import FastMCP
from tools.utils import select_fields
from mcp.types import ToolAnnotations
from tools.utils import to_json
from auth import CentralAuth
from tools.utils import clamp_limit
from tools.utils import SCOPE_API_BASE

SITES_API_BASE = f"{SCOPE_API_BASE}/sites"

# Sortable fields exposed by /network-config/v1/sites. The API is case-sensitive
# on the field name AND silently ignores an unknown field (returns unsorted with
# no error), so we normalize the user-supplied field to its canonical camelCase.
_SORT_FIELDS = {
    "scopename": "scopeName",
    "address": "address",
    "city": "city",
    "state": "state",
    "country": "country",
    "zipcode": "zipcode",
    "collectionname": "collectionName",
    "devicecount": "deviceCount",
}

def register(mcp: FastMCP, auth: CentralAuth):

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    async def get_sites(
        filter: str = "",
        sort: str = "",
        limit: int = 100,
        offset: int = 0,
        fields: str = "",
    ) -> str:
        """
        Retrieve a list of sites from Aruba Central.
        Optional filters:
        - filter: OData filter on scopeName, address, city, state, country, zipcode, collectionName
        - sort: sort field, optionally followed by a direction, e.g.
          'deviceCount', 'deviceCount DESC', 'scopeName ASC'. The direction is
          case-insensitive (asc/desc are normalized to the API's ASC/DESC).
        - limit: number of sites to return (1-100, default 100)
        - fields: comma-separated fields to return (e.g. 'name,serial,status'); omit for all.
        - offset: pagination offset (default 0)
        """
        try:
            params = {"limit": clamp_limit(limit, maximum=100), "offset": offset}
            if filter:
                params["filter"] = filter
            if sort:
                # Normalize "<field> [direction]". The field is matched
                # case-insensitively to its canonical camelCase (an unknown-case
                # field is otherwise silently ignored by the API). The direction
                # must be upper case (ASC/DESC); a lowercase 'desc' returns 500.
                parts = sort.split()
                if parts:
                    field = _SORT_FIELDS.get(parts[0].lower(), parts[0])
                    if len(parts) == 2 and parts[1].upper() in ("ASC", "DESC"):
                        sort = f"{field} {parts[1].upper()}"
                    else:
                        sort = field
                params["sort"] = sort

            data = await auth.get(SITES_API_BASE, params=params)
            items = data.get("sites", data.get("items", []))
            result = {
                "total": data.get("total", 0),
                "returned": len(items),
                "sites": select_fields([{
                    "id": s.get("scopeId"),
                    "name": s.get("scopeName"),
                    "collection": s.get("collectionName"),
                    "device_count": s.get("deviceCount"),
                    "address": s.get("address"),
                    "city": s.get("city"),
                    "state": s.get("state"),
                    "country": s.get("country"),
                    "zipcode": s.get("zipcode"),
                    "timezone": s.get("timezone"),
                    "latitude": s.get("latitude"),
                    "longitude": s.get("longitude"),
                } for s in items], fields)
            }
            return to_json(result)
        except Exception as e:
            return f"Error: {str(e)}"


def register_writes(mcp: FastMCP, auth: CentralAuth):
    """Site create / update / delete. Registered by the config server only:
    the monitoring server must stay read-only."""

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False))
    async def create_site(
        name: str,
        address: str,
        city: str,
        state: str,
        country: str,
        zipcode: str,
        timezone_id: str,
        timezone_name: str = "",
        raw_offset: int = 0,
        latitude: Optional[float] = None,
        longitude: Optional[float] = None,
    ) -> str:
        """
        Create a new site in Aruba Central.
        The Central API rejects an incomplete site, so a full postal address and
        a timezone are required (verified against the live API):
        Required:
        - name: the site name (1-128 chars).
        - address, city, state, country, zipcode: the full postal address
          (all five are mandatory; omitting any one returns a 400). 'state' must
          be the region/state name Central recognizes for the address (canonical
          ASCII spelling, e.g. 'Ile-de-France' not 'Île-de-France', and the
          region not the department); an unknown value returns SITE_STATE_INVALID_NAME.
        - timezone_id: IANA timezone, e.g. 'Europe/Paris'.
        Optional:
        - timezone_name: display name, e.g. 'CEST' (defaults to timezone_id).
        - raw_offset: offset from UTC in seconds, e.g. 7200.
        - latitude: -90 to 90.
        - longitude: -180 to 180.
        Returns the created site's scope_id. Use delete_site to remove it.
        """
        try:
            name = (name or "").strip()
            if not name:
                return "Error: name is required."
            if len(name) > 128:
                return "Error: name must be at most 128 characters."

            address_fields = {
                "address": (address or "").strip(),
                "city": (city or "").strip(),
                "state": (state or "").strip(),
                "country": (country or "").strip(),
                "zipcode": (zipcode or "").strip(),
            }
            missing = [k for k, v in address_fields.items() if not v]
            if missing:
                return ("Error: a full postal address is required by Central; "
                        f"missing field(s): {', '.join(missing)}.")

            timezone_id = (timezone_id or "").strip()
            if not timezone_id:
                return "Error: timezone_id is required (e.g. 'Europe/Paris')."

            if latitude is not None and not (-90.0 <= latitude <= 90.0):
                return "Error: latitude must be between -90 and 90."
            if longitude is not None and not (-180.0 <= longitude <= 180.0):
                return "Error: longitude must be between -180 and 180."

            payload: dict = {"name": name, **address_fields}
            payload["timezone"] = {
                "timezoneId": timezone_id,
                "timezoneName": (timezone_name or "").strip() or timezone_id,
                "rawOffset": raw_offset,
            }
            if latitude is not None:
                payload["latitude"] = latitude
            if longitude is not None:
                payload["longitude"] = longitude

            data = await auth.post(SITES_API_BASE, payload=payload)
            items = data.get("items") if isinstance(data, dict) else None
            scope_id = items[0] if isinstance(items, list) and items else None
            return to_json({
                "scope_id": scope_id,
                "name": name,
                "response": data,
            })
        except Exception as e:
            msg = str(e)
            if "SITE_STATE_INVALID_NAME" in msg:
                return (f"Error: state '{state}' is not a region Central recognizes "
                        "for this address. Use the canonical region name (ASCII, no "
                        "accents; the region, not the department), e.g. 'Ile-de-France'.")
            return f"Error: {msg}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def update_site(
        scope_id: str,
        name: str = "",
        address: str = "",
        city: str = "",
        state: str = "",
        country: str = "",
        zipcode: str = "",
        timezone_id: str = "",
        timezone_name: str = "",
        raw_offset: Optional[int] = None,
        latitude: Optional[float] = None,
        longitude: Optional[float] = None,
    ) -> str:
        """
        Update an existing Aruba Central site. DESTRUCTIVE (modifies a live site).
        Only supply the fields you want to change; the current values are kept for
        everything else (the tool reads the site, merges your changes, and sends a
        full update, since the Central API replaces the whole site record).
        Required:
        - scope_id: the site's scopeId (from get_sites or create_site).
        Optional (any subset):
        - name, address, city, state, country, zipcode: postal address fields.
          'state' must be a region name Central recognizes (canonical ASCII, no
          accents; the region not the department), e.g. 'Ile-de-France'.
        - timezone_id, timezone_name, raw_offset: timezone fields.
        - latitude (-90..90), longitude (-180..180).
        Returns the updated site's scope_id.
        """
        try:
            scope_id = (scope_id or "").strip()
            if not scope_id:
                return "Error: scope_id is required."

            provided = {
                "name": name, "address": address, "city": city, "state": state,
                "country": country, "zipcode": zipcode, "timezone_id": timezone_id,
                "timezone_name": timezone_name,
            }
            has_change = (any(v.strip() for v in provided.values())
                          or raw_offset is not None or latitude is not None
                          or longitude is not None)
            if not has_change:
                return "Error: nothing to update; provide at least one field to change."

            if latitude is not None and not (-90.0 <= latitude <= 90.0):
                return "Error: latitude must be between -90 and 90."
            if longitude is not None and not (-180.0 <= longitude <= 180.0):
                return "Error: longitude must be between -180 and 180."

            # Locate the current site (paginated; scopeId is not a filter field).
            current = None
            offset = 0
            while offset < 2000:
                page = await auth.get(SITES_API_BASE, params={"limit": 100, "offset": offset})
                items = page.get("items", [])
                for it in items:
                    if str(it.get("scopeId")) == scope_id:
                        current = it
                        break
                if current is not None or len(items) < 100:
                    break
                offset += 100
            if current is None:
                return f"Error: no site found with scope_id '{scope_id}'."

            def merged(new_val: str, cur_val):
                v = (new_val or "").strip()
                return v if v else cur_val

            body = {
                "scopeId": scope_id,
                "name":    merged(name, current.get("scopeName")),
                "address": merged(address, current.get("address")),
                "city":    merged(city, current.get("city")),
                "state":   merged(state, current.get("state")),
                "country": merged(country, current.get("country")),
                "zipcode": merged(zipcode, current.get("zipcode")),
            }
            missing = [k for k in ("name", "address", "city", "state", "country", "zipcode")
                       if not (body.get(k) or "").strip()]
            if missing:
                return ("Error: the updated site would be missing required field(s): "
                        f"{', '.join(missing)}. Central requires a full address; "
                        "provide the missing value(s).")

            cur_tz = current.get("timezone") or {}
            tz_id = merged(timezone_id, cur_tz.get("timezoneId"))
            if not (tz_id or "").strip():
                return "Error: timezone_id is required (the current site has none)."
            body["timezone"] = {
                "timezoneId":   tz_id,
                "timezoneName": merged(timezone_name, cur_tz.get("timezoneName")) or tz_id,
                "rawOffset":    raw_offset if raw_offset is not None else cur_tz.get("rawOffset", 0),
            }

            lat = latitude if latitude is not None else current.get("latitude")
            lon = longitude if longitude is not None else current.get("longitude")
            if lat is not None:
                body["latitude"] = lat
            if lon is not None:
                body["longitude"] = lon

            data = await auth.put(SITES_API_BASE, payload=body)
            return to_json({
                "scope_id": scope_id,
                "name": body["name"],
                "response": data,
            })
        except Exception as e:
            msg = str(e)
            if "SITE_STATE_INVALID_NAME" in msg:
                return (f"Error: state '{state}' is not a region Central recognizes "
                        "for this address. Use the canonical region name (ASCII, no "
                        "accents; the region, not the department), e.g. 'Ile-de-France'.")
            return f"Error: {msg}"

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True))
    async def delete_site(scope_id: str) -> str:
        """
        Permanently delete a site from Aruba Central. DESTRUCTIVE.
        Required:
        - scope_id: the site's scopeId (from get_sites or create_site).
        Any devices assigned to the site are released. This cannot be undone.
        """
        try:
            scope_id = (scope_id or "").strip()
            if not scope_id:
                return "Error: scope_id is required."
            # v1 only exposes the bulk delete (no single-site DELETE).
            data = await auth.delete(f"{SITES_API_BASE}/bulk",
                                     payload={"items": [{"id": scope_id}]})
            return to_json({"scope_id": scope_id, "response": data})
        except Exception as e:
            return f"Error: {str(e)}"
