"""Optional NetBox REST client for fabric device resolve (env-based).

When NETBOX_URL + NETBOX_TOKEN are set, the fabric workflow can load Cisco Nexus
+ Palo Alto devices without the LLM marshalling NetBox JSON.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def netbox_env_configured() -> bool:
    return bool(os.environ.get("NETBOX_URL", "").strip() and os.environ.get("NETBOX_TOKEN", "").strip())


def _api_get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    base = os.environ["NETBOX_URL"].rstrip("/")
    token = os.environ["NETBOX_TOKEN"].strip()
    qs = urllib.parse.urlencode(params or {}, doseq=True)
    url = f"{base}/api/{path.lstrip('/')}"
    if qs:
        url = f"{url}?{qs}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Token {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="GET",
    )
    ctx = ssl.create_default_context()
    if os.environ.get("NETBOX_SSL_VERIFY", "true").strip().lower() in ("0", "false", "no"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def _paginate_devices(extra_params: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    offset = 0
    limit = 100
    while True:
        params = {**extra_params, "limit": limit, "offset": offset}
        payload = _api_get("dcim/devices/", params)
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list):
            break
        out.extend(d for d in results if isinstance(d, dict))
        if not payload.get("next") or len(results) < limit:
            break
        offset += limit
        if offset > 5000:
            break
    return out


def _manufacturer_ids_matching(*needles: str) -> list[int]:
    ids: list[int] = []
    try:
        payload = _api_get("dcim/manufacturers/", {"limit": 200})
    except Exception:  # noqa: BLE001
        return ids
    results = payload.get("results") if isinstance(payload, dict) else []
    for row in results or []:
        if not isinstance(row, dict):
            continue
        blob = " ".join(
            str(row.get(k) or "") for k in ("name", "slug", "display")
        ).lower()
        if any(n in blob for n in needles):
            mid = row.get("id")
            if isinstance(mid, int):
                ids.append(mid)
    return ids


def fetch_cisco_palo_devices_from_api() -> dict[str, Any]:
    """Fetch dcim.devices for Cisco + Palo manufacturers (full objects with primary_ip)."""
    if not netbox_env_configured():
        return {
            "ok": False,
            "devices": [],
            "error": "NETBOX_URL and NETBOX_TOKEN are not set",
        }
    try:
        cisco_ids = _manufacturer_ids_matching("cisco")
        palo_ids = _manufacturer_ids_matching("palo", "paloalto", "palo alto")
        devices: list[dict[str, Any]] = []
        seen: set[int] = set()
        for mid in cisco_ids + palo_ids:
            for d in _paginate_devices({"manufacturer_id": mid}):
                did = d.get("id")
                if isinstance(did, int):
                    if did in seen:
                        continue
                    seen.add(did)
                devices.append(d)
        # Fallback: unfiltered page if manufacturer lookup empty
        if not devices and not cisco_ids and not palo_ids:
            devices = _paginate_devices({})
        return {
            "ok": True,
            "count": len(devices),
            "devices": devices,
            "manufacturer_ids": {"cisco": cisco_ids, "palo": palo_ids},
            "source": "netbox_api",
        }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:  # noqa: BLE001
            pass
        return {
            "ok": False,
            "devices": [],
            "error": f"NetBox HTTP {exc.code}: {body or exc.reason}",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "devices": [],
            "error": f"{type(exc).__name__}: {exc}",
        }
