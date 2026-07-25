"""NetBox inventory helpers: MCP query guide + custom-field normalization."""

from __future__ import annotations

import json as _json
import os as _os
import sys as _sys
from typing import Any

_PKG_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
for _name in [
    m
    for m in list(_sys.modules)
    if m in ("tools", "agents", "agent_tools")
    or m.startswith(("tools.", "agents.", "agent_tools."))
]:
    _mod = _sys.modules.get(_name)
    _f = getattr(_mod, "__file__", None)
    if _name in ("agents", "tools") and _mod is not None and getattr(_mod, "__path__", None):
        _paths = [str(p) for p in _mod.__path__]
        if any(_os.path.abspath(p).startswith(_PKG_ROOT) for p in _paths):
            continue
    if not _f or not _os.path.abspath(_f).startswith(_PKG_ROOT):
        del _sys.modules[_name]
if _PKG_ROOT not in _sys.path:
    _sys.path.insert(0, _PKG_ROOT)

try:
    from ncp import tool
except ImportError:  # pragma: no cover

    def tool(fn):  # type: ignore[misc]
        return fn


# Common NetBox custom_field keys used in labs for NOS / version / platform.
_VERSION_KEYS = (
    "software_version",
    "os_version",
    "nos_version",
    "nxos_version",
    "ios_version",
    "fortios_version",
    "panos_version",
    "version",
    "sw_version",
    "current_version",
    "os",
    "nos",
)
_PLATFORM_KEYS = (
    "platform",
    "device_platform",
    "nos_platform",
    "os_platform",
    "hardware_platform",
)
_NOS_KEYS = (
    "nos",
    "network_os",
    "os_type",
    "operating_system",
    "os_name",
)


def _as_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        parsed = _json.loads(text)
        if isinstance(parsed, dict):
            return parsed
        raise ValueError("Expected a JSON object")
    raise ValueError("Expected a dict or JSON object string")


def _nested_name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("name", "display", "slug", "model", "label"):
            if value.get(key):
                return str(value[key])
    return None


def _custom_fields(device: dict[str, Any]) -> dict[str, Any]:
    cf = device.get("custom_fields") or device.get("customFields") or {}
    return cf if isinstance(cf, dict) else {}


def _cf_get(cf: dict[str, Any], keys: tuple[str, ...]) -> Any:
    # Exact keys first
    for key in keys:
        if key in cf and cf[key] not in (None, ""):
            return cf[key]
    # Case-insensitive / underscore-insensitive
    normalized = {str(k).lower().replace("-", "_"): v for k, v in cf.items()}
    for key in keys:
        nk = key.lower().replace("-", "_")
        if nk in normalized and normalized[nk] not in (None, ""):
            return normalized[nk]
    # Partial contains
    for nk, v in normalized.items():
        if v in (None, ""):
            continue
        for key in keys:
            if key.lower().replace("-", "_") in nk or nk in key.lower().replace("-", "_"):
                return v
    return None


def normalize_device_record(device: dict[str, Any]) -> dict[str, Any]:
    """Map one NetBox device object into PoC inventory fields, using custom_fields."""
    cf = _custom_fields(device)
    manufacturer = _nested_name(device.get("manufacturer")) or _cf_get(cf, ("vendor", "manufacturer"))
    platform = (
        _nested_name(device.get("platform"))
        or _nested_name(device.get("device_type"))
        or _cf_get(cf, _PLATFORM_KEYS)
    )
    device_type = _nested_name(device.get("device_type"))
    version = (
        device.get("software_version")
        or device.get("softwareVersion")
        or _cf_get(cf, _VERSION_KEYS)
    )
    nos = _cf_get(cf, _NOS_KEYS) or platform or device_type

    sources: dict[str, str] = {}
    if device.get("software_version") or device.get("softwareVersion"):
        sources["version"] = "device.software_version"
    elif _cf_get(cf, _VERSION_KEYS) is not None:
        sources["version"] = "custom_fields"
    else:
        sources["version"] = "missing"

    if _nested_name(device.get("platform")):
        sources["platform"] = "device.platform"
    elif _nested_name(device.get("device_type")):
        sources["platform"] = "device.device_type"
    elif _cf_get(cf, _PLATFORM_KEYS) is not None:
        sources["platform"] = "custom_fields"
    else:
        sources["platform"] = "missing"

    if _cf_get(cf, _NOS_KEYS) is not None:
        sources["nos"] = "custom_fields"
    elif platform:
        sources["nos"] = "inferred_from_platform"
    else:
        sources["nos"] = "missing"

    # Management reachability for live SSH
    primary_ip = device.get("primary_ip") or device.get("primary_ip4") or device.get("primary_ip6")
    mgmt_ip = _cf_get(
        cf,
        (
            "management_ip",
            "mgmt_ip",
            "ssh_host",
            "primary_ip",
            "oob_ip",
        ),
    )
    if not mgmt_ip and isinstance(primary_ip, dict):
        mgmt_ip = primary_ip.get("address") or primary_ip.get("host")
    elif not mgmt_ip and isinstance(primary_ip, str):
        mgmt_ip = primary_ip
    if isinstance(mgmt_ip, str) and "/" in mgmt_ip:
        mgmt_ip = mgmt_ip.split("/")[0]

    return {
        "hostname": device.get("name") or device.get("display") or "",
        "serial": device.get("serial") or "",
        "vendor": manufacturer or "",
        "platform": platform or device_type or "",
        "device_type": device_type or "",
        "nos": nos or "",
        "version": str(version) if version not in (None, "") else "",
        "management_ip": mgmt_ip or "",
        "primary_ip": primary_ip,
        "site": _nested_name(device.get("site")),
        "status": _nested_name(device.get("status")) or device.get("status"),
        "custom_fields": cf,
        "field_sources": sources,
        "inventory_complete": bool(
            (device.get("name") or device.get("display"))
            and manufacturer
            and version
        ),
        "missing_for_detection": [
            label
            for label, ok in (
                ("hostname", bool(device.get("name") or device.get("display"))),
                ("vendor", bool(manufacturer)),
                ("version", bool(version)),
                ("nos_or_platform", bool(nos or platform or device_type)),
            )
            if not ok
        ],
        "ssh_ready": bool(mgmt_ip),
    }


@tool
def normalize_netbox_device_inventory(devices_json: str) -> dict[str, Any]:
    """Normalize NetBox device JSON into hostname/serial/vendor/platform/NOS/version.

    Prefer this after netbox_get_objects. Reads core fields and custom_fields.
    Accepts one device object, a list of devices, or a NetBox list payload with
    a results array.

    NetBox query reminders (do this before calling normalize):
    - Never use multi-hop filters (manufacturer__name, site__name, …).
    - Two-step: resolve related id, then filter by *_id (e.g. manufacturer_id).
    - Always include custom_fields; NOS/version often live there, not software_version.

    Args:
        devices_json: JSON string of device(s) returned by NetBox MCP.
    """
    raw: Any
    if isinstance(devices_json, (dict, list)):
        raw = devices_json
    else:
        raw = _json.loads(str(devices_json))

    if isinstance(raw, dict) and "results" in raw:
        devices = raw.get("results") or []
    elif isinstance(raw, dict):
        devices = [raw]
    elif isinstance(raw, list):
        devices = raw
    else:
        raise ValueError("devices_json must be a device object, list, or {results: [...]}")

    normalized = [normalize_device_record(d if isinstance(d, dict) else _as_dict(d)) for d in devices]
    complete = [d for d in normalized if d.get("inventory_complete")]
    incomplete = [d for d in normalized if not d.get("inventory_complete")]

    # Collect observed custom field keys to help the operator
    cf_keys: set[str] = set()
    for d in normalized:
        cf_keys.update((d.get("custom_fields") or {}).keys())

    return {
        "count": len(normalized),
        "complete_for_detection": len(complete),
        "incomplete_for_detection": len(incomplete),
        "observed_custom_field_keys": sorted(cf_keys),
        "devices": normalized,
        "incomplete_devices": [
            {
                "hostname": d.get("hostname"),
                "missing_for_detection": d.get("missing_for_detection"),
                "field_sources": d.get("field_sources"),
            }
            for d in incomplete
        ],
        "next_step": (
            "For each complete device, call detect_device_findings with "
            "hostname/vendor/nos/version/platform/serial. If incomplete, re-query "
            "NetBox with custom_fields (two-step *_id filters; omit fields= for a "
            "sample device to discover keys) or use fetch_live_device_state."
        ),
    }
