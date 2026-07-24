"""Parallel fabric scan — fail-soft SSH, shared feeds, version-grouped detect."""

from __future__ import annotations

import copy
import json
import os as _os
import sys as _sys
from concurrent.futures import ThreadPoolExecutor, as_completed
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


from tools import patch_engine, ssh_device  # noqa: E402
from tools.device_tools import _creds, _ssh_with_password_fallback  # noqa: E402
from tools.fabric_model import device_key, graph_to_dict  # noqa: E402
from tools.fabric_topology import (  # noqa: E402
    enrich_graph_from_config,
    mark_node_reachable,
    resolve_scan_targets,
)

_DEFAULT_WORKERS = int(_os.environ.get("FABRIC_SCAN_WORKERS") or 6)


def _coerce_bool(value: Any, *, default: bool = True) -> bool:
    """NCP/LLM often passes '' for omitted bools — treat empty as default (True for feeds)."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("", "default", "none", "null"):
        return default
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


def _coerce_int(value: Any, *, default: int) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _vendor_of(device: dict[str, Any]) -> str:
    v = str(device.get("vendor") or "").lower()
    if v in {"palo", "paloalto", "pan", "pan-os", "panos"}:
        return "paloalto"
    if "cisco" in v or v in {"nxos", "nexus"}:
        return "cisco"
    role = str(device.get("role") or "").lower()
    if role == "edge_fw":
        return "paloalto"
    name = device_key(device).lower()
    if "palo" in name:
        return "paloalto"
    return "cisco"


def _ssh_live(device: dict[str, Any]) -> dict[str, Any]:
    host = str(
        device.get("management_ip")
        or device.get("host")
        or device.get("primary_ip")
        or ""
    ).strip()
    hostname = device_key(device) or host
    if not host:
        return {
            "ok": False,
            "status": "unreachable",
            "hostname": hostname,
            "host": "",
            "error": "No management_ip/host for SSH",
            "device": device,
        }

    vendor = _vendor_of(device)
    try:
        creds = _creds(host, vendor=vendor)
        if vendor == "paloalto":
            live = _ssh_with_password_fallback(
                creds,
                lambda password: ssh_device.fetch_panos_live_state(
                    host=creds["host"],
                    username=creds["username"],
                    password=password,
                    include_running_config=True,
                ),
            )
        else:
            live = _ssh_with_password_fallback(
                creds,
                lambda password: ssh_device.fetch_live_device_state(
                    host=creds["host"],
                    username=creds["username"],
                    password=password,
                    include_running_config=True,
                ),
            )
    except Exception as exc:  # noqa: BLE001 — fail-soft per host
        return {
            "ok": False,
            "status": "unreachable",
            "hostname": hostname,
            "host": host,
            "vendor": vendor,
            "error": str(exc),
            "device": device,
        }

    parsed = live.get("parsed") or {}
    version = parsed.get("version") or ""
    if not version:
        return {
            "ok": False,
            "status": "assess_failed",
            "hostname": parsed.get("hostname") or hostname,
            "host": host,
            "vendor": vendor,
            "error": "Could not parse NOS version from live device output",
            "device": device,
            "raw_excerpt": (parsed.get("raw_excerpt") or "")[:500],
        }

    return {
        "ok": True,
        "status": "reachable",
        "hostname": parsed.get("hostname") or hostname,
        "host": host,
        "vendor": parsed.get("vendor") or vendor,
        "nos": parsed.get("nos") or ("panos" if vendor == "paloalto" else "nxos"),
        "version": version,
        "platform": parsed.get("platform_hint") or device.get("platform") or "",
        "serial": parsed.get("serial") or device.get("serial") or "",
        "running_config": live.get("running_config") or live.get("transcript") or "",
        "credential_source": live.get("credential_source"),
        "device": device,
    }


def _version_key(row: dict[str, Any]) -> str:
    return "|".join(
        [
            str(row.get("vendor") or "").lower(),
            str(row.get("nos") or "").lower(),
            str(row.get("version") or ""),
            str(row.get("platform") or ""),
        ]
    )


def _clone_findings_for_host(
    template_findings: list[dict[str, Any]],
    *,
    hostname: str,
    vendor: str,
    nos: str,
    version: str,
    platform: str,
    serial: str,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in template_findings:
        cloned = copy.deepcopy(f)
        cloned["hostname"] = hostname
        cloned["vendor"] = vendor
        cloned["nos"] = nos
        cloned["version"] = version
        cloned["platform"] = platform
        cloned["serial"] = serial
        out.append(cloned)
    return out


def _assess_reachable_with_detection(
    live_rows: list[dict[str, Any]],
    *,
    use_live_feeds: bool,
) -> list[dict[str, Any]]:
    """Version-group detect once, triage per host config."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in live_rows:
        if not row.get("ok"):
            continue
        groups.setdefault(_version_key(row), []).append(row)

    detection_by_key: dict[str, dict[str, Any]] = {}
    for key, members in groups.items():
        sample = members[0]
        detection_by_key[key] = patch_engine.detect_findings(
            hostname=sample["hostname"],
            vendor=sample.get("vendor") or "",
            nos=sample.get("nos") or "",
            version=sample.get("version") or "",
            platform=sample.get("platform") or "",
            serial=sample.get("serial") or "",
            use_live_feeds=bool(use_live_feeds),
        )

    results: list[dict[str, Any]] = []
    for row in live_rows:
        if not row.get("ok"):
            results.append(row)
            continue
        key = _version_key(row)
        detection = detection_by_key[key]
        open_findings = _clone_findings_for_host(
            list(detection.get("open_findings") or []),
            hostname=row["hostname"],
            vendor=row.get("vendor") or "",
            nos=row.get("nos") or "",
            version=row.get("version") or "",
            platform=row.get("platform") or "",
            serial=row.get("serial") or "",
        )
        config_text = row.get("running_config") or ""
        triaged = patch_engine.triage_open_findings(open_findings, config_text)
        triage_summary = patch_engine.summarize_config_triage(triaged)
        findings_table = [
            {
                "cve": f.get("cve"),
                "finding_id": f.get("finding_id"),
                "title": (f.get("title") or "")[:120],
                "cvss": f.get("cvss"),
                "epss": f.get("epss"),
                "in_kev": f.get("in_kev"),
                "config_priority": f.get("config_priority"),
                "triage_display_line": f.get("triage_display_line"),
                "severity": f.get("severity"),
            }
            for f in triaged
        ]
        results.append(
            {
                **row,
                "feed_status": detection.get("feed_status"),
                "summary": detection.get("summary"),
                "open_findings_triaged": triaged,
                "findings_table": findings_table,
                "config_triage_summary": triage_summary,
                "deprioritized_highlights": triage_summary.get("deprioritized") or [],
                "elevated_highlights": triage_summary.get("elevated") or [],
                "version_group": key,
                "detection_shared": True,
            }
        )
    return results


def _fabric_summary(devices: list[dict[str, Any]]) -> dict[str, Any]:
    reachable = [d for d in devices if d.get("ok")]
    unreachable = [d for d in devices if not d.get("ok")]
    cve_hosts: dict[str, set[str]] = {}
    kev_open = 0
    for d in reachable:
        for f in d.get("open_findings_triaged") or []:
            cve = str(f.get("cve") or "").upper()
            if not cve:
                continue
            cve_hosts.setdefault(cve, set()).add(str(d.get("hostname")))
            if f.get("in_kev"):
                kev_open += 1
    return {
        "device_count": len(devices),
        "reachable": len(reachable),
        "unreachable": len(unreachable),
        "unique_cves": len(cve_hosts),
        "kev_finding_instances": kev_open,
        "cve_rollup": [
            {"cve": cve, "affected_hosts": sorted(hosts), "host_count": len(hosts)}
            for cve, hosts in sorted(cve_hosts.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        ][:50],
    }


def scan_fabric_devices(
    devices: list[dict[str, Any]],
    *,
    fabric_graph: dict[str, Any] | None = None,
    fabric_id: str = "lab-fabric",
    use_live_feeds: bool = True,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """Core fabric scan (programmatic). Fail-soft per host."""
    workers = max(1, int(max_workers or _DEFAULT_WORKERS))
    live_rows: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(devices) or 1))) as pool:
        futures = {pool.submit(_ssh_live, d): d for d in devices}
        for fut in as_completed(futures):
            live_rows.append(fut.result())

    # Stable order by hostname
    live_rows.sort(key=lambda r: str(r.get("hostname") or ""))

    assessed = _assess_reachable_with_detection(live_rows, use_live_feeds=use_live_feeds)

    graph = fabric_graph or {"fabric_id": fabric_id, "nodes": [], "edges": []}
    for row in assessed:
        host = str(row.get("hostname") or "")
        mark_node_reachable(
            graph,
            host,
            bool(row.get("ok")),
            error=str(row.get("error") or ""),
        )
        if row.get("ok") and row.get("running_config"):
            graph = enrich_graph_from_config(graph, host, str(row.get("running_config") or ""))

    # Drop bulky config from return (triage already done)
    slim_devices = []
    for row in assessed:
        slim = {k: v for k, v in row.items() if k != "running_config"}
        slim_devices.append(slim)

    reachable_n = sum(1 for d in slim_devices if d.get("ok"))
    ok = reachable_n > 0
    return {
        "ok": ok,
        "fabric_id": fabric_id,
        "devices": slim_devices,
        "fabric_graph": graph_to_dict(graph),
        "fabric_summary": _fabric_summary(slim_devices),
        "workers": workers,
        "message": (
            "Fabric scan complete (propose-only pipeline next)."
            if ok
            else "All devices unreachable or assess failed — no propose/analyze."
        ),
        "handoff_note": (
            "Pass this payload to propose_for_fabric_findings, then "
            "analyze_fabric_blast_radius(fabric_graph, proposals)."
        ),
    }


@tool
def scan_fabric(
    devices_json: str = "",
    fabric_id: str = "lab-fabric",
    use_live_feeds: bool = True,
    max_workers: int = 6,
) -> dict[str, Any]:
    """Scan an entire fabric in parallel (SSH + detect + triage).

    Fail-soft: unreachable hosts are recorded; others continue.
    Prefer passing NetBox-normalized devices_json with management_ip.
    If devices_json is empty, uses static lab fabric map (IPs may be missing).
    """
    resolved = resolve_scan_targets(devices_json, fabric_id=fabric_id or "lab-fabric")
    devices = resolved.get("devices") or []
    if isinstance(devices_json, str) and devices_json.strip():
        try:
            parsed = json.loads(devices_json)
            if isinstance(parsed, list):
                devices = [d for d in parsed if isinstance(d, dict)] or devices
        except json.JSONDecodeError:
            pass

    result = scan_fabric_devices(
        devices,
        fabric_graph=resolved.get("fabric_graph"),
        fabric_id=str(resolved.get("fabric_id") or fabric_id or "lab-fabric"),
        use_live_feeds=_coerce_bool(use_live_feeds, default=True),
        max_workers=_coerce_int(max_workers, default=_DEFAULT_WORKERS),
    )
    result["resolve_source"] = resolved.get("source")
    if resolved.get("note"):
        result["resolve_note"] = resolved["note"]
    return result


@tool
def describe_lab_fabric(fabric_id: str = "lab-fabric") -> dict[str, Any]:
    """Return the static lab fabric membership and topology (no SSH)."""
    return resolve_scan_targets("", fabric_id=fabric_id or "lab-fabric")
