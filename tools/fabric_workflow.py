"""One-shot Cisco+Palo fabric vuln workflow for playground reliability."""

from __future__ import annotations

import json
import os as _os
import re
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


from tools.apply_sequence import build_apply_sequence  # noqa: E402
from tools.blast_radius import analyze_blast_radius  # noqa: E402
from tools.fabric_scan import _coerce_bool, _coerce_int, scan_fabric_devices  # noqa: E402
from tools.fabric_topology import build_fabric_graph  # noqa: E402
from tools.inventory_tools import normalize_device_record  # noqa: E402
from tools.netbox_client import (  # noqa: E402
    fetch_cisco_palo_devices_from_api,
    netbox_env_configured,
)
from tools.patch_engine import propose_for_fabric_findings  # noqa: E402

# Staged NetBox rows for the next fabric run (filled by stage_netbox_fabric_devices).
_STAGED_NETBOX_DEVICES: list[dict[str, Any]] = []


def _parse_json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if value is None or str(value).strip() == "":
        return None
    return json.loads(str(value))


def _is_cisco_nexus(device: dict[str, Any]) -> bool:
    blob = " ".join(
        str(x or "")
        for x in (
            device.get("hostname"),
            device.get("name"),
            device.get("vendor"),
            device.get("manufacturer"),
            device.get("platform"),
            device.get("device_type"),
            device.get("nos"),
        )
    ).lower()
    if any(
        x in blob
        for x in (
            "palo",
            "pan-os",
            "panos",
            "dell",
            "forti",
            "sonic",
            "versa",
            "vedge",
            "catalyst",
            "ciscocat",
            "ios-xe",
            "ios xe",
        )
    ):
        return False
    if any(x in blob for x in ("nexus", "nx-os", "nxos", "n9k", "n3k", "cisconx")):
        return True
    # Cisco leaf/spine without Catalyst markers
    return "cisco" in blob and ("leaf" in blob or "spine" in blob)


def _is_palo(device: dict[str, Any]) -> bool:
    blob = " ".join(
        str(x or "")
        for x in (
            device.get("hostname"),
            device.get("name"),
            device.get("vendor"),
            device.get("manufacturer"),
            device.get("platform"),
            device.get("device_type"),
            device.get("nos"),
        )
    ).lower()
    return "palo" in blob or "pan-os" in blob or "panos" in blob or "pa-850" in blob


def _role_for(device: dict[str, Any]) -> str:
    name = str(device.get("hostname") or device.get("name") or "").lower()
    if _is_palo(device):
        return "edge_fw"
    if "spine" in name:
        return "spine"
    if "leaf" in name:
        return "leaf"
    return str(device.get("role") or "unknown")


def _extract_devices_list(parsed: Any) -> list[dict[str, Any]]:
    """Accept NetBox MCP shapes: list, {results}, {devices}, or one device."""
    if parsed is None:
        return []
    if isinstance(parsed, list):
        out: list[dict[str, Any]] = []
        for item in parsed:
            if isinstance(item, dict) and isinstance(item.get("results"), list):
                out.extend(d for d in item["results"] if isinstance(d, dict))
            elif isinstance(item, dict):
                out.append(item)
        return out
    if isinstance(parsed, dict):
        if isinstance(parsed.get("results"), list):
            return [d for d in parsed["results"] if isinstance(d, dict)]
        if isinstance(parsed.get("devices"), list):
            return [d for d in parsed["devices"] if isinstance(d, dict)]
        if parsed.get("name") or parsed.get("hostname"):
            return [parsed]
    return []


def _management_ip_for(raw: dict[str, Any], rec: dict[str, Any]) -> str:
    """IP from NetBox/inventory only — no lab alias or invented fallback."""
    ip = str(rec.get("management_ip") or rec.get("host") or "").strip()
    if not ip:
        for key in ("primary_ip4", "primary_ip", "primary_ip6"):
            val = raw.get(key)
            if isinstance(val, dict):
                addr = val.get("address") or val.get("host") or ""
                ip = str(addr).split("/")[0].strip()
            elif isinstance(val, str):
                ip = val.split("/")[0].strip()
            if ip:
                break
    return ip


def filter_cisco_palo_devices(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep only Cisco Nexus + Palo Alto devices with management IPs."""
    out: list[dict[str, Any]] = []
    skipped_no_ip: list[dict[str, str]] = []
    skipped_not_fabric: list[dict[str, str]] = []
    for raw in devices:
        if not isinstance(raw, dict):
            continue
        # Prefer full normalize so primary_ip / custom_fields mgmt IPs are visible
        if raw.get("primary_ip") or raw.get("primary_ip4") or raw.get("custom_fields"):
            rec = normalize_device_record(raw)
        elif "management_ip" in raw or ("hostname" in raw and "name" not in raw):
            rec = dict(raw)
            if not rec.get("hostname") and raw.get("name"):
                rec["hostname"] = raw["name"]
        else:
            rec = normalize_device_record(raw)

        name = str(raw.get("name") or rec.get("hostname") or "")
        if not (_is_cisco_nexus(rec) or _is_palo(rec) or _is_cisco_nexus(raw) or _is_palo(raw)):
            mfr = ""
            dt = raw.get("device_type") if isinstance(raw.get("device_type"), dict) else {}
            m = dt.get("manufacturer") if isinstance(dt, dict) else {}
            if isinstance(m, dict):
                mfr = str(m.get("name") or "")
            if not mfr and isinstance(raw.get("manufacturer"), dict):
                mfr = str(raw["manufacturer"].get("name") or "")
            probe = {**rec, "vendor": rec.get("vendor") or mfr, "hostname": name}
            if not (_is_cisco_nexus(probe) or _is_palo(probe)):
                reason = "not_cisco_nexus_or_palo"
                blob = " ".join(
                    str(x or "")
                    for x in (name, mfr, rec.get("vendor"), rec.get("platform"), rec.get("device_type"))
                ).lower()
                if "ciscocat" in blob or "catalyst" in blob or "3650" in blob or "ios-xe" in blob:
                    reason = "cisco_catalyst_excluded"
                elif "vedge" in blob:
                    reason = "cisco_vedge_excluded"
                skipped_not_fabric.append({"hostname": name or "(unnamed)", "reason": reason})
                continue
            rec = probe

        ip = _management_ip_for(raw, rec)
        hostname = str(rec.get("hostname") or raw.get("name") or ip)
        if not ip:
            skipped_no_ip.append({"hostname": hostname, "reason": "missing_management_ip"})
            continue
        vendor = (
            "paloalto"
            if _is_palo(rec) or _is_palo({"hostname": hostname, "vendor": rec.get("vendor")})
            else "cisco"
        )
        out.append(
            {
                "hostname": hostname,
                "vendor": vendor,
                "role": _role_for({**rec, "hostname": hostname, "vendor": vendor}),
                "management_ip": ip,
                "host": ip,
                "nos": rec.get("nos") or ("panos" if vendor == "paloalto" else "nxos"),
                "version": rec.get("version") or "",
                "platform": rec.get("platform") or "",
                "custom_fields": rec.get("custom_fields") or {},
            }
        )
    # Dedupe by IP
    seen: set[str] = set()
    deduped = []
    for d in out:
        ip = d["management_ip"]
        if ip in seen:
            continue
        seen.add(ip)
        deduped.append(d)
    filter_cisco_palo_devices.last_skipped_no_ip = skipped_no_ip  # type: ignore[attr-defined]
    filter_cisco_palo_devices.last_skipped_not_fabric = skipped_not_fabric  # type: ignore[attr-defined]
    return deduped


def _filter_skip_lists() -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    return (
        list(getattr(filter_cisco_palo_devices, "last_skipped_no_ip", []) or []),
        list(getattr(filter_cisco_palo_devices, "last_skipped_not_fabric", []) or []),
    )


def resolve_cisco_palo_fabric_devices_impl(
    netbox_devices_json: str = "",
    *,
    consume_staged: bool = True,
) -> dict[str, Any]:
    """Build Cisco Nexus + Palo Alto fabric device list with management IPs (plain).

    Priority:
      1) explicit netbox_devices_json
      2) staged devices from stage_netbox_fabric_devices
      3) NetBox REST (NETBOX_URL + NETBOX_TOKEN)

    No lab-default or invented IP fallback. Devices without primary_ip /
    management_ip are listed in skipped_no_ip.
    """
    global _STAGED_NETBOX_DEVICES
    source = "netbox_filtered"
    devices: list[dict[str, Any]] = []
    api_note = ""

    parsed = _parse_json(netbox_devices_json) if str(netbox_devices_json or "").strip() else None
    devices = _extract_devices_list(parsed)

    if not devices and consume_staged and _STAGED_NETBOX_DEVICES:
        devices = list(_STAGED_NETBOX_DEVICES)
        _STAGED_NETBOX_DEVICES = []
        source = "netbox_staged"

    if not devices and netbox_env_configured():
        api = fetch_cisco_palo_devices_from_api()
        if api.get("ok"):
            devices = list(api.get("devices") or [])
            source = "netbox_api"
            api_note = f"Loaded {len(devices)} devices via NetBox REST."
        else:
            api_note = str(api.get("error") or "NetBox API fetch failed")

    filtered = filter_cisco_palo_devices(devices) if devices else []
    skipped, skipped_nf = _filter_skip_lists()

    if filtered:
        note_parts = ["Filtered to Cisco Nexus + Palo Alto with management IPs."]
        if api_note and source == "netbox_api":
            note_parts.insert(0, api_note)
        if skipped:
            names = [s.get("hostname") for s in skipped]
            note_parts.append(
                f"Skipped {len(skipped)} device(s) with no NetBox management IP / "
                f"primary_ip (not scanned): {names}."
            )
        if skipped_nf:
            names = [s.get("hostname") for s in skipped_nf]
            note_parts.append(
                f"Excluded {len(skipped_nf)} non-Nexus/non-Palo device(s): {names}."
            )
        return {
            "ok": True,
            "source": source,
            "count": len(filtered),
            "devices": filtered,
            "skipped_no_ip": skipped,
            "skipped_not_fabric": skipped_nf,
            "note": " ".join(note_parts),
        }

    err = (
        "No Cisco Nexus/Palo devices with management IPs in NetBox. "
        "Set primary_ip / primary_ip4 (or management_ip custom field) on each device, "
        "then re-fetch via netbox_get_objects and stage_netbox_fabric_devices. "
        "No lab-default IP fallback is used."
    )
    if skipped:
        err += f" Devices missing IP: {[s.get('hostname') for s in skipped]}."
    if skipped_nf:
        err += (
            f" Excluded non-Nexus/non-Palo: "
            f"{[s.get('hostname') for s in skipped_nf]}."
        )
    if api_note and source != "netbox_api":
        err += f" API: {api_note}"
    return {
        "ok": False,
        "source": source if devices else "empty",
        "count": 0,
        "devices": [],
        "skipped_no_ip": skipped,
        "skipped_not_fabric": skipped_nf,
        "error": err,
        "note": err,
    }


@tool
def stage_netbox_fabric_devices(
    netbox_devices_json: str = "",
    replace: str = "false",
) -> dict[str, Any]:
    """Accumulate NetBox device JSON for the next fabric vuln workflow run.

    Call after **every** netbox_get_objects page for Cisco Nexus candidates and Palo.
    Use limit=100 (or follow `next` / offset until exhausted). First page: replace=true;
    later pages and Palo: replace=false. Do **not** run the workflow until staging is
    complete (no pagination warning).

    Args:
        netbox_devices_json: NetBox MCP payload (results list, device list, or one device).
        replace: If true, clear prior staged devices before adding.
    """
    global _STAGED_NETBOX_DEVICES
    if _coerce_bool(replace, default=False):
        _STAGED_NETBOX_DEVICES = []
    parsed = _parse_json(netbox_devices_json) if str(netbox_devices_json or "").strip() else None
    added = _extract_devices_list(parsed)
    _STAGED_NETBOX_DEVICES.extend(added)
    preview = filter_cisco_palo_devices(list(_STAGED_NETBOX_DEVICES))
    skipped, skipped_nf = _filter_skip_lists()

    more_pages = False
    total_hint = None
    if isinstance(parsed, dict):
        more_pages = bool(parsed.get("next"))
        if parsed.get("count") is not None:
            try:
                total_hint = int(parsed["count"])
            except (TypeError, ValueError):
                total_hint = None

    warnings: list[str] = []
    if more_pages:
        warnings.append(
            "NetBox response has more pages (`next` set). Fetch and stage remaining "
            "pages with replace=false before run_cisco_palo_fabric_vuln_workflow."
        )
    if total_hint is not None and len(_STAGED_NETBOX_DEVICES) < total_hint and more_pages:
        warnings.append(
            f"Staged {len(_STAGED_NETBOX_DEVICES)} of NetBox count={total_hint} so far."
        )

    next_step = (
        "MORE PAGES REQUIRED — do not run workflow yet; stage remaining NetBox pages "
        "(and Palo) with replace=false."
        if more_pages
        else (
            "Call run_cisco_palo_fabric_vuln_workflow (no netbox_devices_json) "
            "only after Cisco pages + Palo are staged."
            if preview
            else "No staged Cisco Nexus/Palo devices have management IPs yet — "
            "stage remaining pages / set primary_ip in NetBox."
        )
    )
    return {
        "ok": True,
        "staged_raw_count": len(_STAGED_NETBOX_DEVICES),
        "ready_with_ip_count": len(preview),
        "skipped_no_ip": skipped,
        "skipped_not_fabric": skipped_nf,
        "ready_hosts": [d.get("hostname") for d in preview],
        "pagination_incomplete": more_pages,
        "warnings": warnings,
        "next_step": next_step,
    }


@tool
def resolve_cisco_palo_fabric_devices(netbox_devices_json: str = "") -> dict[str, Any]:
    """Build Cisco Nexus + Palo Alto fabric device list with management IPs.

    Prefers NetBox input / staged devices / NETBOX_URL API.
    Devices without NetBox primary_ip are listed in skipped_no_ip — never invents IPs.
    """
    return resolve_cisco_palo_fabric_devices_impl(
        netbox_devices_json,
        consume_staged=True,
    )


def _how_to_fix(proposal: dict[str, Any]) -> str:
    parts: list[str] = []
    line = str(proposal.get("triage_display_line") or "")
    if re.search(r"\bLLDP\b", line, re.I):
        parts.append("Interim: disable/limit LLDP if unused (`no feature lldp`).")
    if re.search(r"\bNX-API\b", line, re.I):
        parts.append("Interim: disable NX-API (`no feature nxapi`) or restrict mgmt ACL.")
    if re.search(r"GlobalProtect", line, re.I):
        parts.append("Interim: restrict GlobalProtect exposure pending upgrade.")
    if re.search(r"User-ID|Captive Portal", line, re.I):
        parts.append("Interim: review User-ID/captive portal exposure pending upgrade.")
    targets = proposal.get("target_versions") or []
    if targets:
        tshow = [str(t) for t in targets if str(t).startswith(">") or "10.2" in str(t)][:3]
        if not tshow:
            tshow = [str(t) for t in targets[:3]]
        parts.append("Remediation: upgrade to fixed train: " + "; ".join(tshow))
    prop = proposal.get("proposal")
    lines = prop if isinstance(prop, list) else ([prop] if prop else [])
    for x in lines:
        s = str(x).strip()
        if not s or s.startswith("VERSION") or "SUGGESTED SOLUTION" in s:
            continue
        if s.startswith("http"):
            parts.append("Advisory: " + s)
        elif "upgrade" in s.lower() or "workaround" in s.lower() or "no feature" in s.lower():
            parts.append(s[:220])
    if not parts:
        parts.append(
            f"Follow vendor advisory for {proposal.get('cve')}; schedule upgrade when approved."
        )
    parts.append(f"Mode={proposal.get('mode')}; priority={proposal.get('config_priority')}.")
    return " ".join(parts)


def _mitigation_plan_rows(proposals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ranked = sorted(
        proposals,
        key=lambda p: (
            0 if p.get("config_priority") == "elevated" else 1,
            0 if p.get("in_kev") else 1,
            -(float(p.get("epss") or 0) or 0),
            str(p.get("cve") or ""),
        ),
    )
    rollup: dict[str, dict[str, Any]] = {}
    for p in ranked:
        cve = str(p.get("cve") or "?")
        if cve not in rollup:
            rollup[cve] = {
                "cve": cve,
                "hosts": [],
                "mode": p.get("mode"),
                "how_to_fix": _how_to_fix(p),
            }
        host = str(p.get("hostname") or "")
        if host and host not in rollup[cve]["hosts"]:
            rollup[cve]["hosts"].append(host)
    return list(rollup.values())


def _run_cisco_palo_fabric_vuln_workflow_impl(
    devices_json: str = "",
    netbox_devices_json: str = "",
    max_proposals_per_device: Any = 3,
    use_live_feeds: Any = True,
    max_workers: Any = 4,
) -> dict[str, Any]:
    """Core one-shot workflow (plain function for nesting / tests)."""
    live = _coerce_bool(use_live_feeds, default=True)
    workers = _coerce_int(max_workers, default=4)
    max_props = _coerce_int(max_proposals_per_device, default=3)

    resolved = resolve_cisco_palo_fabric_devices_impl(
        netbox_devices_json or "",
        consume_staged=True,
    )
    devices = list(resolved.get("devices") or [])
    if str(devices_json or "").strip():
        explicit_raw = _extract_devices_list(_parse_json(devices_json))
        explicit = filter_cisco_palo_devices(explicit_raw)
        if explicit:
            devices = explicit
            resolved = {
                "ok": True,
                "source": "devices_json",
                "count": len(devices),
                "devices": devices,
                "skipped_no_ip": list(
                    getattr(filter_cisco_palo_devices, "last_skipped_no_ip", []) or []
                ),
                "skipped_not_fabric": list(
                    getattr(filter_cisco_palo_devices, "last_skipped_not_fabric", []) or []
                ),
                "note": "Using explicit devices_json (Cisco Nexus + Palo only).",
            }

    if not devices:
        empty = {
            "ok": False,
            "workflow": "cisco_palo_fabric_vuln",
            "resolve": {
                "source": resolved.get("source"),
                "count": 0,
                "note": resolved.get("note") or resolved.get("error"),
                "skipped_no_ip": resolved.get("skipped_no_ip") or [],
                "skipped_not_fabric": resolved.get("skipped_not_fabric") or [],
            },
            "error": resolved.get("error")
            or resolved.get("note")
            or "No Cisco Nexus/Palo devices with management IPs to scan.",
            "mitigation_plan": [],
            "blast_conflicts_flat": [],
            "apply_sequence_windows": [],
            "apply_sequence_text": (
                "Apply sequence — by maintenance window\n"
                "No sequence available — no NetBox fabric devices resolved."
            ),
            "devices": [],
            "fabric_summary": {},
            "message": (
                "Fabric workflow did not resolve NetBox devices with management IPs. "
                "Show resolve.error, resolve.skipped_no_ip, and resolve.skipped_not_fabric. "
                "Do not invent IPs. Then render empty mitigation + blast + apply-sequence."
            ),
            "applied": False,
        }
        return empty

    graph = build_fabric_graph(devices, fabric_id="cisco-palo-fabric")
    scan = scan_fabric_devices(
        devices,
        fabric_graph=graph,
        fabric_id="cisco-palo-fabric",
        use_live_feeds=live,
        max_workers=workers,
    )
    prop = propose_for_fabric_findings(
        scan,
        max_proposals_per_device=max_props,
    )
    blast = analyze_blast_radius(
        scan.get("fabric_graph") or graph,
        list(prop.get("all_proposals") or []),
    )
    plan = _mitigation_plan_rows(list(prop.get("all_proposals") or []))
    conflicts = list(blast.get("conflicts_flat") or [])[:25]
    apply_seq = build_apply_sequence(
        scan.get("fabric_graph") or graph,
        list(prop.get("all_proposals") or []),
        conflicts_flat=conflicts,
    )

    # Compact per-device summary (avoid huge open_findings in LLM context)
    device_summaries = []
    for d in scan.get("devices") or []:
        device_summaries.append(
            {
                "hostname": d.get("hostname"),
                "host": d.get("host"),
                "ok": d.get("ok"),
                "status": d.get("status"),
                "vendor": d.get("vendor"),
                "version": d.get("version"),
                "error": d.get("error"),
                "finding_count": len(d.get("open_findings_triaged") or []),
                "elevated_highlights": (d.get("elevated_highlights") or [])[:5],
                "deprioritized_highlights": (d.get("deprioritized_highlights") or [])[:3],
                "findings_table_top10": (d.get("findings_table") or [])[:10],
                "feed_status": d.get("feed_status"),
            }
        )

    # Slim graph for reply (nodes/edges only — no bulky evidence blobs)
    raw_graph = scan.get("fabric_graph") or graph_to_dict_safe(graph)
    slim_graph = {
        "fabric_id": raw_graph.get("fabric_id") if isinstance(raw_graph, dict) else "cisco-palo-fabric",
        "node_count": (raw_graph.get("node_count") if isinstance(raw_graph, dict) else None)
        or len((raw_graph or {}).get("nodes") or []),
        "edge_count": (raw_graph.get("edge_count") if isinstance(raw_graph, dict) else None)
        or len((raw_graph or {}).get("edges") or []),
        "nodes": [
            {
                "hostname": n.get("hostname"),
                "role": n.get("role"),
                "vendor": n.get("vendor"),
                "reachable": n.get("reachable"),
            }
            for n in ((raw_graph or {}).get("nodes") or [])
            if isinstance(n, dict)
        ],
        "edges": [
            {
                "source": e.get("source"),
                "target": e.get("target"),
                "relation": e.get("relation"),
            }
            for e in ((raw_graph or {}).get("edges") or [])
            if isinstance(e, dict)
        ],
    }

    summary = scan.get("fabric_summary") or {}
    if isinstance(summary, dict) and isinstance(summary.get("cve_rollup"), list):
        summary = {**summary, "cve_rollup": summary["cve_rollup"][:20]}

    return {
        "ok": bool(scan.get("ok")),
        "workflow": "cisco_palo_fabric_vuln",
        "resolve": {
            "source": resolved.get("source"),
            "count": resolved.get("count"),
            "note": resolved.get("note"),
            "skipped_no_ip": resolved.get("skipped_no_ip") or [],
            "skipped_not_fabric": resolved.get("skipped_not_fabric") or [],
        },
        "fabric_summary": summary,
        "devices": device_summaries,
        "mitigation_plan": plan[:30],
        "proposal_count": prop.get("proposal_count"),
        "blast_conflicts_flat": conflicts,
        "blast_ranking": blast.get("ranking"),
        "coverage_gaps": (blast.get("coverage_gaps") or [])[:10],
        "apply_sequence_windows": apply_seq.get("windows") or [],
        "apply_sequence_text": apply_seq.get("apply_sequence_text") or "",
        "apply_sequence_note": apply_seq.get("note"),
        "fabric_graph": slim_graph,
        "message": (
            "Fabric workflow complete (proposed only — not applied). "
            "Render mandatory sections from mitigation_plan + blast_conflicts_flat + "
            "apply_sequence_text (paste the windowed run-list as-is after blast radius)."
        ),
        "applied": False,
    }


def graph_to_dict_safe(graph: Any) -> dict[str, Any]:
    if isinstance(graph, dict):
        return graph
    try:
        from tools.fabric_model import graph_to_dict

        return graph_to_dict(graph)
    except Exception:  # noqa: BLE001
        return {"fabric_id": "cisco-palo-fabric", "nodes": [], "edges": []}


@tool
def run_cisco_palo_fabric_vuln_workflow(
    devices_json: str = "",
    netbox_devices_json: str = "",
    max_proposals_per_device: str = "3",
    use_live_feeds: str = "true",
    max_workers: str = "4",
) -> dict[str, Any]:
    """One-shot fabric vuln workflow for Cisco Nexus + Palo Alto from NetBox.

    Prefer this for playground prompts like:
    "run vuln workflow on all Cisco Nexus and Palo Alto devices"

    Device resolve order: netbox_devices_json → staged NetBox (stage_netbox_fabric_devices)
    → NETBOX_URL/NETBOX_TOKEN API. No lab-default IP fallback — missing primary_ip
    is reported in resolve.skipped_no_ip.

    Runs: resolve devices → parallel scan_fabric → propose_for_fabric → blast_radius.
    Returns a compact report payload ready to paste into the mandatory fabric sections.
    Continues when some hosts are unreachable (fail-soft).

    Note: optional args are strings so NCP/LLM empty values do not fail schema checks.
    """
    try:
        return _run_cisco_palo_fabric_vuln_workflow_impl(
            devices_json=devices_json or "",
            netbox_devices_json=netbox_devices_json or "",
            max_proposals_per_device=max_proposals_per_device,
            use_live_feeds=use_live_feeds,
            max_workers=max_workers,
        )
    except Exception as exc:  # noqa: BLE001 — never raise to platform as opaque internal error
        return {
            "ok": False,
            "workflow": "cisco_palo_fabric_vuln",
            "error": f"{type(exc).__name__}: {exc}",
            "mitigation_plan": [],
            "blast_conflicts_flat": [],
            "apply_sequence_windows": [],
            "apply_sequence_text": (
                "Apply sequence — by maintenance window\n"
                "No sequence available — workflow error."
            ),
            "devices": [],
            "fabric_summary": {},
            "message": (
                "Fabric workflow failed. Show this error to the user and still render "
                "empty mitigation + blast + apply-sequence sections "
                "(Recommendation=workflow error)."
            ),
            "applied": False,
        }
