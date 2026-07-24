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
from tools.patch_engine import propose_for_fabric_findings  # noqa: E402

# Lab defaults proven reachable in prior runs (exclude flaky .204 spine1).
DEFAULT_CISCO_PALO_FABRIC: list[dict[str, Any]] = [
    {
        "hostname": "Cisco-Nexus-Switch3048-Leaf1",
        "vendor": "cisco",
        "role": "leaf",
        "management_ip": "10.20.11.207",
        "host": "10.20.11.207",
    },
    {
        "hostname": "Cisco-Nexus-Switch3048-Leaf2",
        "vendor": "cisco",
        "role": "leaf",
        "management_ip": "10.20.11.206",
        "host": "10.20.11.206",
    },
    {
        "hostname": "Cisco-Nexus-Switch3048-Spine2",
        "vendor": "cisco",
        "role": "spine",
        "management_ip": "10.20.11.205",
        "host": "10.20.11.205",
    },
    {
        "hostname": "PaloAlto-850",
        "vendor": "paloalto",
        "role": "edge_fw",
        "management_ip": "10.20.11.27",
        "host": "10.20.11.27",
    },
]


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
    if "palo" in blob or "pan-os" in blob or "panos" in blob:
        return False
    if "dell" in blob or "forti" in blob or "sonic" in blob or "versa" in blob:
        return False
    return ("cisco" in blob or "nexus" in blob or "nx-os" in blob or "nxos" in blob) and (
        "nexus" in blob or "n9k" in blob or "n3k" in blob or "nxos" in blob or "nx-os" in blob
        or "leaf" in blob or "spine" in blob
    )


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


def filter_cisco_palo_devices(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep only Cisco Nexus + Palo Alto devices with management IPs."""
    out: list[dict[str, Any]] = []
    for raw in devices:
        if not isinstance(raw, dict):
            continue
        # Already normalized or NetBox raw
        if "management_ip" in raw or "hostname" in raw and "primary_ip4" not in raw:
            rec = dict(raw)
            if not rec.get("hostname") and raw.get("name"):
                rec["hostname"] = raw["name"]
        else:
            rec = normalize_device_record(raw)
        if not (_is_cisco_nexus(rec) or _is_palo(rec) or _is_cisco_nexus(raw) or _is_palo(raw)):
            # Fallback: NetBox nested manufacturer
            mfr = ""
            dt = raw.get("device_type") if isinstance(raw.get("device_type"), dict) else {}
            m = dt.get("manufacturer") if isinstance(dt, dict) else {}
            if isinstance(m, dict):
                mfr = str(m.get("name") or "")
            name = str(raw.get("name") or rec.get("hostname") or "")
            probe = {**rec, "vendor": rec.get("vendor") or mfr, "hostname": name}
            if not (_is_cisco_nexus(probe) or _is_palo(probe)):
                continue
            rec = probe
        ip = str(rec.get("management_ip") or rec.get("host") or "").strip()
        if not ip and isinstance(raw.get("primary_ip4"), dict):
            addr = raw["primary_ip4"].get("address") or ""
            ip = str(addr).split("/")[0]
        if not ip:
            continue
        hostname = str(rec.get("hostname") or raw.get("name") or ip)
        vendor = "paloalto" if _is_palo(rec) or _is_palo({"hostname": hostname, "vendor": rec.get("vendor")}) else "cisco"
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
    return deduped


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


def resolve_cisco_palo_fabric_devices_impl(netbox_devices_json: str = "") -> dict[str, Any]:
    """Build Cisco Nexus + Palo Alto fabric device list with management IPs (plain)."""
    parsed = _parse_json(netbox_devices_json) if str(netbox_devices_json or "").strip() else None
    devices: list[dict[str, Any]] = []
    if isinstance(parsed, list):
        devices = [d for d in parsed if isinstance(d, dict)]
    elif isinstance(parsed, dict):
        if isinstance(parsed.get("devices"), list):
            devices = [d for d in parsed["devices"] if isinstance(d, dict)]
        elif parsed.get("name") or parsed.get("hostname"):
            devices = [parsed]

    filtered = filter_cisco_palo_devices(devices) if devices else []
    if not filtered:
        return {
            "ok": True,
            "source": "lab_defaults",
            "count": len(DEFAULT_CISCO_PALO_FABRIC),
            "devices": list(DEFAULT_CISCO_PALO_FABRIC),
            "note": (
                "No Cisco Nexus/Palo devices with IPs from NetBox input — using lab defaults. "
                "Do not scan Dell/Fortinet/other vendors for this workflow."
            ),
        }
    return {
        "ok": True,
        "source": "netbox_filtered",
        "count": len(filtered),
        "devices": filtered,
        "note": "Filtered to Cisco Nexus + Palo Alto only.",
    }


@tool
def resolve_cisco_palo_fabric_devices(netbox_devices_json: str = "") -> dict[str, Any]:
    """Build Cisco Nexus + Palo Alto fabric device list with management IPs.

    Filters NetBox JSON to Cisco Nexus / Palo only. If empty or no matches,
    returns the known lab defaults (Leaf1/Leaf2/Spine2/PaloAlto-850).
    """
    return resolve_cisco_palo_fabric_devices_impl(netbox_devices_json)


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

    resolved = resolve_cisco_palo_fabric_devices_impl(netbox_devices_json or "")
    devices = list(resolved.get("devices") or [])
    if str(devices_json or "").strip():
        explicit = filter_cisco_palo_devices(_parse_json(devices_json) or [])
        if explicit:
            devices = explicit
            resolved = {
                "ok": True,
                "source": "devices_json",
                "count": len(devices),
                "devices": devices,
            }

    if not devices:
        devices = list(DEFAULT_CISCO_PALO_FABRIC)
        resolved = {
            "ok": True,
            "source": "lab_defaults",
            "count": len(devices),
            "devices": devices,
        }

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
    """One-shot fabric vuln workflow for all Cisco Nexus + Palo Alto devices.

    Prefer this for playground prompts like:
    "run vuln workflow on all Cisco Nexus and Palo Alto devices"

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
