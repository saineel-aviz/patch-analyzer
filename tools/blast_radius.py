"""Deterministic fabric blast-radius analysis (no LLM)."""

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


from tools.fabric_model import (  # noqa: E402
    REL_FIREWALL_PATH,
    REL_HA_PEER,
    REL_L3_NEIGHBOR,
    REL_UPLINK,
    REL_VPC_PEER,
    ROLE_EDGE_FW,
    ROLE_LEAF,
    ROLE_SPINE,
)

IMPACT_REBOOT = "reboot_or_upgrade"
IMPACT_DISABLE_FEATURE = "disable_feature"
IMPACT_WORKAROUND = "interim_workaround"
IMPACT_UNKNOWN = "unknown"

_DISABLE_RE = re.compile(r"\b(disable|no feature|shut\b|remove\b|restrict\b)\b", re.I)
_UPGRADE_RE = re.compile(r"\b(upgrade|reboot|reload|issu)\b", re.I)


def _parse_json(value: Any, label: str) -> Any:
    if isinstance(value, (dict, list)):
        return value
    parsed = json.loads(str(value))
    return parsed


def _proposal_blob(proposal: dict[str, Any]) -> str:
    text_bits: list[str] = []
    prop = proposal.get("proposal")
    if isinstance(prop, list):
        text_bits.extend(str(x) for x in prop)
    elif prop:
        text_bits.append(str(prop))
    for key in (
        "proposal_rationale",
        "remediation_type",
        "triage_display_line",
        "how_to_fix",
        "mode",
    ):
        if proposal.get(key):
            text_bits.append(str(proposal.get(key)))
    return " ".join(text_bits).lower()


def classify_proposal(proposal: dict[str, Any]) -> str:
    """Classify impact; prefer feature-disable over reboot when both appear in text."""
    mode = str(proposal.get("mode") or "").lower()
    blob = _proposal_blob(proposal)
    has_disable = bool(_DISABLE_RE.search(blob))
    has_upgrade = bool(
        _UPGRADE_RE.search(blob)
        or proposal.get("target_versions")
        or mode == "remediation"
    )

    # Feature toggles / restricts win over advisory upgrade wording on interim mitigations
    if has_disable and (mode in {"interim_mitigation", "workaround", ""} or not has_upgrade):
        return IMPACT_DISABLE_FEATURE
    if has_disable and mode == "interim_mitigation":
        return IMPACT_DISABLE_FEATURE
    if has_upgrade:
        return IMPACT_REBOOT
    if mode == "interim_mitigation" or "workaround" in blob:
        return IMPACT_WORKAROUND
    if has_disable:
        return IMPACT_DISABLE_FEATURE
    return IMPACT_UNKNOWN


def _neighbors(graph: dict[str, Any], hostname: str) -> list[dict[str, Any]]:
    host = hostname.lower()
    out = []
    for e in graph.get("edges") or []:
        s = str(e.get("source") or "")
        t = str(e.get("target") or "")
        if s.lower() == host:
            out.append({"peer": t, "relation": e.get("relation"), "direction": "out", "edge": e})
        elif t.lower() == host:
            out.append({"peer": s, "relation": e.get("relation"), "direction": "in", "edge": e})
    return out


def _node_map(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(n.get("hostname") or "").lower(): n for n in (graph.get("nodes") or [])}


def _role_of(nodes: dict[str, dict[str, Any]], hostname: str) -> str:
    n = nodes.get(hostname.lower()) or {}
    role = str(n.get("role") or "").lower()
    if role:
        return role
    blob = hostname.lower()
    if "palo" in blob or "panos" in blob:
        return ROLE_EDGE_FW
    if "spine" in blob:
        return ROLE_SPINE
    if "leaf" in blob:
        return ROLE_LEAF
    return "unknown"


def _feature_hints(proposal: dict[str, Any]) -> set[str]:
    blob = _proposal_blob(proposal)
    hints: set[str] = set()
    if re.search(r"\bnx-?api\b", blob, re.I):
        hints.add("nxapi")
    if re.search(r"\blldp\b", blob, re.I):
        hints.add("lldp")
    if re.search(r"globalprotect", blob, re.I):
        hints.add("globalprotect")
    if re.search(r"user-?id|captive.?portal", blob, re.I):
        hints.add("userid")
    return hints


def _bump_status(current: str, new: str) -> str:
    order = {
        "blast_ok": 0,
        "blast_warning": 1,
        "blast_blocked_recommendation": 2,
    }
    return new if order.get(new, 0) >= order.get(current, 0) else current


def _add_break(
    breaks: list[dict[str, Any]],
    *,
    target: str,
    relation: str,
    severity: str,
    reason: str,
) -> None:
    key = (target.lower(), relation, severity, reason)
    existing = {(b.get("target_device", "").lower(), b.get("relation"), b.get("severity"), b.get("reason")) for b in breaks}
    if key in existing:
        return
    breaks.append(
        {
            "target_device": target,
            "relation": relation,
            "severity": severity,
            "reason": reason,
        }
    )


def _edge_rules(
    *,
    source: str,
    impact: str,
    relation: str,
    peer: str,
    hints: set[str],
) -> tuple[list[dict[str, Any]], str]:
    """Return (breaks, status_delta) for one neighbor edge."""
    breaks: list[dict[str, Any]] = []
    status = "blast_ok"

    if impact == IMPACT_REBOOT and relation in {REL_VPC_PEER, REL_HA_PEER}:
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="high",
            reason=f"Upgrade/reboot on {source} risks HA/VPC asymmetry with peer {peer}.",
        )
        status = "blast_blocked_recommendation"
    elif impact == IMPACT_REBOOT and relation == REL_FIREWALL_PATH:
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="high",
            reason=f"Upgrade/reboot on {source} may disrupt path to edge firewall {peer}.",
        )
        status = "blast_blocked_recommendation"
    elif impact == IMPACT_REBOOT and relation == REL_UPLINK:
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="medium",
            reason=f"Upgrade/reboot on {source} may interrupt uplink toward {peer}.",
        )
        status = "blast_warning"
    elif impact == IMPACT_REBOOT and relation == REL_L3_NEIGHBOR:
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="medium",
            reason=f"Upgrade/reboot on {source} may flap L3/BGP adjacency with {peer}.",
        )
        status = "blast_warning"
    elif impact == IMPACT_DISABLE_FEATURE and relation in {
        REL_FIREWALL_PATH,
        REL_UPLINK,
        REL_VPC_PEER,
        REL_HA_PEER,
        REL_L3_NEIGHBOR,
    }:
        detail = ""
        if "nxapi" in hints:
            detail = " (NX-API disable may affect automation/mgmt toward peer)"
        elif "lldp" in hints:
            detail = " (LLDP disable may affect topology discovery on this link)"
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="medium",
            reason=(
                f"Feature disable / restrict on {source} may affect {relation} "
                f"dependency with {peer}{detail}."
            ),
        )
        status = "blast_warning"
    elif impact == IMPACT_WORKAROUND and relation in {REL_FIREWALL_PATH, REL_HA_PEER}:
        _add_break(
            breaks,
            target=peer,
            relation=relation,
            severity="info",
            reason=(
                f"Interim workaround on {source} may indirectly affect {relation} with {peer}; "
                f"validate after change."
            ),
        )
        status = "blast_warning"

    return breaks, status


def _role_feature_breaks(
    *,
    source: str,
    role: str,
    impact: str,
    hints: set[str],
    nodes: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """Role-based feature impact without requiring a matching edge type."""
    breaks: list[dict[str, Any]] = []
    status = "blast_ok"

    if role == ROLE_EDGE_FW:
        if "globalprotect" in hints:
            _add_break(
                breaks,
                target=source,
                relation="service_impact",
                severity="high",
                reason=(
                    f"Restricting GlobalProtect on edge firewall {source} may interrupt "
                    f"remote-user VPN access."
                ),
            )
            status = _bump_status(status, "blast_blocked_recommendation")
        if "userid" in hints:
            _add_break(
                breaks,
                target=source,
                relation="service_impact",
                severity="medium",
                reason=(
                    f"Tightening User-ID / captive-portal on {source} may affect "
                    f"identity-based security policy."
                ),
            )
            status = _bump_status(status, "blast_warning")
        if impact == IMPACT_REBOOT:
            _add_break(
                breaks,
                target=source,
                relation="service_impact",
                severity="high",
                reason=(
                    f"Upgrade/reboot of edge firewall {source} impacts all fabric "
                    f"firewall_path dependents — schedule HA failover / maintenance."
                ),
            )
            status = _bump_status(status, "blast_blocked_recommendation")

    if role in {ROLE_LEAF, ROLE_SPINE} and "nxapi" in hints and impact == IMPACT_DISABLE_FEATURE:
        _add_break(
            breaks,
            target=source,
            relation="mgmt_plane",
            severity="medium",
            reason=(
                f"Disabling NX-API on {source} may break automation / NX-API-based mgmt "
                f"until ACL alternative is in place."
            ),
        )
        status = _bump_status(status, "blast_warning")

    if role in {ROLE_LEAF, ROLE_SPINE} and "lldp" in hints and impact == IMPACT_DISABLE_FEATURE:
        _add_break(
            breaks,
            target=source,
            relation="discovery",
            severity="info",
            reason=(
                f"Disabling LLDP on {source} reduces link/topology discovery for operators "
                f"and some fabric tooling."
            ),
        )
        status = _bump_status(status, "blast_warning")

    # Only-spine reboot: no alternate spine in graph
    if role == ROLE_SPINE and impact == IMPACT_REBOOT:
        spines = [
            n
            for n in nodes.values()
            if str(n.get("role") or "").lower() == ROLE_SPINE
            and n.get("reachable") is not False
        ]
        if len(spines) <= 1:
            _add_break(
                breaks,
                target=source,
                relation="single_spine",
                severity="high",
                reason=(
                    f"{source} appears to be the only reachable spine — upgrade/reboot "
                    f"is a fabric-wide risk."
                ),
            )
            status = _bump_status(status, "blast_blocked_recommendation")

    return breaks, status


def _cross_proposal_conflicts(
    proposals: list[dict[str, Any]],
    annotated: list[dict[str, Any]],
    nodes: dict[str, dict[str, Any]],
    graph: dict[str, Any],
) -> list[dict[str, Any]]:
    """Conflicts that depend on multiple proposals in the same batch."""
    extra: list[dict[str, Any]] = []
    by_host: dict[str, list[dict[str, Any]]] = {}
    for item in annotated:
        host = str(item.get("hostname") or "").strip()
        if host:
            by_host.setdefault(host.lower(), []).append(item)

    # HA / VPC peers both with reboot proposals
    for e in graph.get("edges") or []:
        rel = str(e.get("relation") or "")
        if rel not in {REL_HA_PEER, REL_VPC_PEER}:
            continue
        a = str(e.get("source") or "")
        b = str(e.get("target") or "")
        a_items = [i for i in by_host.get(a.lower(), []) if i.get("impact_class") == IMPACT_REBOOT]
        b_items = [i for i in by_host.get(b.lower(), []) if i.get("impact_class") == IMPACT_REBOOT]
        if not a_items or not b_items:
            continue
        for src_item in a_items[:1]:
            breaks = [
                {
                    "target_device": b,
                    "relation": rel,
                    "severity": "high",
                    "reason": (
                        f"Both {a} and {b} have upgrade/reboot proposals in this batch "
                        f"({rel}) — do not change HA/VPC peers in the same window."
                    ),
                }
            ]
            extra.append(
                {
                    "mitigation_register_id": src_item.get("mitigation_register_id"),
                    "cve": src_item.get("cve"),
                    "source_device": a,
                    "mode": src_item.get("mode"),
                    "impact_class": IMPACT_REBOOT,
                    "blast_status": "blast_blocked_recommendation",
                    "breaks": breaks,
                }
            )

    # Leaf + edge FW both changing (reboot or service impact)
    leaf_hosts = [
        h
        for h, items in by_host.items()
        if _role_of(nodes, h) == ROLE_LEAF
        and any(
            i.get("impact_class") in {IMPACT_REBOOT, IMPACT_DISABLE_FEATURE} for i in items
        )
    ]
    fw_hosts = [
        h
        for h, items in by_host.items()
        if _role_of(nodes, h) == ROLE_EDGE_FW
        and any(
            i.get("impact_class") in {IMPACT_REBOOT, IMPACT_DISABLE_FEATURE, IMPACT_WORKAROUND}
            for i in items
        )
    ]
    if leaf_hosts and fw_hosts:
        leaf = leaf_hosts[0]
        fw = fw_hosts[0]
        leaf_item = by_host[leaf][0]
        # Prefer canonical hostnames from items
        leaf_name = str(leaf_item.get("hostname") or leaf)
        fw_name = str(by_host[fw][0].get("hostname") or fw)
        extra.append(
            {
                "mitigation_register_id": leaf_item.get("mitigation_register_id"),
                "cve": leaf_item.get("cve"),
                "source_device": leaf_name,
                "mode": leaf_item.get("mode"),
                "impact_class": leaf_item.get("impact_class"),
                "blast_status": "blast_blocked_recommendation",
                "breaks": [
                    {
                        "target_device": fw_name,
                        "relation": "coordinated_change",
                        "severity": "high",
                        "reason": (
                            f"Batch includes changes on leaf {leaf_name} and edge firewall "
                            f"{fw_name} — apply in separate maintenance windows "
                            f"(underlay vs edge path)."
                        ),
                    }
                ],
            }
        )

    return extra


def analyze_blast_radius(
    fabric_graph: dict[str, Any],
    proposals: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return conflicts: which mitigation on A impacts which peer B."""
    nodes = _node_map(fabric_graph)
    conflicts: list[dict[str, Any]] = []
    annotated: list[dict[str, Any]] = []

    for p in proposals:
        source = str(p.get("hostname") or "")
        if not source:
            continue

        source_node = nodes.get(source.lower()) or {}
        if source_node.get("reachable") is False:
            annotated.append(
                {
                    **p,
                    "impact_class": classify_proposal(p),
                    "blast_status": "blast_warning",
                    "breaks": [
                        {
                            "target_device": source,
                            "relation": "self",
                            "severity": "info",
                            "reason": (
                                f"{source} was unreachable during scan — blast impact "
                                f"cannot be verified; do not apply until reachable."
                            ),
                        }
                    ],
                }
            )
            conflicts.append(
                {
                    "mitigation_register_id": p.get("mitigation_register_id"),
                    "cve": p.get("cve"),
                    "source_device": source,
                    "mode": p.get("mode"),
                    "impact_class": classify_proposal(p),
                    "blast_status": "blast_warning",
                    "breaks": annotated[-1]["breaks"],
                }
            )
            continue

        impact = classify_proposal(p)
        hints = _feature_hints(p)
        role = _role_of(nodes, source)
        breaks: list[dict[str, Any]] = []
        blast_status = "blast_ok"

        for nb in _neighbors(fabric_graph, source):
            peer = str(nb.get("peer") or "")
            relation = str(nb.get("relation") or "")
            peer_node = nodes.get(peer.lower()) or {}
            peer_reachable = peer_node.get("reachable")

            edge_breaks, status = _edge_rules(
                source=source,
                impact=impact,
                relation=relation,
                peer=peer,
                hints=hints,
            )
            for b in edge_breaks:
                _add_break(
                    breaks,
                    target=str(b["target_device"]),
                    relation=str(b["relation"]),
                    severity=str(b["severity"]),
                    reason=str(b["reason"]),
                )
            blast_status = _bump_status(blast_status, status)

            if peer_reachable is False:
                _add_break(
                    breaks,
                    target=peer,
                    relation=relation or "unknown",
                    severity="info",
                    reason=(
                        f"Peer {peer} was unreachable during scan — impact cannot be verified."
                    ),
                )
                blast_status = _bump_status(blast_status, "blast_warning")

        role_breaks, role_status = _role_feature_breaks(
            source=source,
            role=role,
            impact=impact,
            hints=hints,
            nodes=nodes,
        )
        for b in role_breaks:
            _add_break(
                breaks,
                target=str(b["target_device"]),
                relation=str(b["relation"]),
                severity=str(b["severity"]),
                reason=str(b["reason"]),
            )
        blast_status = _bump_status(blast_status, role_status)

        item = {
            **p,
            "impact_class": impact,
            "blast_status": blast_status,
            "breaks": breaks,
        }
        annotated.append(item)
        if breaks:
            conflicts.append(
                {
                    "mitigation_register_id": p.get("mitigation_register_id"),
                    "cve": p.get("cve"),
                    "source_device": source,
                    "mode": p.get("mode"),
                    "impact_class": impact,
                    "blast_status": blast_status,
                    "breaks": breaks,
                }
            )

    conflicts.extend(_cross_proposal_conflicts(proposals, annotated, nodes, fabric_graph))

    # Coverage gaps: unreachable nodes with no proposals
    coverage_gaps = []
    proposed_hosts = {str(p.get("hostname") or "").lower() for p in proposals}
    for n in fabric_graph.get("nodes") or []:
        host = str(n.get("hostname") or "")
        if n.get("reachable") is False:
            coverage_gaps.append(
                {
                    "hostname": host,
                    "error": n.get("error"),
                    "note": "No live mitigations proposed — device unreachable",
                }
            )
        elif host.lower() not in proposed_hosts and n.get("reachable") is True:
            coverage_gaps.append(
                {
                    "hostname": host,
                    "note": "Reachable but no proposals in this batch (cap or no open findings)",
                }
            )

    severity_rank = {"high": 0, "medium": 1, "info": 2}
    for c in conflicts:
        breaks = list(c.get("breaks") or [])
        breaks.sort(key=lambda b: severity_rank.get(str(b.get("severity") or "").lower(), 9))
        c["breaks"] = breaks

    conflicts.sort(
        key=lambda c: (
            min(
                (severity_rank.get(str(b.get("severity") or "").lower(), 9) for b in c.get("breaks") or []),
                default=9,
            ),
            0 if c.get("blast_status") == "blast_blocked_recommendation" else 1,
            str(c.get("source_device") or ""),
            str(c.get("cve") or ""),
        )
    )

    # Flat display rows: one row per (mitigation × impacted device), severity high → low
    flat_rows: list[dict[str, Any]] = []
    for c in conflicts:
        for b in c.get("breaks") or []:
            sev = str(b.get("severity") or "").lower()
            status = str(c.get("blast_status") or "")
            if sev == "high" or status == "blast_blocked_recommendation":
                rec = "Do not apply alone; schedule maintenance / failover first"
            elif status == "blast_warning" or sev in {"medium", "info"}:
                rec = "Apply with caution; expect brief impact on peer"
            else:
                rec = "No fabric conflict"
            flat_rows.append(
                {
                    "mitigation": f"{c.get('source_device')} · {c.get('cve')} · {c.get('mode')}",
                    "source_device": c.get("source_device"),
                    "cve": c.get("cve"),
                    "mode": c.get("mode"),
                    "impact_class": c.get("impact_class"),
                    "blast_status": c.get("blast_status"),
                    "impacted_device": b.get("target_device"),
                    "relation": b.get("relation"),
                    "severity": b.get("severity"),
                    "what_breaks": b.get("reason"),
                    "recommendation": rec,
                }
            )
    flat_rows.sort(
        key=lambda r: (
            severity_rank.get(str(r.get("severity") or "").lower(), 9),
            str(r.get("source_device") or ""),
            str(r.get("cve") or ""),
        )
    )

    return {
        "ok": True,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "conflicts_flat": flat_rows,
        "proposals_annotated": annotated,
        "coverage_gaps": coverage_gaps,
        "ranking": "severity high → medium → info (then blocked before warning)",
        "note": (
            "Deterministic rules only — propose-only; nothing applied. "
            "Includes edge, role/feature, and cross-proposal coordination rules. "
            "Prefer conflicts_flat for UI tables."
        ),
    }


@tool
def analyze_fabric_blast_radius(
    fabric_graph_json: str,
    proposals_json: str,
) -> dict[str, Any]:
    """Analyze whether proposed mitigations would break other fabric devices.

    Returns conflicts: mitigation on source_device → breaks target_device (relation + reason).
    """
    graph = _parse_json(fabric_graph_json, "fabric_graph_json")
    props = _parse_json(proposals_json, "proposals_json")
    if isinstance(graph, dict) and "fabric_graph" in graph:
        graph = graph.get("fabric_graph") or graph
    if not isinstance(graph, dict):
        raise ValueError("fabric_graph_json must be a fabric graph object")
    if isinstance(props, dict):
        proposals = props.get("proposals") or props.get("all_proposals") or []
        if not proposals and props.get("devices"):
            # fabric propose payload
            proposals = []
            for d in props.get("devices") or []:
                proposals.extend(d.get("proposals") or [])
    elif isinstance(props, list):
        proposals = props
    else:
        raise ValueError("proposals_json must be a list or object with proposals")
    proposals = [p for p in proposals if isinstance(p, dict)]
    return analyze_blast_radius(graph, proposals)
