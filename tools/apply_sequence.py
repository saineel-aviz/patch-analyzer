"""Deterministic maintenance-window apply sequence (action-first, propose-only)."""

from __future__ import annotations

import re
from typing import Any

from tools.fabric_model import ROLE_EDGE_FW, ROLE_LEAF, ROLE_SPINE, REL_FIREWALL_PATH


def _short_host(hostname: str) -> str:
    name = str(hostname or "").strip()
    if not name:
        return "device"
    # Prefer Leaf1 / Spine2 / PaloAlto-850 style tokens
    m = re.search(r"(Leaf\d+|Spine\d+|PaloAlto[-\w]*|\bPA-?\d+)", name, re.I)
    if m:
        return m.group(1)
    if "palo" in name.lower():
        return name.split(".")[0] if "." in name else name
    # Strip long Cisco prefixes
    parts = name.replace("_", "-").split("-")
    if len(parts) >= 2 and parts[-1]:
        return parts[-1] if len(parts[-1]) > 2 else name
    return name


def _role_of(hostname: str, graph: dict[str, Any]) -> str:
    host = hostname.lower()
    for n in graph.get("nodes") or []:
        if str(n.get("hostname") or "").lower() == host:
            return str(n.get("role") or "").lower()
    blob = hostname.lower()
    if "palo" in blob or "panos" in blob:
        return ROLE_EDGE_FW
    if "spine" in blob:
        return ROLE_SPINE
    if "leaf" in blob:
        return ROLE_LEAF
    return "unknown"


def _has_firewall_path(graph: dict[str, Any]) -> bool:
    for e in graph.get("edges") or []:
        if str(e.get("relation") or "") == REL_FIREWALL_PATH:
            return True
    return False


def _edge_fw_names(graph: dict[str, Any], proposals: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    for n in graph.get("nodes") or []:
        if str(n.get("role") or "").lower() == ROLE_EDGE_FW:
            h = str(n.get("hostname") or "")
            if h and h not in names:
                names.append(h)
    if not names:
        for p in proposals:
            h = str(p.get("hostname") or "")
            if h and _role_of(h, graph) == ROLE_EDGE_FW and h not in names:
                names.append(h)
    return names


def _action_phrase(proposal: dict[str, Any]) -> tuple[str, str]:
    """Return (action_key, human action without host/CVE suffix)."""
    line = str(proposal.get("triage_display_line") or "")
    vendor = str(proposal.get("vendor") or proposal.get("nos") or "").lower()
    targets = [str(t) for t in (proposal.get("target_versions") or []) if str(t).strip()]
    tshow = [t for t in targets if t.startswith(">") or "12." in t or "11." in t or "10.2" in t][:2]
    if not tshow:
        tshow = targets[:2]

    if re.search(r"\bLLDP\b", line, re.I):
        return "lldp", "`no feature lldp` (or restrict LLDP to unused interfaces)"
    if re.search(r"\bNX-API\b", line, re.I):
        return "nxapi", "`no feature nxapi` or lock NX-API to mgmt ACL"
    if re.search(r"GlobalProtect", line, re.I):
        return "gp", "restrict GlobalProtect portal/gateway exposure (interim)"
    if re.search(r"User-ID|Captive Portal", line, re.I):
        return "userid", "tighten User-ID / captive-portal exposure (interim)"
    if tshow:
        train = "; ".join(tshow)
        if "pan" in vendor or "palo" in vendor:
            return "upgrade_pan", f"upgrade PAN-OS to fixed train ({train})"
        return "upgrade_nxos", f"upgrade NX-OS to fixed train ({train})"

    # Advisory-only / no feature map
    prop = proposal.get("proposal")
    lines = prop if isinstance(prop, list) else ([prop] if prop else [])
    adv = ""
    for x in lines:
        s = str(x)
        if "cisco-sa-" in s.lower():
            m = re.search(r"cisco-sa-[\w-]+", s, re.I)
            if m:
                adv = m.group(0)
                break
    if "pan" in vendor or "palo" in str(proposal.get("hostname") or "").lower():
        base = "schedule PAN-OS upgrade to vendor-fixed train"
    else:
        base = "schedule NX-OS upgrade to vendor-fixed train (no safe feature toggle)"
    if adv:
        base += f"; advisory {adv}"
    return "upgrade_generic", base


def _format_action_line(host_short: str, action: str, cves: list[str], *, edge_fw: bool = False) -> str:
    cve_bit = ", ".join(cves[:4])
    if len(cves) > 4:
        cve_bit += f" (+{len(cves) - 4} more)"
    if edge_fw and not action.lower().startswith("upgrade"):
        return f"On {host_short}: {action} — {cve_bit}."
    return f"On {host_short}: {action} — {cve_bit}."


def _group_proposals_by_host(proposals: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    by_host: dict[str, list[dict[str, Any]]] = {}
    for p in proposals:
        host = str(p.get("hostname") or "").strip()
        if not host:
            continue
        by_host.setdefault(host, []).append(p)
    return by_host


def _dedupe_actions(proposals: list[dict[str, Any]], host: str) -> list[str]:
    """Merge same action type on one host into one line with multiple CVEs."""
    buckets: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    upgrade_cves: list[str] = []
    upgrade_trains: list[str] = []
    for p in proposals:
        key, phrase = _action_phrase(p)
        cve = str(p.get("cve") or "?")
        targets = [str(t) for t in (p.get("target_versions") or []) if str(t).strip()]
        tshow = [t for t in targets if t.startswith(">") or "12." in t or "11." in t or "10.2" in t]
        if not tshow:
            tshow = targets[:2]
        if tshow:
            if cve not in upgrade_cves:
                upgrade_cves.append(cve)
            for t in tshow:
                if t not in upgrade_trains:
                    upgrade_trains.append(t)
        if key not in buckets:
            buckets[key] = {"phrase": phrase, "cves": []}
            order.append(key)
        if cve not in buckets[key]["cves"]:
            buckets[key]["cves"].append(cve)

    short = _short_host(host)
    edge = "palo" in host.lower() or "pan" in host.lower()
    lines = []
    for key in order:
        # Skip generic/version upgrade keys if we will emit a consolidated upgrade line
        if edge and key in {"upgrade_pan", "upgrade_generic"} and upgrade_trains:
            continue
        b = buckets[key]
        lines.append(_format_action_line(short, b["phrase"], b["cves"], edge_fw=edge))

    if edge and upgrade_trains:
        train = "; ".join(upgrade_trains[:4])
        cves = upgrade_cves or [c for k in order for c in buckets[k]["cves"]]
        # unique preserve order
        seen: set[str] = set()
        uniq = []
        for c in cves:
            if c not in seen:
                seen.add(c)
                uniq.append(c)
        lines.append(
            _format_action_line(
                short,
                f"upgrade PAN-OS to minimum fixed train ({train})",
                uniq,
                edge_fw=True,
            )
        )
    return lines


def _conflicts_for_host(conflicts: list[dict[str, Any]], host: str) -> list[dict[str, Any]]:
    h = host.lower()
    short = _short_host(host).lower()
    out = []
    for c in conflicts:
        src = str(c.get("source_device") or "").lower()
        if src == h or _short_host(src).lower() == short:
            out.append(c)
            # also match when source is short form
        elif short and short in src:
            out.append(c)
    return out


def _unique_targets(conflicts: list[dict[str, Any]], relation: str, *, limit: int = 6) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for c in conflicts:
        if str(c.get("relation") or "") != relation:
            continue
        t = str(c.get("impacted_device") or "").strip()
        if not t or t.lower() in seen:
            continue
        seen.add(t.lower())
        out.append(t)
        if len(out) >= limit:
            break
    return out


def _has_relation(conflicts: list[dict[str, Any]], *relations: str) -> bool:
    wanted = {r.lower() for r in relations}
    return any(str(c.get("relation") or "").lower() in wanted for c in conflicts)


def _verify_and_cautions(
    *,
    host: str,
    role: str,
    host_conflicts: list[dict[str, Any]],
    all_conflicts: list[dict[str, Any]],
) -> list[str]:
    """Blast-aware verify + caution lines for a device window."""
    short = _short_host(host)
    lines: list[str] = []

    # Pre-action cautions (shown after actions, before final verify — caller merges)
    cautions: list[str] = []

    if _has_relation(host_conflicts, "single_spine"):
        cautions.append(
            f"Caution: {short} is the only reachable spine — treat this window as fabric-critical."
        )
    if _has_relation(host_conflicts, "mgmt_plane"):
        cautions.append(
            f"Caution: NX-API / mgmt-plane change on {short} — confirm alternate management path first."
        )
    if role == ROLE_EDGE_FW and _has_relation(host_conflicts, "service_impact"):
        if any("globalprotect" in str(c.get("what_breaks") or "").lower() for c in host_conflicts):
            cautions.append(
                "Caution: GlobalProtect / VPN users may be impacted — notify remote-access owners."
            )
        if any("user-id" in str(c.get("what_breaks") or "").lower() for c in host_conflicts):
            cautions.append(
                "Caution: User-ID / captive-portal changes may affect identity-based policy."
            )
        if not cautions or not any("VPN" in x or "User-ID" in x for x in cautions):
            cautions.append(
                f"Caution: service-impacting change on edge firewall {short}."
            )

    if _has_relation(all_conflicts, "coordinated_change") and role == ROLE_LEAF:
        cautions.append(
            "Note: keep this leaf window separate from edge-firewall changes (`coordinated_change`)."
        )
    if _has_relation(all_conflicts, "coordinated_change") and role == ROLE_EDGE_FW:
        cautions.append(
            "Note: apply only after leaf/spine windows are closed (`coordinated_change`)."
        )
    if _has_relation(host_conflicts, "vpc_peer", "ha_peer"):
        peers = _unique_targets(host_conflicts, "vpc_peer") + _unique_targets(
            host_conflicts, "ha_peer"
        )
        if peers:
            cautions.append(
                "Caution: HA/VPC peer risk with "
                + ", ".join(_short_host(p) for p in peers[:3])
                + " — do not change peers in the same window."
            )

    lines.extend(cautions)

    # Verify line enriched with blast peers
    l3 = _unique_targets(host_conflicts, "l3_neighbor")
    uplinks = [
        t
        for t in _unique_targets(host_conflicts, "uplink")
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", t)
    ]
    fw_paths = [
        t
        for t in _unique_targets(host_conflicts, "firewall_path")
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", t)
    ]

    if role == ROLE_LEAF:
        parts = [f"Verify {short} uplinks"]
        if uplinks:
            parts.append("to " + ", ".join(_short_host(u) for u in uplinks[:3]))
        parts.append("and path to edge firewall")
        if fw_paths:
            parts.append("(" + ", ".join(_short_host(f) for f in fw_paths[:2]) + ")")
        verify = " ".join(parts) + "."
        if l3:
            verify += " Confirm BGP/L3 to " + ", ".join(l3[:4])
            if len(l3) > 4:
                verify += f" (+{len(l3) - 4} more)"
            verify += "."
        verify += " Close this window."
    elif role == ROLE_SPINE:
        verify = f"Verify leaf–spine links involving {short}."
        if uplinks:
            verify += " Check peers " + ", ".join(_short_host(u) for u in uplinks[:4]) + "."
        if l3:
            verify += " Confirm BGP/L3 to " + ", ".join(l3[:4]) + "."
        if _has_relation(host_conflicts, "single_spine"):
            verify += " Re-check fabric forwarding after the only-spine change."
        verify += " Close this window."
    elif role == ROLE_EDGE_FW:
        verify = f"Post-checks on {short}: dataplane, HA state"
        if _has_relation(host_conflicts, "service_impact"):
            verify += ", GlobalProtect/User-ID as applicable"
        verify += "; document changes and close the window."
    else:
        verify = f"Verify {short} health and dependent paths. Close this window."
        if l3:
            verify = (
                f"Verify {short} health; confirm BGP/L3 to "
                + ", ".join(l3[:4])
                + ". Close this window."
            )

    lines.append(verify)
    return lines


def build_apply_sequence(
    fabric_graph: dict[str, Any],
    proposals: list[dict[str, Any]],
    *,
    conflicts_flat: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build maintenance-window apply sequence (deterministic, propose-only)."""
    graph = fabric_graph if isinstance(fabric_graph, dict) else {"nodes": [], "edges": []}
    by_host = _group_proposals_by_host(list(proposals or []))
    conflicts = list(conflicts_flat or [])

    leaves = sorted(
        [h for h in by_host if _role_of(h, graph) == ROLE_LEAF],
        key=lambda x: x.lower(),
    )
    spines = sorted(
        [h for h in by_host if _role_of(h, graph) == ROLE_SPINE],
        key=lambda x: x.lower(),
    )
    fws = sorted(
        [h for h in by_host if _role_of(h, graph) == ROLE_EDGE_FW],
        key=lambda x: x.lower(),
    )
    others = sorted(
        [h for h in by_host if h not in leaves and h not in spines and h not in fws],
        key=lambda x: x.lower(),
    )

    windows: list[dict[str, Any]] = []
    step_no = 1

    # Window 1 — Prep from firewall_path / coordinated_change / service_impact
    fw_names = _edge_fw_names(graph, list(proposals or []))
    need_prep = (
        _has_firewall_path(graph)
        or bool(fw_names)
        or _has_relation(conflicts, REL_FIREWALL_PATH, "coordinated_change", "service_impact")
    )
    if need_prep and (leaves or spines or fws or by_host):
        fw_label = ", ".join(_short_host(x) for x in (fw_names or fws or ["edge firewall"]))
        prep_steps = [
            {
                "step": step_no,
                "text": (
                    f"Fail over / maintenance-path {fw_label} before touching leaves "
                    f"(`firewall_path`)."
                ),
            },
            {
                "step": step_no + 1,
                "text": (
                    "Confirm dual-path / backup route; notify stakeholders; open change ticket."
                ),
            },
        ]
        step_no += 2
        if _has_relation(conflicts, "coordinated_change"):
            prep_steps.append(
                {
                    "step": step_no,
                    "text": (
                        "Plan separate windows for leaf/spine underlay vs edge-firewall "
                        "changes (`coordinated_change`)."
                    ),
                }
            )
            step_no += 1
        if _has_relation(conflicts, "service_impact") and fws:
            prep_steps.append(
                {
                    "step": step_no,
                    "text": (
                        "Notify VPN / User-ID stakeholders before the edge-firewall window "
                        "(`service_impact`)."
                    ),
                }
            )
            step_no += 1
        windows.append(
            {
                "window": 1,
                "title": "Prep (no device change)",
                "device": None,
                "steps": prep_steps,
            }
        )

    def _device_window(title: str, host: str, note: str = "") -> None:
        nonlocal step_no
        actions = _dedupe_actions(by_host[host], host)
        steps = []
        for line in actions:
            steps.append({"step": step_no, "text": line})
            step_no += 1

        role = _role_of(host, graph)
        host_conflicts = _conflicts_for_host(conflicts, host)
        for line in _verify_and_cautions(
            host=host,
            role=role,
            host_conflicts=host_conflicts,
            all_conflicts=conflicts,
        ):
            steps.append({"step": step_no, "text": line})
            step_no += 1

        win_title = title
        notes: list[str] = []
        if note:
            notes.append(note)
        if role == ROLE_LEAF and len(leaves) > 1 and "not same window" not in (note or ""):
            notes.append("not same window as other leaves")
        if _has_relation(host_conflicts, "single_spine"):
            notes.append("only reachable spine — high risk")
        if notes:
            # dedupe preserve order
            seen: set[str] = set()
            uniq = []
            for n in notes:
                if n not in seen:
                    seen.add(n)
                    uniq.append(n)
            win_title = f"{title} ({'; '.join(uniq)})"

        windows.append(
            {
                "window": len(windows) + 1,
                "title": win_title,
                "device": host,
                "steps": steps,
            }
        )

    for host in leaves:
        peer_note = "not same window as other leaves" if len(leaves) > 1 else ""
        _device_window(f"{_short_host(host)} only", host, peer_note)

    for host in others:
        _device_window(f"{_short_host(host)} only", host)

    for host in spines:
        _device_window(f"{_short_host(host)} only", host)

    for host in fws:
        _device_window(f"{_short_host(host)}", host)

    # Renumber window field sequentially
    for i, w in enumerate(windows, start=1):
        w["window"] = i

    text_lines = ["Apply sequence — by maintenance window"]
    if not windows:
        text_lines.append("No proposals to sequence — nothing to apply.")
    for w in windows:
        text_lines.append(f"Window {w['window']} — {w['title']}")
        for s in w["steps"]:
            text_lines.append(f"{s['step']}. {s['text']}")
        text_lines.append("")  # blank between windows

    return {
        "windows": windows,
        "apply_sequence_text": "\n".join(text_lines).strip(),
        "window_count": len(windows),
        "note": (
            "Deterministic conflict-aware windows driven by blast relations "
            "(firewall_path, l3_neighbor, service_impact, coordinated_change, "
            "single_spine, HA/VPC). Proposed only — not applied."
        ),
    }
