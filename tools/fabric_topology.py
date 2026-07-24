"""Hybrid fabric topology: static lab map + NetBox fields + config peer enrichment."""

from __future__ import annotations

import json
import re
from typing import Any

from tools.fabric_model import (
    REL_FIREWALL_PATH,
    REL_HA_PEER,
    REL_L3_NEIGHBOR,
    REL_UPLINK,
    REL_VPC_PEER,
    ROLE_EDGE_FW,
    ROLE_LEAF,
    ROLE_SPINE,
    ROLE_UNKNOWN,
    device_key,
    empty_fabric_graph,
    graph_to_dict,
    make_edge,
    make_node,
)

# Demo default: 4 Cisco + 1 Palo. Override via devices_json / fabric_id in scan_fabric.
DEFAULT_LAB_FABRIC: dict[str, Any] = {
    "fabric_id": "lab-fabric",
    "nodes": [
        {
            "hostname": "spine-1",
            "vendor": "cisco",
            "role": ROLE_SPINE,
            "site": "lab",
            "management_ip": "",
        },
        {
            "hostname": "spine-2",
            "vendor": "cisco",
            "role": ROLE_SPINE,
            "site": "lab",
            "management_ip": "",
        },
        {
            "hostname": "leaf-1",
            "vendor": "cisco",
            "role": ROLE_LEAF,
            "site": "lab",
            "management_ip": "",
            "ha_pair": True,
            "vpc_peer": "leaf-2",
        },
        {
            "hostname": "leaf-2",
            "vendor": "cisco",
            "role": ROLE_LEAF,
            "site": "lab",
            "management_ip": "",
            "ha_pair": True,
            "vpc_peer": "leaf-1",
        },
        {
            "hostname": "PaloAlto-850",
            "vendor": "paloalto",
            "role": ROLE_EDGE_FW,
            "site": "lab",
            "management_ip": "",
        },
    ],
    "edges": [
        {"source": "leaf-1", "target": "leaf-2", "relation": REL_VPC_PEER, "evidence": "static"},
        {"source": "leaf-1", "target": "spine-1", "relation": REL_UPLINK, "evidence": "static"},
        {"source": "leaf-1", "target": "spine-2", "relation": REL_UPLINK, "evidence": "static"},
        {"source": "leaf-2", "target": "spine-1", "relation": REL_UPLINK, "evidence": "static"},
        {"source": "leaf-2", "target": "spine-2", "relation": REL_UPLINK, "evidence": "static"},
        {
            "source": "leaf-1",
            "target": "PaloAlto-850",
            "relation": REL_FIREWALL_PATH,
            "evidence": "static",
        },
        {
            "source": "leaf-2",
            "target": "PaloAlto-850",
            "relation": REL_FIREWALL_PATH,
            "evidence": "static",
        },
    ],
}


def _infer_role(device: dict[str, Any]) -> str:
    explicit = str(device.get("role") or device.get("fabric_role") or "").strip().lower()
    if explicit in {ROLE_LEAF, ROLE_SPINE, ROLE_EDGE_FW}:
        return explicit
    name = device_key(device).lower()
    vendor = str(device.get("vendor") or "").lower()
    if "spine" in name:
        return ROLE_SPINE
    if "leaf" in name:
        return ROLE_LEAF
    if "palo" in name or "firewall" in name or vendor in {"paloalto", "palo", "pan"}:
        return ROLE_EDGE_FW
    device_type = str(device.get("device_type") or "").lower()
    if "firewall" in device_type:
        return ROLE_EDGE_FW
    return ROLE_UNKNOWN


def _parse_devices(devices_json: Any) -> list[dict[str, Any]]:
    if devices_json is None or devices_json == "":
        return []
    if isinstance(devices_json, list):
        return [d for d in devices_json if isinstance(d, dict)]
    if isinstance(devices_json, dict):
        if isinstance(devices_json.get("devices"), list):
            return [d for d in devices_json["devices"] if isinstance(d, dict)]
        if isinstance(devices_json.get("nodes"), list):
            return [d for d in devices_json["nodes"] if isinstance(d, dict)]
        return [devices_json]
    parsed = json.loads(str(devices_json))
    return _parse_devices(parsed)


def load_static_fabric(fabric_id: str = "lab-fabric") -> dict[str, Any]:
    if fabric_id in ("", "lab-fabric", "default", "lab"):
        graph = empty_fabric_graph(fabric_id="lab-fabric")
        for n in DEFAULT_LAB_FABRIC["nodes"]:
            graph["nodes"].append(
                make_node(
                    hostname=n["hostname"],
                    vendor=n.get("vendor", ""),
                    role=n.get("role", ROLE_UNKNOWN),
                    site=n.get("site", ""),
                    management_ip=n.get("management_ip", ""),
                    ha_pair=bool(n.get("ha_pair")),
                    extra={"vpc_peer": n.get("vpc_peer")} if n.get("vpc_peer") else None,
                )
            )
        for e in DEFAULT_LAB_FABRIC["edges"]:
            graph["edges"].append(
                make_edge(
                    source=e["source"],
                    target=e["target"],
                    relation=e["relation"],
                    evidence=e.get("evidence") or "static",
                )
            )
        return graph
    return empty_fabric_graph(fabric_id=fabric_id or "custom")


def build_fabric_graph(
    devices: list[dict[str, Any]] | None = None,
    *,
    fabric_id: str = "lab-fabric",
    use_static_defaults: bool = True,
) -> dict[str, Any]:
    """Build hybrid graph from optional device list + static demo edges when matching."""
    devices = devices or []
    if not devices and use_static_defaults:
        return load_static_fabric(fabric_id)

    graph = empty_fabric_graph(fabric_id=fabric_id or "lab-fabric")
    by_host: dict[str, dict[str, Any]] = {}

    for d in devices:
        host = device_key(d)
        if not host:
            continue
        cfs = d.get("custom_fields") if isinstance(d.get("custom_fields"), dict) else {}
        ha = bool(
            d.get("ha_pair")
            or d.get("is_ha")
            or d.get("vpc_peer")
            or cfs.get("ha_pair")
            or cfs.get("is_ha")
            or cfs.get("vpc_peer")
        )
        node = make_node(
            hostname=host,
            vendor=str(d.get("vendor") or ""),
            role=_infer_role(d),
            site=str(d.get("site") or ""),
            management_ip=str(d.get("management_ip") or d.get("primary_ip") or d.get("host") or ""),
            ha_pair=ha,
            reachable=d.get("reachable"),
            extra={
                "nos": d.get("nos"),
                "platform": d.get("platform"),
                "serial": d.get("serial"),
                "vpc_peer": d.get("vpc_peer") or cfs.get("vpc_peer"),
                "ha_role": d.get("ha_role") or cfs.get("ha_role"),
            },
        )
        by_host[host.lower()] = node
        graph["nodes"].append(node)

        peer = str(node.get("vpc_peer") or "").strip()
        if peer:
            graph["edges"].append(
                make_edge(source=host, target=peer, relation=REL_VPC_PEER, evidence="netbox_or_inventory")
            )

    # Overlay static edges among hosts that exist in this inventory
    static = load_static_fabric("lab-fabric") if use_static_defaults else empty_fabric_graph()
    known = {n["hostname"].lower() for n in graph["nodes"]}
    for e in static.get("edges") or []:
        s, t = str(e.get("source") or ""), str(e.get("target") or "")
        if s.lower() in known and t.lower() in known:
            graph["edges"].append(
                make_edge(
                    source=s,
                    target=t,
                    relation=str(e.get("relation") or REL_UPLINK),
                    evidence="static_overlay",
                )
            )

    # Soft role-based edges if static did not cover: all leaves → edge_fw, leaves → spines
    leaves = [n for n in graph["nodes"] if n.get("role") == ROLE_LEAF]
    spines = [n for n in graph["nodes"] if n.get("role") == ROLE_SPINE]
    fws = [n for n in graph["nodes"] if n.get("role") == ROLE_EDGE_FW]
    existing = {(e["source"].lower(), e["target"].lower(), e["relation"]) for e in graph["edges"]}
    for leaf in leaves:
        for spine in spines:
            key = (leaf["hostname"].lower(), spine["hostname"].lower(), REL_UPLINK)
            if key not in existing:
                graph["edges"].append(
                    make_edge(
                        source=leaf["hostname"],
                        target=spine["hostname"],
                        relation=REL_UPLINK,
                        evidence="role_inferred",
                    )
                )
        for fw in fws:
            key = (leaf["hostname"].lower(), fw["hostname"].lower(), REL_FIREWALL_PATH)
            if key not in existing:
                graph["edges"].append(
                    make_edge(
                        source=leaf["hostname"],
                        target=fw["hostname"],
                        relation=REL_FIREWALL_PATH,
                        evidence="role_inferred",
                    )
                )

    _ = by_host  # reserved for future peer resolution
    return graph


def enrich_graph_from_config(graph: dict[str, Any], hostname: str, config_text: str) -> dict[str, Any]:
    """Add peer edges inferred from a device running-config (best-effort)."""
    if not config_text or not hostname:
        return graph
    text = config_text
    edges = list(graph.get("edges") or [])
    existing = {(e["source"].lower(), e["target"].lower(), e["relation"]) for e in edges}

    def _add(target: str, relation: str, evidence: str) -> None:
        t = target.strip()
        if not t or t.lower() == hostname.lower():
            return
        key = (hostname.lower(), t.lower(), relation)
        if key in existing:
            return
        edges.append(make_edge(source=hostname, target=t, relation=relation, evidence=evidence))
        existing.add(key)

    # NX-OS VPC peer keepalive / peer-gateway domain often lists peer IP; hostname less common.
    m = re.search(r"(?im)^\s*vpc\s+domain\s+\d+", text)
    if m:
        peer = re.search(r"(?im)^\s*peer-keepalive\s+destination\s+(\S+)", text)
        if peer:
            _add(peer.group(1), REL_VPC_PEER, "config:vpc peer-keepalive")

    # BGP neighbors
    for m in re.finditer(r"(?im)^\s*neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+", text):
        _add(m.group(1), REL_L3_NEIGHBOR, "config:bgp_neighbor")

    # PAN HA peer
    m = re.search(r"(?im)high-availability\s+peer(?:-ip)?\s+(\S+)", text)
    if m:
        _add(m.group(1), REL_HA_PEER, "config:pan_ha_peer")
    m = re.search(r"(?im)set\s+deviceconfig\s+high-availability\s+interface\s+ha1\s+peer-ip\s+(\S+)", text)
    if m:
        _add(m.group(1), REL_HA_PEER, "config:pan_ha1_peer")

    graph = {**graph, "edges": edges}
    return graph


def mark_node_reachable(graph: dict[str, Any], hostname: str, reachable: bool, error: str = "") -> None:
    for n in graph.get("nodes") or []:
        if str(n.get("hostname") or "").lower() == hostname.lower():
            n["reachable"] = reachable
            if error:
                n["error"] = error
            return


def resolve_scan_targets(
    devices_json: Any = "",
    *,
    fabric_id: str = "lab-fabric",
) -> dict[str, Any]:
    """Resolve device list for scan_fabric.

    Priority: explicit devices_json → else static lab fabric nodes (IPs may be empty;
    caller should enrich from NetBox when available).
    """
    devices = _parse_devices(devices_json)
    if devices:
        graph = build_fabric_graph(devices, fabric_id=fabric_id or "lab-fabric")
        return {
            "fabric_id": graph.get("fabric_id"),
            "devices": devices,
            "fabric_graph": graph_to_dict(graph),
            "source": "devices_json",
        }

    graph = load_static_fabric(fabric_id)
    devices = [
        {
            "hostname": n["hostname"],
            "vendor": n.get("vendor"),
            "role": n.get("role"),
            "site": n.get("site"),
            "management_ip": n.get("management_ip") or "",
            "host": n.get("management_ip") or "",
            "ha_pair": n.get("ha_pair"),
            "vpc_peer": n.get("vpc_peer"),
        }
        for n in graph.get("nodes") or []
    ]
    return {
        "fabric_id": graph.get("fabric_id"),
        "devices": devices,
        "fabric_graph": graph_to_dict(graph),
        "source": "static_lab_fabric",
        "note": (
            "Using static lab fabric map. Pass devices_json with management_ip "
            "(from NetBox normalize) for live SSH."
        ),
    }
