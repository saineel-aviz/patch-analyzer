# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Fabric graph types, helpers, and topology builders."""

from __future__ import annotations

import json
import re
from typing import Any

ROLE_LEAF = "leaf"
ROLE_SPINE = "spine"
ROLE_EDGE_FW = "edge_fw"
ROLE_UNKNOWN = "unknown"

REL_VPC_PEER = "vpc_peer"
REL_HA_PEER = "ha_peer"
REL_UPLINK = "uplink"
REL_L3_NEIGHBOR = "l3_neighbor"
REL_FIREWALL_PATH = "firewall_path"


def device_key(device: dict[str, Any]) -> str:
    return str(
        device.get("hostname")
        or device.get("name")
        or device.get("management_ip")
        or device.get("host")
        or device.get("device_id")
        or ""
    ).strip()


def empty_fabric_graph(*, fabric_id: str = "lab-fabric") -> dict[str, Any]:
    return {
        "fabric_id": fabric_id,
        "nodes": [],
        "edges": [],
    }


def make_node(
    *,
    hostname: str,
    vendor: str = "",
    role: str = ROLE_UNKNOWN,
    site: str = "",
    management_ip: str = "",
    ha_pair: bool = False,
    reachable: bool | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    node = {
        "device_id": hostname,
        "hostname": hostname,
        "vendor": vendor,
        "role": role or ROLE_UNKNOWN,
        "site": site,
        "management_ip": management_ip,
        "ha_pair": bool(ha_pair),
        "reachable": reachable,
    }
    if extra:
        node.update(extra)
    return node


def make_edge(
    *,
    source: str,
    target: str,
    relation: str,
    evidence: str = "",
) -> dict[str, Any]:
    return {
        "source": source,
        "target": target,
        "relation": relation,
        "evidence": evidence,
    }


def graph_to_dict(graph: dict[str, Any]) -> dict[str, Any]:
    """Normalize graph payload for tool returns."""
    return {
        "fabric_id": graph.get("fabric_id") or "lab-fabric",
        "nodes": list(graph.get("nodes") or []),
        "edges": list(graph.get("edges") or []),
        "node_count": len(graph.get("nodes") or []),
        "edge_count": len(graph.get("edges") or []),
    }


def parse_json(
    value: Any,
    label: str | None = None,
    *,
    allow_empty: bool = False,
) -> Any:
    """Parse JSON string or pass through dict/list."""
    if isinstance(value, (dict, list)):
        return value
    if value is None or str(value).strip() == "":
        if allow_empty:
            return None
        if label:
            raise ValueError(f"{label} is empty")
        return None
    return json.loads(str(value))


def coerce_bool(value: Any, *, default: bool = True) -> bool:
    """NCP/LLM often passes '' for omitted bools — treat empty as default."""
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


def coerce_int(value: Any, *, default: int) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def device_identity_blob(device: dict[str, Any]) -> str:
    return " ".join(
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


def is_palo(device: dict[str, Any]) -> bool:
    blob = device_identity_blob(device)
    return "palo" in blob or "pan-os" in blob or "panos" in blob or "pa-850" in blob


def is_cisco_nexus(device: dict[str, Any]) -> bool:
    blob = device_identity_blob(device)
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
    return "cisco" in blob and ("leaf" in blob or "spine" in blob)


def infer_fabric_role(device: dict[str, Any]) -> str:
    """Infer leaf / spine / edge_fw / unknown from inventory fields."""
    explicit = str(device.get("role") or device.get("fabric_role") or "").strip().lower()
    if explicit in {ROLE_LEAF, ROLE_SPINE, ROLE_EDGE_FW}:
        return explicit
    name = device_key(device).lower()
    vendor = str(device.get("vendor") or "").lower()
    if is_palo(device) or "firewall" in name or vendor in {"paloalto", "palo", "pan"}:
        return ROLE_EDGE_FW
    if "spine" in name:
        return ROLE_SPINE
    if "leaf" in name:
        return ROLE_LEAF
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


def build_fabric_graph(
    devices: list[dict[str, Any]] | None = None,
    *,
    fabric_id: str = "lab-fabric",
) -> dict[str, Any]:
    """Build fabric graph from device inventory (NetBox / scan targets)."""
    devices = devices or []
    graph = empty_fabric_graph(fabric_id=fabric_id or "lab-fabric")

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
            role=infer_fabric_role(d),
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
        graph["nodes"].append(node)

        peer = str(node.get("vpc_peer") or "").strip()
        if peer:
            graph["edges"].append(
                make_edge(source=host, target=peer, relation=REL_VPC_PEER, evidence="netbox_or_inventory")
            )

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

    m = re.search(r"(?im)^\s*vpc\s+domain\s+\d+", text)
    if m:
        peer = re.search(r"(?im)^\s*peer-keepalive\s+destination\s+(\S+)", text)
        if peer:
            _add(peer.group(1), REL_VPC_PEER, "config:vpc peer-keepalive")

    for m in re.finditer(r"(?im)^\s*neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+", text):
        _add(m.group(1), REL_L3_NEIGHBOR, "config:bgp_neighbor")

    m = re.search(r"(?im)high-availability\s+peer(?:-ip)?\s+(\S+)", text)
    if m:
        _add(m.group(1), REL_HA_PEER, "config:pan_ha_peer")
    m = re.search(
        r"(?im)set\s+deviceconfig\s+high-availability\s+interface\s+ha1\s+peer-ip\s+(\S+)",
        text,
    )
    if m:
        _add(m.group(1), REL_HA_PEER, "config:pan_ha1_peer")

    return {**graph, "edges": edges}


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
    """Resolve device list for a fabric scan from explicit devices_json only."""
    devices = _parse_devices(devices_json)
    if devices:
        graph = build_fabric_graph(devices, fabric_id=fabric_id or "lab-fabric")
        return {
            "ok": True,
            "fabric_id": graph.get("fabric_id"),
            "devices": devices,
            "fabric_graph": graph_to_dict(graph),
            "source": "devices_json",
        }

    empty = empty_fabric_graph(fabric_id=fabric_id or "lab-fabric")
    return {
        "ok": False,
        "fabric_id": empty.get("fabric_id"),
        "devices": [],
        "fabric_graph": graph_to_dict(empty),
        "source": "empty",
        "note": (
            "No devices provided. Pass NetBox-normalized devices_json with "
            "management_ip, or use stage_netbox_fabric_devices + "
            "run_cisco_palo_fabric_vuln_workflow."
        ),
    }
