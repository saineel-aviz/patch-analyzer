"""Fabric graph types for multi-device scan and blast-radius analysis."""

from __future__ import annotations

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
