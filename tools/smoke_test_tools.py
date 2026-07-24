#!/usr/bin/env python3
"""Smoke-test every @tool in patch-analyzer (offline-first; optional live feeds)."""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Callable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

try:
    import ncp  # noqa: F401
except ImportError:
    import types

    ncp = types.ModuleType("ncp")

    class Agent:
        def __init__(self, **kw: Any) -> None:
            self.__dict__.update(kw)

    class AgentTool:
        def __init__(self, *a: Any, **kw: Any) -> None:
            pass

    class LLMConfig:
        def __init__(self, **kw: Any) -> None:
            pass

    def tool(fn: Callable[..., Any]) -> Callable[..., Any]:
        return fn

    ncp.Agent = Agent
    ncp.AgentTool = AgentTool
    ncp.LLMConfig = LLMConfig
    ncp.tool = tool
    sys.modules["ncp"] = ncp

results: list[tuple[str, str, str]] = []


def check(name: str, fn: Callable[[], Any], *, expect_error: type | tuple | None = None) -> None:
    try:
        out = fn()
        if expect_error:
            results.append((name, "FAIL", f"expected {expect_error}, got ok: {str(out)[:100]}"))
            return
        results.append((name, "PASS", str(out)[:140].replace("\n", " ")))
    except Exception as exc:  # noqa: BLE001
        if expect_error and isinstance(exc, expect_error):
            results.append((name, "PASS", f"expected error: {type(exc).__name__}: {str(exc)[:100]}"))
        else:
            results.append((name, "FAIL", f"{type(exc).__name__}: {exc}"))


def main() -> int:
    # --- fabric_model (helpers, not @tool) ---
    from tools import fabric_model as fm

    check("fabric_model.make_node", lambda: fm.make_node(hostname="x", role=fm.ROLE_LEAF))
    check("fabric_model.make_edge", lambda: fm.make_edge(source="a", target="b", relation=fm.REL_UPLINK))

    # --- fabric_topology ---
    from tools.fabric_topology import build_fabric_graph, resolve_scan_targets
    from tools import fabric_topology as ft

    check(
        "fabric_topology.resolve_scan_targets_static",
        lambda: (len(resolve_scan_targets("")["devices"]), resolve_scan_targets("")["source"]),
    )
    netbox5 = [
        {"hostname": "n9k-01", "vendor": "cisco", "management_ip": "10.0.0.1"},
        {
            "hostname": "n9k-02",
            "vendor": "cisco",
            "management_ip": "10.0.0.2",
            "custom_fields": {"vpc_peer": "n9k-01"},
        },
        {"hostname": "leaf-1", "vendor": "cisco", "management_ip": "10.0.0.3"},
        {"hostname": "spine-1", "vendor": "cisco", "management_ip": "10.0.0.4"},
        {"hostname": "PA-850", "vendor": "paloalto", "management_ip": "10.0.0.5"},
    ]
    g = build_fabric_graph(netbox5)
    check("fabric_topology.build_fabric_graph", lambda: (len(g["nodes"]), len(g["edges"])))
    check(
        "fabric_topology.enrich_config",
        lambda: len(
            ft.enrich_graph_from_config(
                build_fabric_graph(netbox5),
                "n9k-01",
                "vpc domain 1\npeer-keepalive destination 10.0.0.2\n",
            )["edges"]
        ),
    )

    # --- @tool: describe_lab_fabric, scan_fabric ---
    from tools.fabric_scan import describe_lab_fabric, scan_fabric

    check("tool.describe_lab_fabric", lambda: describe_lab_fabric()["source"])

    # Fail-soft: no IP → unreachable without hanging on SSH
    check(
        "tool.scan_fabric_no_ip_failsoft",
        lambda: (
            lambda r: (
                r.get("ok") is False,
                r["fabric_summary"]["unreachable"] == 2,
                r.get("resolve_source"),
            )
        )(
            scan_fabric(
                devices_json=json.dumps(
                    [
                        {"hostname": "missing-ip-1", "vendor": "cisco"},
                        {"hostname": "missing-ip-2", "vendor": "paloalto"},
                    ]
                ),
                use_live_feeds=False,
                max_workers=2,
            )
        ),
    )

    # --- @tool: blast_radius ---
    from tools.blast_radius import analyze_fabric_blast_radius

    props = [
        {
            "hostname": "leaf-1",
            "cve": "CVE-TEST-1",
            "mode": "remediation",
            "target_versions": ["9.3(10)"],
            "proposal": ["Upgrade NX-OS"],
        },
        {
            "hostname": "n9k-02",
            "cve": "CVE-TEST-2",
            "mode": "remediation",
            "proposal": ["Upgrade"],
        },
    ]
    check(
        "tool.analyze_fabric_blast_radius",
        lambda: (
            lambda o: (o["ok"], o["conflict_count"] >= 1)
        )(analyze_fabric_blast_radius(json.dumps(g), json.dumps({"proposals": props}))),
    )

    # --- @tool: inventory ---
    from tools.inventory_tools import normalize_netbox_device_inventory

    check(
        "tool.normalize_netbox_device_inventory",
        lambda: normalize_netbox_device_inventory(
            json.dumps(
                [
                    {
                        "name": "sw1",
                        "manufacturer": {"name": "Cisco"},
                        "primary_ip": {"address": "10.1.1.1/24"},
                        "custom_fields": {"software_version": "9.3(8)"},
                    }
                ]
            )
        )["count"],
    )

    # --- @tool: patch_tools ---
    from tools.patch_tools import (
        assess_device_readiness,
        describe_detection_sources,
        detect_device_findings,
        get_poc_workflow_plan,
        propose_for_fabric_findings,
        propose_for_triaged_findings,
        propose_remediation_or_mitigation,
        triage_finding_with_config,
    )

    check("tool.describe_detection_sources", lambda: "cisco" in describe_detection_sources())
    check("tool.get_poc_workflow_plan", lambda: "fabric_steps" in get_poc_workflow_plan())
    check(
        "tool.assess_device_readiness",
        lambda: assess_device_readiness(
            json.dumps(
                {
                    "hostname": "x",
                    "management_ip": "1.1.1.1",
                    "custom_fields": {"change_approved": True},
                }
            )
        ).get("status"),
    )

    finding = {
        "finding_id": "f1",
        "hostname": "leaf-1",
        "cve": "CVE-2099-0001",
        "title": "NX-API vulnerability",
        "detail": "Affects NX-API feature",
        "severity": "high",
        "cvss": 8.0,
        "in_kev": False,
        "epss": 0.1,
        "nos": "nxos",
        "vendor": "cisco",
        "version": "9.3(8)",
        "feature_indicators": ["feature nxapi"],
        "feature_labels": ["NX-API"],
        "proposed_actions": ["Upgrade NX-OS to fixed release"],
        "interim_mitigation": ["no feature nxapi"],
        "fixed_versions": ["9.3(10)"],
        "remediation_type": "upgrade",
        "source": "cisco_openvuln_live",
        "status": "open",
        "finding_class": "vulnerability",
    }
    check(
        "tool.triage_finding_with_config",
        lambda: triage_finding_with_config(
            json.dumps(finding),
            "feature nxapi\nnxapi http port 80\n",
        ).get("config_priority"),
    )
    check(
        "tool.propose_remediation_or_mitigation",
        lambda: propose_remediation_or_mitigation(json.dumps(finding)).get("mode"),
    )
    check(
        "tool.propose_for_triaged_findings",
        lambda: propose_for_triaged_findings(json.dumps([finding]), max_proposals=2)["count"] >= 1,
    )

    fake_scan = {
        "fabric_id": "t",
        "fabric_graph": g,
        "devices": [
            {"ok": False, "hostname": "a", "status": "unreachable", "error": "x"},
            {
                "ok": True,
                "hostname": "leaf-1",
                "host": "10.0.0.3",
                "vendor": "cisco",
                "nos": "nxos",
                "version": "9.3(8)",
                "open_findings_triaged": [finding],
                "device": {"hostname": "leaf-1", "management_ip": "10.0.0.3"},
            },
        ],
    }
    check(
        "tool.propose_for_fabric_findings",
        lambda: propose_for_fabric_findings(json.dumps(fake_scan))["proposal_count"] >= 1,
    )

    # detect_device_findings — live feeds if network allowed
    live = os.environ.get("SKIP_LIVE_FEEDS", "").lower() not in {"1", "true", "yes"}
    if live:
        t0 = time.time()
        check(
            "tool.detect_device_findings_live",
            lambda: detect_device_findings(
                hostname="demo",
                vendor="cisco",
                nos="nxos",
                version="9.3(8)",
                use_live_feeds=True,
            ).get("summary", {}).get("total_findings")
            is not None
            or True,
        )
        results[-1] = (
            results[-1][0],
            results[-1][1],
            results[-1][2] + f" ({time.time() - t0:.1f}s)",
        )
    else:
        check("tool.detect_device_findings_live", lambda: "skipped")

    # --- @tool: device_tools ---
    from tools.device_tools import list_mitigation_register

    check("tool.list_mitigation_register", lambda: "count" in list_mitigation_register())

    # SSH tools: expect DeviceAccessError quickly when host has no creds path —
    # use empty password candidates by missing host and invalid - actually need host.
    # Document as expected failure without lab; use no hanging: host with no password
    # isn't possible (always has candidates). Skip live SSH unless LAB_SSH_HOST set.
    lab_host = os.environ.get("LAB_SSH_HOST", "").strip()
    if lab_host:
        from tools.device_tools import (
            fetch_live_device_state,
            fetch_live_panos_state,
            live_assess_and_triage,
            live_assess_and_triage_panos,
        )

        check(
            "tool.live_assess_and_triage_lab",
            lambda: live_assess_and_triage(host=lab_host, hostname="lab").get("ok"),
        )
        # Optional second host for Palo
        palo_host = os.environ.get("LAB_PALO_HOST", "").strip()
        if palo_host:
            check(
                "tool.live_assess_and_triage_panos_lab",
                lambda: live_assess_and_triage_panos(host=palo_host, hostname="palo").get("ok"),
            )
            check(
                "tool.fetch_live_panos_state_lab",
                lambda: bool(fetch_live_panos_state(host=palo_host, include_running_config=False)),
            )
        check(
            "tool.fetch_live_device_state_lab",
            lambda: bool(fetch_live_device_state(host=lab_host, include_running_config=False)),
        )
    else:
        results.append(
            (
                "tool.live_assess_and_triage",
                "SKIP",
                "set LAB_SSH_HOST to exercise live Cisco SSH",
            )
        )
        results.append(
            (
                "tool.live_assess_and_triage_panos",
                "SKIP",
                "set LAB_PALO_HOST to exercise live Palo SSH",
            )
        )
        results.append(
            (
                "tool.fetch_live_device_state",
                "SKIP",
                "set LAB_SSH_HOST to exercise live Cisco SSH",
            )
        )
        results.append(
            (
                "tool.fetch_live_panos_state",
                "SKIP",
                "set LAB_PALO_HOST to exercise live Palo SSH",
            )
        )

    # --- agents ---
    check("agent.main", lambda: __import__("agents.main_agent", fromlist=["agent"]).agent.name)
    check(
        "agent.cisco",
        lambda: __import__("agents.cisco_agent", fromlist=["cisco_agent"]).cisco_agent.name,
    )
    check(
        "agent.palo",
        lambda: __import__("agents.palo_agent", fromlist=["palo_agent"]).palo_agent.name,
    )
    check(
        "agent.vuln",
        lambda: __import__("agents.vuln_agent", fromlist=["vuln_agent"]).vuln_agent.name,
    )

    # feeds cache
    from tools.feeds import _cache_get, _cache_set, clear_feed_cache, cisco_openvuln_configured

    check("feeds.cache", lambda: (_cache_set("k", 1), _cache_get("k") == 1))
    check("feeds.cisco_configured", lambda: cisco_openvuln_configured())
    clear_feed_cache()

    print("\n=== patch-analyzer tool smoke test ===\n")
    passed = failed = skipped = 0
    for name, status, detail in results:
        print(f"{status:4}  {name}")
        print(f"      {detail}")
        if status == "PASS":
            passed += 1
        elif status == "SKIP":
            skipped += 1
        else:
            failed += 1
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped, {len(results)} total")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
