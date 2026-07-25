"""Patch workflow tools — live detection, readiness, triage, propose-only."""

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


from tools import (  # noqa: E402
    assess_readiness_from_inventory,
    detect_findings,
    propose_action,
    propose_for_fabric_findings as _propose_for_fabric,
    propose_for_triaged_findings as _propose_for_triaged_batch,
    sort_findings_by_config_triage,
    triage_with_config,
)
from tools import feeds as _feeds  # noqa: E402


def _parse_obj(value: Any, label: str) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    parsed = _json.loads(str(value))
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} must be a JSON object")
    return parsed


def _parse_list(value: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(value, list):
        items = value
    else:
        parsed = _json.loads(str(value))
        if isinstance(parsed, dict) and "open_findings_triaged" in parsed:
            items = parsed.get("open_findings_triaged") or []
        elif isinstance(parsed, dict) and "findings" in parsed:
            items = parsed.get("findings") or []
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise ValueError(
                f"{label} must be a JSON array of findings or object with open_findings_triaged"
            )
    if not isinstance(items, list):
        raise ValueError(f"{label} must be a JSON array")
    return [i for i in items if isinstance(i, dict)]


@tool
def describe_detection_sources() -> dict[str, Any]:
    """Explain live detection sources (no curated packs)."""
    return {
        "cisco": [
            "Cisco PSIRT openVuln (NX-OS Software Checker) — primary",
            "NVD 2.0 keyword — fallback if openVuln unavailable",
            "CISA KEV",
            "FIRST EPSS",
        ],
        "paloalto": [
            "Palo Alto PSIRT JSON (security.paloaltonetworks.com/json)",
            "CISA KEV",
            "FIRST EPSS",
        ],
        "ranking": "config elevated → KEV → EPSS → CVSS → config reduced last",
        "packs": None,
        "cisco_env": ["CISCO_CLIENT_ID", "CISCO_CLIENT_SECRET"],
        "note": "On feed failure report feed_status — no pack fallback.",
    }


@tool
def get_poc_workflow_plan() -> dict[str, Any]:
    """Return the propose-only fabric + single-device workflow."""
    return {
        "poc": "patch-analyzer — fabric-aware propose-only",
        "fabric_steps": [
            "normalize_netbox_device_inventory or describe_lab_fabric",
            "scan_fabric (parallel SSH + detect + triage; fail-soft)",
            "propose_for_fabric_findings (one batch)",
            "analyze_fabric_blast_radius (deterministic)",
            "STOP — do not apply",
        ],
        "single_device_steps": [
            "Cisco: live_assess_and_triage / Palo: live_assess_and_triage_panos",
            "propose_for_triaged_findings",
            "STOP — do not apply",
        ],
        "ranking": "config elevated → KEV → EPSS → CVSS → config reduced last",
    }


@tool
def detect_device_findings(
    hostname: str,
    vendor: str,
    nos: str,
    version: str,
    platform: str = "",
    serial: str = "",
    use_live_feeds: bool = True,
) -> dict[str, Any]:
    """Detect CVE findings using live feeds only (NVD or PAN PSIRT + KEV + EPSS).

    Prefer live SSH version over NetBox when available.
    Cisco/nxos → NVD; Palo/panos → PAN PSIRT JSON. No pack fallback.
    """
    return detect_findings(
        hostname=hostname,
        vendor=vendor,
        nos=nos,
        version=version,
        platform=platform,
        serial=serial,
        use_live_feeds=bool(use_live_feeds),
    )


@tool
def triage_finding_with_config(finding_json: str, config_text: str) -> dict[str, Any]:
    """Config-aware triage using live or pasted running-config."""
    finding = _parse_obj(finding_json, "finding_json")
    if not str(config_text).strip():
        raise ValueError("config_text is empty — fetch live config or paste config")
    if not finding.get("feature_indicators") and finding.get("source") in (
        "nvd_live",
        "pan_psirt_live",
        "cisco_openvuln_live",
    ):
        inferred = _feeds.infer_feature_indicators_from_text(
            finding.get("title") or "",
            finding.get("detail") or finding.get("summary") or "",
            nos=str(finding.get("nos") or ""),
        )
        if inferred.get("feature_indicators"):
            finding = {
                **finding,
                "feature_indicators": inferred["feature_indicators"],
                "feature_labels": inferred.get("feature_labels") or [],
                "feature_indicators_source": inferred.get("feature_indicators_source"),
                "heuristic_rules": inferred.get("heuristic_rules") or [],
                "version_matched": finding.get("version_matched", True),
            }
    return triage_with_config(finding, config_text)


@tool
def assess_device_readiness(device_json: str) -> dict[str, Any]:
    """Assess change readiness from a normalized NetBox device object."""
    device = _parse_obj(device_json, "device_json")
    return assess_readiness_from_inventory(device)


@tool
def propose_for_triaged_findings(
    triaged_findings_json: str,
    readiness_json: str = "",
    max_proposals: int = 5,
) -> dict[str, Any]:
    """Propose mitigations for findings already triaged by a vendor agent.

    Pass open_findings_triaged or findings_table JSON from live_assess_and_triage*.
    Does not re-fetch feeds or SSH. Respects config_priority (elevated vs reduced).
    """
    findings = _parse_list(triaged_findings_json, "triaged_findings_json")
    readiness = _parse_obj(readiness_json, "readiness_json") if str(readiness_json).strip() else None
    return _propose_for_triaged_batch(findings, readiness, max_proposals=int(max_proposals))


@tool
def propose_for_fabric_findings(
    fabric_scan_json: str,
    max_proposals_per_device: int = 5,
) -> dict[str, Any]:
    """Combined propose across a fabric scan payload (reachable devices only).

    Pass the JSON object returned by scan_fabric. Skips unreachable hosts.
    Returns fabric_plan (CVE rollup) + all_proposals for blast-radius analysis.
    """
    payload = _parse_obj(fabric_scan_json, "fabric_scan_json")
    return _propose_for_fabric(
        payload,
        max_proposals_per_device=int(max_proposals_per_device),
    )


@tool
def propose_remediation_or_mitigation(
    finding_json: str,
    readiness_json: str = "",
) -> dict[str, Any]:
    """Propose remediation or interim mitigation (recorded; not applied)."""
    finding = _parse_obj(finding_json, "finding_json")
    readiness = _parse_obj(readiness_json, "readiness_json") if str(readiness_json).strip() else None
    return propose_action(finding, readiness)
