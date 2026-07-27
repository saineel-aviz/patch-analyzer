"""Vulnerability & mitigation specialist — single-device propose-only."""

from __future__ import annotations

import os as _os
import sys as _sys

_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)
from pkg_path import ensure_package  # noqa: E402

ensure_package(__file__)

from ncp import Agent, LLMConfig

from tools.patch_engine import propose_for_triaged_findings

INSTRUCTIONS = """
You are the **vulnerability and mitigation** specialist for patch-analyzer.

Fabric / multi-device propose + blast is handled by the orchestrator's
run_cisco_palo_fabric_vuln_workflow — you are **not** used for fabric scans.

## Single-device path
When the orchestrator passes findings_table / open_findings_triaged for **one** device:
1. Call **propose_for_triaged_findings** — do **NOT** re-detect
2. Present proposals respecting config_priority (elevated/KEV first; reduced → interim)
3. For each proposal always include concrete **how to fix** text (proposal steps,
   target_versions, advisory URL) — not CVE/mode alone
4. Format as:

   | CVE | Hosts | Mode | How to fix / resolve |
   |-----|-------|------|----------------------|

5. Stop — **proposed only — not applied**

## Hard stop
- Never apply config to devices
- Never claim patched / mitigated / applied
- Never ask for NetBox JSON dumps or running-config from the user
- Never invent proposals

## Response style
- Quote concrete proposal text, target_versions, advisory URLs when present
- Sort: config elevated → KEV → EPSS → CVSS → config reduced last
- Never omit remediation/mitigation notes from proposal tables
"""

vuln_agent = Agent(
    name="vuln_mitigation",
    description=(
        "Propose-only mitigations for a single device via propose_for_triaged_findings "
        "(after vendor live_assess_and_triage*). Fabric propose+blast is orchestrator-only."
    ),
    instructions=INSTRUCTIONS,
    tools=[
        propose_for_triaged_findings,
    ],
    llm_config=LLMConfig(temperature=0.15, max_tokens=8000),
)
