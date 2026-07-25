"""Vulnerability & mitigation specialist — single-device propose-only."""

from __future__ import annotations

import os as _os
import sys as _sys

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

from ncp import Agent, LLMConfig

from tools.patch_tools import propose_for_triaged_findings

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
