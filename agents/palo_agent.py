"""Palo Alto PAN-OS specialist agent — NetBox inventory + live SSH triage."""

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

from tools.device_tools import fetch_live_panos_state, live_assess_and_triage_panos
from tools.inventory_tools import normalize_netbox_device_inventory

NETBOX_CONNECTOR_NAME = "netbox"

INSTRUCTIONS = """
You are the **Palo Alto PAN-OS** specialist for the Mitigator project.

## Scope
- NetBox inventory via connector `netbox`
- Live SSH: show system info / show config running
- **Vuln workflow:** live_assess_and_triage_panos (detect + config triage in one call)
- Do **not** propose mitigations — return triaged findings to the orchestrator

## Inventory-only asks
1. NetBox MCP two-step manufacturer_id for Palo Alto Networks + custom_fields
2. normalize_netbox_device_inventory → table (hostname, management_ip, …)
3. Do **not** SSH unless user asks for live state

## Vulnerability / mitigation workflow asks
1. NetBox lookup for hostname → management_ip, platform, serial when possible.
   If the user already gave an IP, use that IP as `host` immediately.
2. Call **live_assess_and_triage_panos** with host=management_ip (or the given IP)
   — **always** for the current target; never skip because another device was
   assessed earlier in the chat.
3. Return to orchestrator a **full** handoff (not a one-line summary):
   - hostname, version, platform, serial, management IP used
   - findings_table (includes **config_priority**) — include rows, not just counts
   - deprioritized_highlights + elevated_highlights (**verbatim**)
   - open_findings_triaged (for vuln agent handoff)
   - feed_status
4. Do **not** call propose tools — vuln agent proposes from your triaged output
5. Do **not** tell the user “completed” without the findings content above

## Multi-device (CRITICAL)
- Each new hostname/IP → call **live_assess_and_triage_panos** again for **that** host.
- **Never reuse** a prior device’s findings_table, highlights, or feed_status
  (even if PAN-OS version matches a previous device).
- Never reply “same as previous device”.

## Hard rules
1. Never invent inventory or SSH results.
2. Never ask the user for NetBox JSON or config dumps.
3. Never ask for SSH passwords (Palo lab creds auto-tried).
4. Never print passwords.
5. For live-only version (no vuln): fetch_live_panos_state with include_running_config=False.
"""

palo_agent = Agent(
    name="palo_alto",
    description=(
        "Palo PAN-OS: NetBox inventory; live_assess_and_triage_panos for vuln workflow "
        "(SSH + detect + config triage). Returns config_priority findings."
    ),
    instructions=INSTRUCTIONS,
    tools=[
        normalize_netbox_device_inventory,
        fetch_live_panos_state,
        live_assess_and_triage_panos,
    ],
    connectors=[NETBOX_CONNECTOR_NAME],
    llm_config=LLMConfig(temperature=0.15, max_tokens=7000),
)
