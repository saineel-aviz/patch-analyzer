# patch-analyzer

Fabric-aware, propose-only vulnerability and remediation analyzer for mixed Cisco NX-OS + Palo Alto PAN-OS fabrics.

## What it does

1. **`run_cisco_palo_fabric_vuln_workflow`** — one-shot: resolve devices → parallel scan → batch propose → blast-radius → apply-sequence windows
2. Returns `mitigation_plan` + `blast_conflicts_flat` + `apply_sequence_text` for the report (always include all three sections)

Same 4 agents: orchestrator + Cisco + Palo + vuln. Fabric mode uses the one-shot tool (no per-host AgentTool loops).

## Layout

```
patch-analyzer/
├── agents/
│   ├── main_agent.py      # orchestrator + one-shot fabric workflow
│   ├── cisco_agent.py
│   ├── palo_agent.py
│   └── vuln_agent.py      # single-device propose only
├── tools/
│   ├── fabric_workflow.py # one-shot Cisco+Palo workflow
│   ├── fabric_scan.py     # parallel fabric scan (internal)
│   ├── fabric_topology.py # hybrid topology / lab map
│   ├── fabric_model.py
│   ├── blast_radius.py    # deterministic blast-radius (internal)
│   ├── feeds.py           # TTL-cached live feeds
│   ├── patch_engine.py
│   ├── device_tools.py
│   └── ...
├── ncp.toml
└── requirements.txt
```

## Fabric workflow

```text
User: scan the lab fabric / all Cisco Nexus and Palo Alto
  → run_cisco_palo_fabric_vuln_workflow (one call)
  → combined report: mitigation plan + blast-radius conflicts
```

Single-device: vendor `live_assess_and_triage*` → vuln `propose_for_triaged_findings`.

## Build / deploy

```bash
cd patch-analyzer
ncp build
ncp deploy patch-analyzer.ncp   # or --update
ncp playground --agent patch-analyzer
```

## Env

- `CISCO_CLIENT_ID` / `CISCO_CLIENT_SECRET` — Cisco openVuln (else NVD fallback)
- `FEED_CACHE_TTL_SEC` — feed cache TTL (default 900)
- `FABRIC_SCAN_WORKERS` — parallel SSH workers (default 6)
- Lab SSH passwords via `tools/lab_credentials.py`

## Notes

- Propose-only — nothing is applied to devices
- Unreachable hosts are listed; remaining fabric still gets propose + blast analysis
- Blast section is always required in fabric replies (empty → "No conflicts detected")
- Single-device path still available via Cisco/Palo AgentTools
