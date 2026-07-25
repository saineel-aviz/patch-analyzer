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
User: scan all Cisco Nexus and Palo Alto
  → netbox_get_objects (Cisco + Palo, include primary_ip)
  → stage_netbox_fabric_devices (per result)
  → run_cisco_palo_fabric_vuln_workflow (consumes staged NetBox devices)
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
- `NETBOX_URL` / `NETBOX_TOKEN` — optional; when set, empty-arg fabric resolve loads devices via NetBox REST (include primary_ip)
- `NETBOX_SSL_VERIFY` — set `false` to skip TLS verify for lab NetBox
- Lab SSH passwords via `tools/lab_credentials.py`

## Notes

- Propose-only — nothing is applied to devices
- Fabric resolve is **NetBox-only** (staged MCP results or REST) — no lab-default IP fallback
- Devices without `primary_ip` / management IP are listed in `resolve.skipped_no_ip` and are not scanned
- Unreachable hosts are listed; remaining fabric still gets propose + blast analysis
- Blast section is always required in fabric replies (empty → "No conflicts detected")
- Single-device path still available via Cisco/Palo AgentTools
