# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Persistent mitigation register for interim compensating controls."""

from __future__ import annotations

import json
import pathlib
import threading
import time
import uuid
from typing import Any

_LOCK = threading.Lock()
_STORE_PATH = pathlib.Path(__file__).parent / "state" / "mitigation_register.json"


def _ensure() -> pathlib.Path:
    try:
        _STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
        if not _STORE_PATH.exists():
            _STORE_PATH.write_text("[]", encoding="utf-8")
    except OSError:
        pass
    return _STORE_PATH


def list_mitigations(hostname: str | None = None) -> list[dict[str, Any]]:
    with _LOCK:
        try:
            path = _ensure()
            if not path.exists():
                return []
            rows = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
    if not isinstance(rows, list):
        return []
    if hostname:
        rows = [r for r in rows if r.get("hostname") == hostname]
    return rows


def add_mitigation(entry: dict[str, Any]) -> dict[str, Any]:
    row = {
        "id": str(uuid.uuid4()),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": entry.get("status") or "proposed",
        **entry,
    }
    with _LOCK:
        try:
            path = _ensure()
            rows = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(rows, list):
                rows = []
            rows.append(row)
            path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
        except OSError:
            # Deployed / read-only sandboxes may not allow package-dir writes.
            # Proposal still succeeds in-memory for the agent reply.
            row["persist_error"] = "mitigation_register write skipped (read-only fs)"
    return row
