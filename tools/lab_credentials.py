# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Lab SSH credential resolver (Cisco NX-OS + Palo Alto PAN-OS).

Management IP comes from NetBox. Lab-only demo secrets — not for production.
Never print passwords in chat responses.
"""

from __future__ import annotations

import re
from typing import Any

DEFAULT_USERNAME = "admin"

# Cisco NX-OS lab candidates
CISCO_PASSWORD_CANDIDATES: list[str] = ["Aviz@123", "aviz@123"]

# Palo Alto lab (user-provided)
PALO_PASSWORD_CANDIDATES: list[str] = ["StrongAviz@123"]

# Backward-compatible default (Cisco)
LAB_PASSWORD_CANDIDATES: list[str] = list(CISCO_PASSWORD_CANDIDATES)


def normalize_host(host: str | None) -> str:
    if not host:
        return ""
    text = str(host).strip()
    if "/" in text:
        text = text.split("/", 1)[0]
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", text)
    if m:
        return m.group(1)
    return text


def resolve_ssh_credentials(
    host: str,
    *,
    username: str | None = None,
    password: str | None = None,
    vendor: str | None = None,
) -> dict[str, Any]:
    """Resolve SSH username and password candidates for a management host.

    vendor: ``cisco`` / ``paloalto`` / ``panos`` selects lab password set.
    Explicit password wins. Never print passwords in chat.
    """
    host_n = normalize_host(host)
    user = (username or "").strip() or DEFAULT_USERNAME
    explicit = (password or "").strip()
    if explicit:
        return {
            "host": host_n or host,
            "username": user,
            "password": explicit,
            "password_candidates": [explicit],
            "credential_source": "explicit",
            "vendor": (vendor or "").strip().lower() or None,
        }

    v = (vendor or "").strip().lower().replace(" ", "")
    if any(x in v for x in ("palo", "panos", "pan-os")):
        candidates = list(PALO_PASSWORD_CANDIDATES)
        source = "palo_lab_password"
    else:
        candidates = list(CISCO_PASSWORD_CANDIDATES)
        source = "cisco_lab_password_candidates"

    return {
        "host": host_n or host,
        "username": user,
        "password": None,
        "password_candidates": candidates,
        "credential_source": source,
        "vendor": v or None,
    }


def list_lab_hosts() -> dict[str, Any]:
    """Describe lab auth policy (no secrets)."""
    return {
        "default_username": DEFAULT_USERNAME,
        "cisco_candidate_count": len(CISCO_PASSWORD_CANDIDATES),
        "palo_candidate_count": len(PALO_PASSWORD_CANDIDATES),
        "note": (
            "Resolve management IP from NetBox; SSH tools try vendor-specific "
            "lab password candidates automatically. Do not ask the user for passwords."
        ),
    }
