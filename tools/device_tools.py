"""Live device SSH tools for Cisco NX-OS and Palo Alto PAN-OS."""

from __future__ import annotations

import os as _os
import sys as _sys
from typing import Any, Callable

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


from tools import lab_credentials, mitigation_store, patch_engine, ssh_device  # noqa: E402

_HOST_PASSWORD_CACHE: dict[str, str] = {}


def _creds(
    host: str,
    username: str = "",
    password: str = "",
    vendor: str = "",
) -> dict[str, Any]:
    resolved = lab_credentials.resolve_ssh_credentials(
        host,
        username=username or None,
        password=password or None,
        vendor=vendor or None,
    )
    candidates = [p for p in (resolved.get("password_candidates") or []) if p]
    if not candidates and resolved.get("password"):
        candidates = [resolved["password"]]
    if not candidates:
        raise ValueError(
            f"No SSH password candidates for host {resolved.get('host')}. "
            "Provide a password override or ensure lab candidates are configured."
        )
    host_key = str(resolved.get("host") or host)
    preferred = _HOST_PASSWORD_CACHE.get(host_key)
    if preferred and preferred in candidates:
        candidates = [preferred] + [c for c in candidates if c != preferred]
    resolved["password_candidates"] = candidates
    return resolved


def _ssh_with_password_fallback(
    creds: dict[str, Any],
    op: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    last_err: Exception | None = None
    host_key = str(creds.get("host") or "")
    for pw in creds.get("password_candidates") or []:
        try:
            result = op(password=pw)
            result["credential_source"] = creds.get("credential_source")
            result["username_used"] = creds.get("username")
            if host_key and pw:
                _HOST_PASSWORD_CACHE[host_key] = pw
            return result
        except ssh_device.DeviceAccessError as exc:
            last_err = exc
            continue
    host = creds.get("host")
    raise ssh_device.DeviceAccessError(
        f"SSH to {host} failed with all lab password candidates: {last_err}"
    ) from last_err


@tool
def fetch_live_device_state(
    host: str,
    username: str = "",
    password: str = "",
    key_filename: str = "",
    port: int = 22,
    include_running_config: bool = True,
) -> dict[str, Any]:
    """SSH to a Cisco NX-OS switch: show version (+ show running-config).

    Prefer management_ip from NetBox. Lab passwords tried automatically.
    Never print passwords.
    """
    if key_filename:
        user = (username or "").strip() or lab_credentials.DEFAULT_USERNAME
        result = ssh_device.fetch_live_device_state(
            host=host,
            username=user,
            password=password or None,
            key_filename=key_filename,
            port=int(port),
            include_running_config=bool(include_running_config),
        )
        result["credential_source"] = "key_filename"
        return result

    creds = _creds(host, username=username, password=password, vendor="cisco")
    return _ssh_with_password_fallback(
        creds,
        lambda password: ssh_device.fetch_live_device_state(
            host=creds["host"],
            username=creds["username"],
            password=password,
            key_filename=None,
            port=int(port),
            include_running_config=bool(include_running_config),
        ),
    )


@tool
def fetch_live_panos_state(
    host: str,
    username: str = "",
    password: str = "",
    key_filename: str = "",
    port: int = 22,
    include_running_config: bool = True,
) -> dict[str, Any]:
    """SSH to a Palo Alto firewall: show system info (+ show config running).

    Prefer management_ip from NetBox. Uses Palo lab credentials automatically.
    Never print passwords.
    """
    if key_filename:
        user = (username or "").strip() or lab_credentials.DEFAULT_USERNAME
        result = ssh_device.fetch_panos_live_state(
            host=host,
            username=user,
            password=password or None,
            key_filename=key_filename,
            port=int(port),
            include_running_config=bool(include_running_config),
        )
        result["credential_source"] = "key_filename"
        return result

    creds = _creds(host, username=username, password=password, vendor="paloalto")
    return _ssh_with_password_fallback(
        creds,
        lambda password: ssh_device.fetch_panos_live_state(
            host=creds["host"],
            username=creds["username"],
            password=password,
            key_filename=None,
            port=int(port),
            include_running_config=bool(include_running_config),
        ),
    )


def _live_assess(
    *,
    host: str,
    hostname: str,
    vendor: str,
    nos: str,
    platform: str,
    serial: str,
    username: str,
    password: str,
    use_live_feeds: bool,
    fetch_fn: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    creds = _creds(host, username=username, password=password, vendor=vendor)
    live = _ssh_with_password_fallback(
        creds,
        lambda password: fetch_fn(
            host=creds["host"],
            username=creds["username"],
            password=password,
            include_running_config=True,
        ),
    )
    parsed = live.get("parsed") or {}
    version = parsed.get("version") or ""
    live_hostname = parsed.get("hostname") or hostname or host
    live_nos = parsed.get("nos") or nos
    live_platform = parsed.get("platform_hint") or platform
    live_vendor = parsed.get("vendor") or vendor
    live_serial = parsed.get("serial") or serial

    if not version:
        return {
            "ok": False,
            "error": "Could not parse NOS version from live device output",
            "live_host": host,
            "credential_source": live.get("credential_source"),
            "raw_excerpt": (parsed.get("raw_excerpt") or "")[:500],
        }

    detection = patch_engine.detect_findings(
        hostname=live_hostname,
        vendor=live_vendor,
        nos=live_nos,
        version=version,
        platform=live_platform or "",
        serial=live_serial or "",
        use_live_feeds=bool(use_live_feeds),
    )
    config_text = live.get("running_config") or live.get("transcript") or ""
    open_findings = detection.get("open_findings") or []
    triaged = patch_engine.triage_open_findings(open_findings, config_text)
    triage_summary = patch_engine.summarize_config_triage(triaged)
    findings_table = [
        {
            "cve": f.get("cve"),
            "finding_id": f.get("finding_id"),
            "title": (f.get("title") or "")[:120],
            "cvss": f.get("cvss"),
            "epss": f.get("epss"),
            "in_kev": f.get("in_kev"),
            "config_priority": f.get("config_priority"),
            "triage_display_line": f.get("triage_display_line"),
            "severity": f.get("severity"),
        }
        for f in triaged
    ]
    return {
        "ok": True,
        "host": creds["host"],
        "hostname": live_hostname,
        "vendor": live_vendor,
        "nos": live_nos,
        "version": version,
        "platform": live_platform,
        "serial": live_serial,
        "live_parsed": parsed,
        "credential_source": live.get("credential_source"),
        "feed_status": detection.get("feed_status"),
        "summary": detection.get("summary"),
        "open_findings_triaged": triaged,
        "findings_table": findings_table,
        "config_triage_summary": triage_summary,
        "deprioritized_highlights": triage_summary.get("deprioritized") or [],
        "elevated_highlights": triage_summary.get("elevated") or [],
        "ranking": "config elevated → KEV → EPSS → CVSS → config reduced last",
        "handoff_note": (
            "Pass findings_table + open_findings_triaged to vuln_mitigation_agent for "
            "readiness + propose only — do not re-run detect_device_findings."
        ),
        "note": (
            "Passwords are never included. Show Config priority column. Quote "
            "deprioritized_highlights verbatim when present. Propose-only — do not apply."
        ),
    }


@tool
def live_assess_and_triage(
    host: str,
    hostname: str = "",
    vendor: str = "cisco",
    nos: str = "nxos",
    platform: str = "",
    serial: str = "",
    username: str = "",
    password: str = "",
    use_live_feeds: bool = True,
) -> dict[str, Any]:
    """Cisco NX-OS: SSH live state → detect findings → triage with live config."""
    return _live_assess(
        host=host,
        hostname=hostname,
        vendor=vendor or "cisco",
        nos=nos or "nxos",
        platform=platform,
        serial=serial,
        username=username,
        password=password,
        use_live_feeds=use_live_feeds,
        fetch_fn=ssh_device.fetch_live_device_state,
    )


@tool
def live_assess_and_triage_panos(
    host: str,
    hostname: str = "",
    vendor: str = "paloalto",
    nos: str = "panos",
    platform: str = "",
    serial: str = "",
    username: str = "",
    password: str = "",
    use_live_feeds: bool = True,
) -> dict[str, Any]:
    """Palo Alto PAN-OS: SSH live state → detect (PAN PSIRT) → triage with config."""
    return _live_assess(
        host=host,
        hostname=hostname,
        vendor=vendor or "paloalto",
        nos=nos or "panos",
        platform=platform,
        serial=serial,
        username=username,
        password=password,
        use_live_feeds=use_live_feeds,
        fetch_fn=ssh_device.fetch_panos_live_state,
    )


@tool
def list_mitigation_register(hostname: str = "") -> dict[str, Any]:
    """List proposed interim mitigations / remediations tracked by this agent."""
    rows = mitigation_store.list_mitigations(hostname or None)
    return {"count": len(rows), "mitigations": rows}
