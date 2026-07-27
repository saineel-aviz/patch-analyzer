# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Patch detection / readiness / propose engine — live feeds only (no packs)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import feeds

try:
    from pkg_path import tool
except ImportError:  # pragma: no cover

    def tool(fn):  # type: ignore[misc]
        return fn


def normalize_vendor(vendor: str | None) -> str:
    v = (vendor or "").strip().lower()
    aliases = {
        "cisco systems": "cisco",
        "cisco systems, inc": "cisco",
        "cisco systems, inc.": "cisco",
        "fortinet": "fortinet",
        "fortinet, inc": "fortinet",
        "fortinet, inc.": "fortinet",
        "palo alto": "paloalto",
        "palo alto networks": "paloalto",
        "paloalto networks": "paloalto",
        "palo alto networks, inc": "paloalto",
        "paloalto": "paloalto",
    }
    return aliases.get(v, v.replace(" ", ""))


def normalize_nos(os_name: str | None, platform: str | None = None) -> str:
    text = f"{os_name or ''} {platform or ''}".strip().lower()
    if any(x in text for x in ("nx-os", "nxos", "nexus")):
        return "nxos"
    if any(x in text for x in ("ios-xe", "ios xe", "iosxe", "catalyst")):
        return "ios-xe"
    if any(x in text for x in ("fortios", "forti os", "fortigate")):
        return "fortios"
    if any(x in text for x in ("pan-os", "panos", "palo alto", "paloalto", "pa-")):
        return "panos"
    if "ios" in text:
        return "ios-xe"
    return (os_name or "").strip().lower().replace(" ", "-")


def _truthy(value: Any) -> bool | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    s = str(value).strip().lower()
    if s in {"true", "yes", "y", "1", "approved", "ready", "available"}:
        return True
    if s in {"false", "no", "n", "0", "denied", "blocked", "unavailable", "pending"}:
        return False
    return None


def _parse_date(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    for fmt in (
        "%Y-%m-%d",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y",
    ):
        try:
            dt = datetime.strptime(text.replace("Z", "+0000"), fmt.replace("%z", "%z"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def assess_readiness_from_inventory(device: dict[str, Any]) -> dict[str, Any]:
    """Derive readiness from normalized NetBox inventory / custom fields."""
    cf = device.get("custom_fields") or {}
    hostname = device.get("hostname") or device.get("name") or ""

    def cfget(*keys: str) -> Any:
        for k in keys:
            if k in cf and cf[k] not in (None, ""):
                return cf[k]
            for ck, cv in cf.items():
                if str(ck).lower().replace("-", "_") == k.lower() and cv not in (None, ""):
                    return cv
        return None

    window_start = _parse_date(cfget("maintenance_window_start", "change_window_start", "cab_window_start"))
    window_end = _parse_date(cfget("maintenance_window_end", "change_window_end", "cab_window_end"))
    window_label = cfget("change_window", "maintenance_window")
    approved = _truthy(cfget("change_approved", "cab_approved", "hitl_approved", "change_status"))
    image_avail = _truthy(cfget("image_available", "approved_image_available"))
    target_image = cfget("approved_image", "target_image", "target_nos_version")
    if target_image and image_avail is None:
        image_avail = True
    ha = _truthy(cfget("ha_pair", "is_ha", "vpc_peer"))
    ha_role = cfget("ha_role", "vpc_role")
    mgmt_ip = (
        cfget("management_ip", "mgmt_ip", "ssh_host", "primary_ip")
        or device.get("primary_ip")
        or device.get("management_ip")
    )
    if isinstance(mgmt_ip, dict):
        mgmt_ip = mgmt_ip.get("address") or mgmt_ip.get("host")
        if isinstance(mgmt_ip, str) and "/" in mgmt_ip:
            mgmt_ip = mgmt_ip.split("/")[0]

    now = datetime.now(timezone.utc)
    in_window = None
    window_notes = []
    if window_start and window_end:
        in_window = window_start <= now <= window_end
        window_notes.append(
            f"Window {window_start.isoformat()} → {window_end.isoformat()} "
            f"({'IN WINDOW' if in_window else 'OUTSIDE WINDOW'})"
        )
    elif window_label:
        window_notes.append(f"Window label from NetBox: {window_label}")
        in_window = True
    else:
        window_notes.append("No maintenance window fields found on device custom_fields")

    evidence = {
        "custom_fields_used": sorted(str(k) for k in cf.keys()),
        "management_ip": mgmt_ip,
        "target_image": target_image,
        "ha_role": ha_role,
        "window_notes": window_notes,
    }

    blockers: list[str] = []
    warnings: list[str] = []
    if approved is not True:
        blockers.append(
            "Change not approved in NetBox (set custom field change_approved/cab_approved=true)."
        )
    if image_avail is not True and not target_image:
        blockers.append(
            "No approved/target image recorded (custom fields approved_image or image_available)."
        )
    if in_window is False:
        blockers.append("Current time is outside the recorded maintenance window.")
    if in_window is None and not window_label:
        blockers.append("No maintenance window recorded on the device.")
    if ha is True:
        warnings.append("Device marked HA/VPC — confirm failover plan before change.")
    if not mgmt_ip:
        warnings.append(
            "No management_ip/primary_ip on device — live SSH steps need an explicit host."
        )
    if approved is None:
        warnings.append("Approval field missing (not false) — treat as not approved.")

    if blockers:
        status = "BLOCKED"
    elif warnings:
        status = "READY_WITH_WARNINGS"
    else:
        status = "READY"

    days_to_window = None
    if window_start and now < window_start:
        days_to_window = max(0, (window_start - now).days)

    return {
        "hostname": hostname,
        "status": status,
        "blockers": blockers,
        "warnings": warnings,
        "in_maintenance_window": in_window,
        "change_approved": approved,
        "image_available": image_avail,
        "ha_pair": ha,
        "management_ip": mgmt_ip,
        "days_until_window": days_to_window,
        "prefer_interim_mitigation": bool(
            days_to_window is not None and days_to_window > 14
        ),
        "evidence": evidence,
        "source": "netbox_inventory_dynamic",
        "note": (
            "Readiness is derived from NetBox device fields/custom_fields — "
            "not from prompt-supplied booleans."
        ),
    }


def _severity(cvss: float | None, in_kev: bool) -> str:
    score = float(cvss or 0)
    if in_kev or score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _count_by(rows: list[dict[str, Any]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in rows:
        k = str(row.get(key) or "unknown")
        out[k] = out.get(k, 0) + 1
    return out


def _enrich_epss(findings: list[dict[str, Any]], feed_status: dict[str, Any]) -> None:
    cve_ids = [str(f.get("cve")) for f in findings if f.get("cve")]
    try:
        epss_payload = feeds.fetch_epss_scores(cve_ids)
        by_cve = epss_payload.get("by_cve") or {}
        feed_status["epss"] = {
            "ok": bool(epss_payload.get("ok")),
            "count": epss_payload.get("count"),
            "errors": epss_payload.get("errors") or [],
        }
        for f in findings:
            cve = str(f.get("cve") or "").upper()
            row = by_cve.get(cve)
            if row:
                f["epss"] = row.get("epss")
                f["epss_percentile"] = row.get("epss_percentile")
            else:
                f.setdefault("epss", None)
                f.setdefault("epss_percentile", None)
    except Exception as exc:  # noqa: BLE001
        feed_status["epss"] = {"ok": False, "error": str(exc)}
        feed_status["errors"].append(f"EPSS: {exc}")


def detect_findings(
    *,
    hostname: str,
    vendor: str,
    nos: str,
    version: str,
    platform: str = "",
    serial: str = "",
    use_live_feeds: bool = True,
) -> dict[str, Any]:
    """Detect CVEs from live feeds (openVuln / NVD / PAN PSIRT + KEV + EPSS)."""
    vendor_n = normalize_vendor(vendor)
    nos_n = normalize_nos(nos, platform)
    version_n = (version or "").strip()

    feed_status: dict[str, Any] = {
        "live_requested": use_live_feeds,
        "cisa_kev": None,
        "nvd": None,
        "pan_psirt": None,
        "cisco_openvuln": None,
        "epss": None,
        "errors": [],
        "packs_used": None,
    }
    kev_live: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []
    seen_cves: set[str] = set()

    if not use_live_feeds:
        return {
            "device": {
                "hostname": hostname,
                "vendor": vendor_n,
                "nos": nos_n,
                "version": version_n,
                "platform": platform,
                "serial": serial,
            },
            "summary": {
                "total_findings": 0,
                "open": 0,
                "kev_open": 0,
                "by_class": {},
                "by_severity": {},
                "by_source": {},
            },
            "findings": [],
            "open_findings": [],
            "feed_status": {
                **feed_status,
                "errors": ["use_live_feeds=false — no pack fallback; enable live feeds"],
            },
        }

    try:
        kev_payload = feeds.fetch_cisa_kev()
        kev_live = kev_payload.get("by_cve") or {}
        feed_status["cisa_kev"] = {
            "ok": True,
            "count": kev_payload.get("count"),
            "catalog_version": kev_payload.get("catalog_version"),
            "date_released": kev_payload.get("date_released"),
        }
    except Exception as exc:  # noqa: BLE001
        feed_status["errors"].append(f"CISA KEV: {exc}")
        feed_status["cisa_kev"] = {"ok": False, "error": str(exc)}

    if nos_n == "panos" or vendor_n == "paloalto":
        try:
            pan = feeds.fetch_pan_psirt_advisories(version_n)
            feed_status["pan_psirt"] = {
                "ok": True,
                "count": pan.get("count"),
                "version_query": pan.get("version_query"),
                "url": pan.get("url"),
            }
            for row in pan.get("findings") or []:
                cve = row.get("cve")
                adv_id = row.get("advisory_id") or cve or "PAN-ADV"
                if cve and cve in seen_cves:
                    continue
                if cve:
                    seen_cves.add(cve)
                kev_row = kev_live.get(cve) if cve else None
                in_kev = kev_row is not None
                cvss = row.get("cvss")
                inferred = feeds.infer_feature_indicators_from_text(
                    row.get("title") or "",
                    row.get("summary") or "",
                    nos=nos_n,
                )
                findings.append(
                    {
                        "finding_id": f"PAN-{adv_id}",
                        "finding_class": "vulnerability",
                        "status": "open",
                        "severity": _severity(float(cvss) if cvss is not None else None, in_kev),
                        "title": row.get("title") or adv_id,
                        "hostname": hostname,
                        "vendor": vendor_n,
                        "nos": nos_n,
                        "version": version_n,
                        "platform": platform,
                        "serial": serial,
                        "detail": row.get("summary"),
                        "cve": cve,
                        "cvss": cvss,
                        "in_kev": in_kev,
                        "kev": kev_row,
                        "feature_indicators": inferred.get("feature_indicators") or [],
                        "feature_labels": inferred.get("feature_labels") or [],
                        "feature_indicators_source": inferred.get("feature_indicators_source"),
                        "heuristic_rules": inferred.get("heuristic_rules") or [],
                        "version_matched": True,
                        "proposed_actions": row.get("proposed_actions") or [],
                        "interim_mitigation": row.get("proposed_actions") or [],
                        "remediation_type": "upgrade",
                        "fixed_versions": row.get("fixed") or [],
                        "affected": row.get("affected") or [],
                        "source": "pan_psirt_live",
                        "published": row.get("published"),
                    }
                )
        except Exception as exc:  # noqa: BLE001
            feed_status["errors"].append(f"PAN PSIRT: {exc}")
            feed_status["pan_psirt"] = {"ok": False, "error": str(exc)}
    elif vendor_n == "cisco" or nos_n == "nxos":
        cisco_used = False
        if feeds.cisco_openvuln_configured():
            try:
                cisco = feeds.fetch_cisco_nxos_advisories(
                    version_n, platform=platform
                )
                feed_status["cisco_openvuln"] = {
                    "ok": True,
                    "count": cisco.get("count"),
                    "version_query": cisco.get("version_query"),
                    "platform_alias": cisco.get("platform_alias"),
                    "url": cisco.get("url"),
                    "error_code": cisco.get("error_code"),
                    "error_message": cisco.get("error_message"),
                }
                for row in cisco.get("findings") or []:
                    cve = row.get("cve")
                    adv_id = row.get("advisory_id") or cve or "CISCO-ADV"
                    if cve and cve in seen_cves:
                        continue
                    if cve:
                        seen_cves.add(cve)
                    kev_row = kev_live.get(cve) if cve else None
                    in_kev = kev_row is not None
                    cvss = row.get("cvss")
                    inferred = feeds.infer_feature_indicators_from_text(
                        row.get("title") or "",
                        row.get("summary") or "",
                        nos=nos_n,
                    )
                    findings.append(
                        {
                            "finding_id": f"CISCO-{adv_id}"
                            + (f"-{cve}" if cve else ""),
                            "finding_class": "vulnerability",
                            "status": "open",
                            "severity": _severity(
                                float(cvss) if cvss is not None else None, in_kev
                            ),
                            "title": row.get("title") or adv_id,
                            "hostname": hostname,
                            "vendor": vendor_n,
                            "nos": nos_n,
                            "version": version_n,
                            "platform": platform,
                            "serial": serial,
                            "detail": row.get("summary"),
                            "cve": cve,
                            "cvss": cvss,
                            "in_kev": in_kev,
                            "kev": kev_row,
                            "feature_indicators": inferred.get("feature_indicators")
                            or [],
                            "feature_labels": inferred.get("feature_labels") or [],
                            "feature_indicators_source": inferred.get(
                                "feature_indicators_source"
                            ),
                            "heuristic_rules": inferred.get("heuristic_rules") or [],
                            "version_matched": True,
                            "proposed_actions": row.get("proposed_actions") or [],
                            "interim_mitigation": row.get("interim_mitigation") or [],
                            "remediation_type": "upgrade",
                            "fixed_versions": row.get("fixed") or [],
                            "publication_url": row.get("publication_url"),
                            "advisory_id": adv_id,
                            "source": "cisco_openvuln_live",
                            "published": row.get("published"),
                        }
                    )
                cisco_used = True
            except Exception as exc:  # noqa: BLE001
                feed_status["errors"].append(f"Cisco openVuln: {exc}")
                feed_status["cisco_openvuln"] = {"ok": False, "error": str(exc)}
        else:
            feed_status["cisco_openvuln"] = {
                "ok": False,
                "error": "CISCO_CLIENT_ID / CISCO_CLIENT_SECRET not set",
            }

        if not cisco_used:
            # Fallback: NVD keyword search
            try:
                keyword = feeds.build_nvd_keyword(
                    vendor_n, nos_n, version_n, platform
                )
                nvd_payload = feeds.fetch_nvd_cves_for_keyword(
                    keyword, results_per_page=25
                )
                if not nvd_payload.get("total_results"):
                    broad = feeds.build_nvd_keyword(vendor_n, nos_n, "", "")
                    nvd_payload = feeds.fetch_nvd_cves_for_keyword(
                        broad, results_per_page=25
                    )
                    keyword = f"{keyword} -> fallback:{broad}"
                matched = 0
                for row in nvd_payload.get("findings") or []:
                    text = f"{row.get('title', '')} {row.get('summary', '')}"
                    nos_token = nos_n.replace("-", " ")
                    if not (
                        feeds.version_mentioned_in_text(version_n, text)
                        or nos_token in text.lower()
                        or "nx-os" in text.lower()
                        or "nxos" in text.lower()
                    ):
                        continue
                    matched += 1
                    cve = row.get("cve")
                    if not cve or cve in seen_cves:
                        continue
                    seen_cves.add(cve)
                    kev_row = kev_live.get(cve)
                    in_kev = kev_row is not None
                    cvss = float(row.get("cvss") or 0)
                    inferred = feeds.infer_feature_indicators_from_text(
                        row.get("title") or "",
                        row.get("summary") or "",
                        nos=nos_n,
                    )
                    refs = row.get("references") or []
                    findings.append(
                        {
                            "finding_id": f"NVD-{cve}",
                            "finding_class": "vulnerability",
                            "status": "open",
                            "severity": _severity(cvss, in_kev),
                            "title": row.get("title") or cve,
                            "hostname": hostname,
                            "vendor": vendor_n,
                            "nos": nos_n,
                            "version": version_n,
                            "platform": platform,
                            "serial": serial,
                            "detail": row.get("summary"),
                            "cve": cve,
                            "cvss": cvss if cvss else None,
                            "in_kev": in_kev,
                            "kev": kev_row,
                            "feature_indicators": inferred.get("feature_indicators")
                            or [],
                            "feature_labels": inferred.get("feature_labels") or [],
                            "feature_indicators_source": inferred.get(
                                "feature_indicators_source"
                            ),
                            "heuristic_rules": inferred.get("heuristic_rules") or [],
                            "version_matched": True,
                            "proposed_actions": [
                                "Review NVD/vendor advisory and plan upgrade "
                                "or compensating control.",
                                *refs[:2],
                            ],
                            "interim_mitigation": [],
                            "remediation_type": "upgrade",
                            "fixed_versions": [],
                            "source": "nvd_live",
                            "published": row.get("published"),
                        }
                    )
                feed_status["nvd"] = {
                    "ok": True,
                    "keyword": keyword,
                    "total_results": nvd_payload.get("total_results"),
                    "matched": matched,
                    "fallback_from": "cisco_openvuln",
                }
            except Exception as exc:  # noqa: BLE001
                feed_status["errors"].append(f"NVD: {exc}")
                feed_status["nvd"] = {"ok": False, "error": str(exc)}
    else:
        # Other vendors: NVD keyword search
        try:
            keyword = feeds.build_nvd_keyword(vendor_n, nos_n, version_n, platform)
            nvd_payload = feeds.fetch_nvd_cves_for_keyword(keyword, results_per_page=25)
            if not nvd_payload.get("total_results"):
                broad = feeds.build_nvd_keyword(vendor_n, nos_n, "", "")
                nvd_payload = feeds.fetch_nvd_cves_for_keyword(broad, results_per_page=25)
                keyword = f"{keyword} -> fallback:{broad}"
            matched = 0
            for row in nvd_payload.get("findings") or []:
                text = f"{row.get('title', '')} {row.get('summary', '')}"
                nos_token = nos_n.replace("-", " ")
                if not (
                    feeds.version_mentioned_in_text(version_n, text)
                    or nos_token in text.lower()
                ):
                    continue
                matched += 1
                cve = row.get("cve")
                if not cve or cve in seen_cves:
                    continue
                seen_cves.add(cve)
                kev_row = kev_live.get(cve)
                in_kev = kev_row is not None
                cvss = float(row.get("cvss") or 0)
                inferred = feeds.infer_feature_indicators_from_text(
                    row.get("title") or "",
                    row.get("summary") or "",
                    nos=nos_n,
                )
                refs = row.get("references") or []
                findings.append(
                    {
                        "finding_id": f"NVD-{cve}",
                        "finding_class": "vulnerability",
                        "status": "open",
                        "severity": _severity(cvss, in_kev),
                        "title": row.get("title") or cve,
                        "hostname": hostname,
                        "vendor": vendor_n,
                        "nos": nos_n,
                        "version": version_n,
                        "platform": platform,
                        "serial": serial,
                        "detail": row.get("summary"),
                        "cve": cve,
                        "cvss": cvss if cvss else None,
                        "in_kev": in_kev,
                        "kev": kev_row,
                        "feature_indicators": inferred.get("feature_indicators") or [],
                        "feature_labels": inferred.get("feature_labels") or [],
                        "feature_indicators_source": inferred.get(
                            "feature_indicators_source"
                        ),
                        "heuristic_rules": inferred.get("heuristic_rules") or [],
                        "version_matched": True,
                        "proposed_actions": [
                            "Review NVD/vendor advisory and plan upgrade or compensating control.",
                            *refs[:2],
                        ],
                        "interim_mitigation": [],
                        "remediation_type": "upgrade",
                        "fixed_versions": [],
                        "source": "nvd_live",
                        "published": row.get("published"),
                    }
                )
            feed_status["nvd"] = {
                "ok": True,
                "keyword": keyword,
                "total_results": nvd_payload.get("total_results"),
                "matched": matched,
            }
        except Exception as exc:  # noqa: BLE001
            feed_status["errors"].append(f"NVD: {exc}")
            feed_status["nvd"] = {"ok": False, "error": str(exc)}

    _enrich_epss(findings, feed_status)

    findings = sort_findings_by_config_triage(findings)
    open_findings = [f for f in findings if f.get("status") == "open"]
    return {
        "device": {
            "hostname": hostname,
            "vendor": vendor_n,
            "nos": nos_n,
            "version": version_n,
            "platform": platform,
            "serial": serial,
        },
        "summary": {
            "total_findings": len(findings),
            "open": len(open_findings),
            "kev_open": sum(1 for f in open_findings if f.get("in_kev")),
            "by_class": _count_by(open_findings, "finding_class"),
            "by_severity": _count_by(open_findings, "severity"),
            "by_source": _count_by(open_findings, "source"),
        },
        "findings": findings,
        "open_findings": open_findings,
        "feed_status": feed_status,
    }


def config_priority_label(finding: dict[str, Any]) -> str:
    """Human label for config-aware priority (elevated / reduced / manual review)."""
    ct = finding.get("config_triage") or {}
    enabled = ct.get("feature_enabled")
    priority = ct.get("priority")
    if enabled is True or priority == "elevated":
        return "elevated"
    if enabled is False or priority == "reduced":
        return "reduced"
    if finding.get("feature_indicators"):
        return "manual review"
    return "unchanged"


def _config_priority_rank(finding: dict[str, Any]) -> int:
    """Sort bucket: elevated first (0), manual (1), unchanged (2), reduced last (3)."""
    label = config_priority_label(finding)
    return {
        "elevated": 0,
        "manual review": 1,
        "unchanged": 2,
        "reduced": 3,
    }.get(label, 2)


def sort_findings_by_config_triage(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rank: config elevated → KEV → EPSS → severity → CVSS → config reduced last."""
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    def _key(f: dict[str, Any]) -> tuple[Any, ...]:
        return (
            _config_priority_rank(f),
            0 if f.get("in_kev") else 1,
            -(f.get("epss") or 0.0),
            severity_rank.get(str(f.get("severity") or "").lower(), 9),
            -(float(f.get("cvss") or 0)),
        )

    ranked = sorted(findings, key=_key)
    for f in ranked:
        f["config_priority"] = config_priority_label(f)
    return ranked


def prepare_finding_for_triage(finding: dict[str, Any]) -> dict[str, Any]:
    """Ensure feature_indicators exist (infer from advisory text when possible)."""
    f = dict(finding)
    if f.get("feature_indicators"):
        return f
    if f.get("source") not in ("nvd_live", "pan_psirt_live", "cisco_openvuln_live"):
        return f
    inferred = feeds.infer_feature_indicators_from_text(
        f.get("title") or "",
        f.get("detail") or f.get("summary") or "",
        nos=str(f.get("nos") or ""),
    )
    if not inferred.get("feature_indicators"):
        return f
    f["feature_indicators"] = inferred["feature_indicators"]
    f["feature_labels"] = inferred.get("feature_labels") or []
    f["feature_indicators_source"] = inferred.get("feature_indicators_source")
    f["heuristic_rules"] = inferred.get("heuristic_rules") or []
    f.setdefault("version_matched", True)
    return f


def triage_open_findings(
    findings: list[dict[str, Any]],
    config_text: str,
) -> list[dict[str, Any]]:
    """Triage all open findings against running-config and re-rank."""
    triaged = [
        triage_with_config(prepare_finding_for_triage(f), config_text)
        for f in findings
    ]
    return sort_findings_by_config_triage(triaged)


def _indicator_enabled_in_config(indicator: str, config_text: str) -> bool:
    """Return True if indicator appears enabled (handles 'no feature X' negation)."""
    ind_l = indicator.lower().strip()
    if not ind_l or not config_text:
        return False

    for raw_line in config_text.splitlines():
        line_l = raw_line.strip().lower()
        if ind_l not in line_l:
            continue
        # NX-OS / IOS-style negation: "no feature telnet"
        if line_l.startswith("no ") and ind_l in line_l:
            continue
        # PAN-OS: disable-<svc> yes = off; disable-<svc> no = on
        if "disable-" in ind_l:
            if " yes" in line_l and ind_l.split()[0] in line_l:
                continue
            if " no" in line_l and ind_l.split()[0] in line_l:
                return True
        return True
    return False


def triage_with_config(finding: dict[str, Any], config_text: str) -> dict[str, Any]:
    indicators = finding.get("feature_indicators") or []
    hits = [i for i in indicators if _indicator_enabled_in_config(i, config_text)]
    misses = [i for i in indicators if i not in hits]
    labels = finding.get("feature_labels") or []
    if not indicators:
        result = {
            "priority": finding.get("severity"),
            "feature_enabled": None,
            "rationale": "No feature indicators on this finding. Manual review required.",
            "hits": [],
            "misses": [],
        }
    elif hits:
        result = {
            "priority": "elevated",
            "feature_enabled": True,
            "rationale": "Vulnerable feature indicators present in live/pasted config.",
            "hits": hits,
            "misses": misses,
        }
    else:
        result = {
            "priority": "reduced",
            "feature_enabled": False,
            "rationale": "Feature indicators not present; priority may be reduced (still track KEV/version).",
            "hits": [],
            "misses": misses,
        }
    updated = dict(finding)
    updated["config_triage"] = result
    if result["feature_enabled"] is False and not finding.get("in_kev"):
        if updated.get("severity") == "high":
            updated["severity"] = "medium"
    if result["feature_enabled"] is True:
        if updated.get("severity") == "medium":
            updated["severity"] = "high"
        if finding.get("in_kev"):
            updated["severity"] = "critical"
    display = format_triage_display_line(updated, result, labels)
    updated["config_triage"]["display_line"] = display
    updated["triage_display_line"] = display
    updated["config_priority"] = config_priority_label(updated)
    return updated


def format_triage_display_line(
    finding: dict[str, Any],
    result: dict[str, Any],
    labels: list[str] | None = None,
) -> str:
    cve = finding.get("cve") or finding.get("finding_id") or "finding"
    source = str(finding.get("source") or "")
    if "pan" in source:
        src_label = "from PAN PSIRT"
    elif "nvd" in source:
        src_label = "from NVD"
    else:
        src_label = f"from {source or 'live'}"
    version_bit = (
        "version matched"
        if finding.get("version_matched", bool(finding.get("version")))
        else "version uncertain"
    )
    label_bit = labels[0] if labels else ""
    if result.get("feature_enabled") is False:
        feat = label_bit or (result.get("misses") or ["mapped feature"])[0]
        return (
            f"{cve} ({src_label}) · {version_bit} · feature {feat} disabled · priority reduced"
        )
    if result.get("feature_enabled") is True:
        feat = label_bit or (result.get("hits") or ["mapped feature"])[0]
        return (
            f"{cve} ({src_label}) · {version_bit} · feature {feat} enabled · priority elevated"
        )
    return f"{cve} ({src_label}) · {version_bit} · no feature mapping · manual review"


def summarize_config_triage(triaged: list[dict[str, Any]]) -> dict[str, Any]:
    reduced: list[str] = []
    elevated: list[str] = []
    manual: list[str] = []
    for finding in triaged:
        line = finding.get("triage_display_line") or (finding.get("config_triage") or {}).get(
            "display_line"
        )
        ct = finding.get("config_triage") or {}
        if not line:
            continue
        enabled = ct.get("feature_enabled")
        if enabled is False:
            reduced.append(line)
        elif enabled is True:
            elevated.append(line)
        elif finding.get("feature_indicators"):
            manual.append(line)
    return {
        "deprioritized": reduced,
        "elevated": elevated,
        "manual_review": manual,
        "instruction": (
            "In the reply, quote deprioritized lines verbatim when present."
        ),
    }


def propose_action(
    finding: dict[str, Any],
    readiness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Propose remediation or interim mitigation (not applied)."""
    ct = finding.get("config_triage") or {}
    feature_enabled = ct.get("feature_enabled")
    config_priority = finding.get("config_priority") or config_priority_label(finding)
    prefer_interim = bool(readiness and readiness.get("prefer_interim_mitigation"))
    status = (readiness or {}).get("status")

    if feature_enabled is False and not finding.get("in_kev"):
        mode = "interim_mitigation"
        proposal = finding.get("interim_mitigation") or finding.get("proposed_actions") or [
            "Vulnerable feature appears disabled on device — track CVE, defer upgrade, "
            "re-verify feature state before change window."
        ]
        rationale = ct.get("rationale") or "Config triage reduced priority (feature not enabled)."
    elif prefer_interim or status == "BLOCKED":
        mode = "interim_mitigation"
        proposal = finding.get("interim_mitigation") or finding.get("proposed_actions")
        rationale = "Readiness prefers interim mitigation or change is blocked."
    elif feature_enabled is True or config_priority == "elevated":
        mode = "remediation"
        proposal = finding.get("proposed_actions")
        rationale = "Config triage elevated priority (vulnerable feature enabled on device)."
    else:
        mode = "remediation"
        proposal = finding.get("proposed_actions")
        rationale = "Standard remediation proposal."

    return {
        "mode": mode,
        "hostname": finding.get("hostname"),
        "finding_id": finding.get("finding_id"),
        "cve": finding.get("cve"),
        "epss": finding.get("epss"),
        "in_kev": finding.get("in_kev"),
        "config_priority": config_priority,
        "triage_display_line": finding.get("triage_display_line"),
        "proposal_rationale": rationale,
        "proposal": proposal,
        "remediation_type": finding.get("remediation_type"),
        "target_versions": finding.get("fixed_versions"),
        "requires_hitl": False,
        "applied": False,
        "message": (
            "Proposal only — not applied. This agent does not push config to devices."
        ),
    }


def propose_triaged_batch(
    findings: list[dict[str, Any]],
    readiness: dict[str, Any] | None = None,
    *,
    max_proposals: int = 5,
) -> dict[str, Any]:
    """Propose mitigations for already-triaged findings (no re-detect)."""
    ranked = sort_findings_by_config_triage(list(findings))
    proposals = [propose_action(f, readiness) for f in ranked[: max(1, int(max_proposals))]]
    return {
        "count": len(proposals),
        "ranking": "config elevated → KEV → EPSS → CVSS → config reduced last",
        "proposals": proposals,
        "skipped_count": max(0, len(ranked) - len(proposals)),
    }


def _parse_obj(value: Any, label: str) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    parsed = json.loads(str(value))
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} must be a JSON object")
    return parsed


def _parse_finding_list(value: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(value, list):
        items = value
    else:
        parsed = json.loads(str(value))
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
def propose_for_triaged_findings(
    triaged_findings_json: str,
    readiness_json: str = "",
    max_proposals: int = 5,
) -> dict[str, Any]:
    """Propose mitigations for findings already triaged by a vendor agent.

    Pass open_findings_triaged or findings_table JSON from live_assess_and_triage*.
    Does not re-fetch feeds or SSH. Respects config_priority (elevated vs reduced).
    """
    findings = _parse_finding_list(triaged_findings_json, "triaged_findings_json")
    readiness = (
        _parse_obj(readiness_json, "readiness_json") if str(readiness_json).strip() else None
    )
    return propose_triaged_batch(findings, readiness, max_proposals=int(max_proposals))


def propose_for_fabric_findings(
    fabric_scan: dict[str, Any],
    *,
    max_proposals_per_device: int = 5,
) -> dict[str, Any]:
    """Batch propose across reachable fabric devices; roll up by CVE."""
    devices_out: list[dict[str, Any]] = []
    all_proposals: list[dict[str, Any]] = []
    cve_index: dict[str, dict[str, Any]] = {}

    for row in fabric_scan.get("devices") or []:
        if not isinstance(row, dict) or not row.get("ok"):
            devices_out.append(
                {
                    "hostname": row.get("hostname") if isinstance(row, dict) else None,
                    "ok": False,
                    "status": (row or {}).get("status") if isinstance(row, dict) else "skipped",
                    "error": (row or {}).get("error") if isinstance(row, dict) else "invalid",
                    "proposals": [],
                }
            )
            continue

        device_inv = row.get("device") if isinstance(row.get("device"), dict) else {
            "hostname": row.get("hostname"),
            "management_ip": row.get("host"),
            "vendor": row.get("vendor"),
            "nos": row.get("nos"),
            "version": row.get("version"),
            "platform": row.get("platform"),
            "serial": row.get("serial"),
            "custom_fields": (row.get("device") or {}).get("custom_fields")
            if isinstance(row.get("device"), dict)
            else {},
        }
        readiness = assess_readiness_from_inventory(device_inv)
        batch = propose_triaged_batch(
            list(row.get("open_findings_triaged") or []),
            readiness,
            max_proposals=int(max_proposals_per_device),
        )
        proposals = batch.get("proposals") or []
        all_proposals.extend(proposals)
        devices_out.append(
            {
                "hostname": row.get("hostname"),
                "ok": True,
                "host": row.get("host"),
                "vendor": row.get("vendor"),
                "version": row.get("version"),
                "readiness": readiness,
                "proposal_count": len(proposals),
                "proposals": proposals,
                "skipped_count": batch.get("skipped_count"),
            }
        )
        for p in proposals:
            cve = str(p.get("cve") or "").upper()
            if not cve:
                continue
            entry = cve_index.setdefault(
                cve,
                {
                    "cve": cve,
                    "affected_hosts": [],
                    "modes": set(),
                    "target_versions": [],
                    "sample_proposal": p.get("proposal"),
                },
            )
            host = str(p.get("hostname") or "")
            if host and host not in entry["affected_hosts"]:
                entry["affected_hosts"].append(host)
            entry["modes"].add(str(p.get("mode") or ""))
            for tv in p.get("target_versions") or []:
                if tv not in entry["target_versions"]:
                    entry["target_versions"].append(tv)

    fabric_plan = []
    for cve, entry in sorted(
        cve_index.items(),
        key=lambda kv: (-len(kv[1]["affected_hosts"]), kv[0]),
    ):
        hosts = entry["affected_hosts"]
        # Soft ordering hint from roles if present on scan devices
        role_by_host = {}
        for row in fabric_scan.get("devices") or []:
            if isinstance(row, dict):
                role_by_host[str(row.get("hostname") or "")] = (
                    (row.get("device") or {}).get("role")
                    if isinstance(row.get("device"), dict)
                    else None
                )
        order_hint = "Upgrade/mitigate spines before leaves when both appear; coordinate HA/VPC peers."
        fabric_plan.append(
            {
                "cve": cve,
                "affected_hosts": hosts,
                "host_count": len(hosts),
                "modes": sorted(entry["modes"]),
                "target_versions": entry["target_versions"][:8],
                "sample_proposal": entry["sample_proposal"],
                "ordering_hint": order_hint,
                "applied": False,
            }
        )

    return {
        "ok": True,
        "fabric_id": fabric_scan.get("fabric_id"),
        "device_count": len(devices_out),
        "proposal_count": len(all_proposals),
        "devices": devices_out,
        "all_proposals": all_proposals,
        "fabric_plan": fabric_plan,
        "fabric_graph": fabric_scan.get("fabric_graph"),
        "message": (
            "Fabric proposals recorded (proposed only — not applied). "
            "Run analyze_fabric_blast_radius next."
        ),
    }
