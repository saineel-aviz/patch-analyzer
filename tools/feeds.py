# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Live threat intelligence feeds (no curated packs).

CISA KEV, NVD, Palo Alto PSIRT JSON, Cisco openVuln (PSIRT), FIRST EPSS.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAN_PSIRT_JSON_URL = "https://security.paloaltonetworks.com/json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CISCO_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
CISCO_OPENVULN_BASE = "https://apix.cisco.com/security/advisories/v2"

_DEFAULT_TIMEOUT = 25
_cisco_token_cache: dict[str, Any] = {"access_token": None, "expires_at": 0.0}

# Process-local TTL caches — critical for multi-device fabric scans (avoid re-fetching KEV/advisories).
_FEED_TTL_SEC = float(os.environ.get("FEED_CACHE_TTL_SEC") or 900)
_feed_cache: dict[str, tuple[float, Any]] = {}


def _cache_get(key: str) -> Any | None:
    entry = _feed_cache.get(key)
    if not entry:
        return None
    expires_at, value = entry
    if time.time() >= expires_at:
        _feed_cache.pop(key, None)
        return None
    return value


def _cache_set(key: str, value: Any, *, ttl: float | None = None) -> Any:
    _feed_cache[key] = (time.time() + (ttl if ttl is not None else _FEED_TTL_SEC), value)
    return value


def clear_feed_cache() -> None:
    """Drop all TTL feed cache entries (tests / force refresh)."""
    _feed_cache.clear()


def _http_get_json(url: str, headers: dict[str, str] | None = None) -> Any:
    req_headers = {
        "Accept": "application/json",
        "User-Agent": "ncp-mitigator-agent/1.0",
    }
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(request, timeout=_DEFAULT_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_post_form(url: str, form: dict[str, str]) -> Any:
    body = urllib.parse.urlencode(form).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "ncp-mitigator-agent/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=_DEFAULT_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _strip_html(text: str) -> str:
    cleaned = re.sub(r"<[^>]+>", " ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def fetch_cisa_kev(*, force_refresh: bool = False) -> dict[str, Any]:
    """Download the live CISA KEV catalog (TTL-cached for fabric multi-host scans)."""
    cache_key = "cisa_kev"
    if not force_refresh:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached
    data = _http_get_json(CISA_KEV_URL)
    vulns = data.get("vulnerabilities") or []
    by_cve = {v.get("cveID"): v for v in vulns if v.get("cveID")}
    result = {
        "source": "cisa_kev_live",
        "url": CISA_KEV_URL,
        "count": len(by_cve),
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "by_cve": by_cve,
        "cache_hit": False,
    }
    return _cache_set(cache_key, result)


def _nvd_headers() -> dict[str, str]:
    headers: dict[str, str] = {}
    api_key = os.environ.get("NVD_API_KEY") or os.environ.get("NIST_NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_nvd_cves_for_keyword(
    keyword: str,
    *,
    results_per_page: int = 20,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Query NVD 2.0 by keyword (e.g. 'Cisco NX-OS 9.3')."""
    cache_key = f"nvd:{keyword}:{results_per_page}"
    if not force_refresh:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": str(results_per_page),
    }
    url = f"{NVD_API_URL}?{urllib.parse.urlencode(params)}"
    try:
        data = _http_get_json(url, headers=_nvd_headers())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"NVD API HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"NVD API network error: {exc}") from exc

    findings = []
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        summary = ""
        for d in descriptions:
            if d.get("lang") == "en":
                summary = d.get("value") or ""
                break
        cvss = None
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            rows = metrics.get(key) or []
            if rows:
                cvss_data = (rows[0].get("cvssData") or {})
                cvss = cvss_data.get("baseScore")
                break
        findings.append(
            {
                "cve": cve_id,
                "cvss": cvss,
                "title": summary[:160] or cve_id,
                "summary": summary,
                "source": "nvd_live",
                "published": cve.get("published"),
                "references": [
                    r.get("url") for r in (cve.get("references") or [])[:5] if r.get("url")
                ],
            }
        )
    return _cache_set(
        cache_key,
        {
            "source": "nvd_live",
            "keyword": keyword,
            "total_results": data.get("totalResults"),
            "count": len(findings),
            "findings": findings,
        },
    )


def build_nvd_keyword(vendor: str, nos: str, version: str, platform: str = "") -> str:
    vendor_n = (vendor or "").strip()
    nos_n = (nos or "").strip()
    version_n = (version or "").strip()
    nos_map = {
        "nxos": "NX-OS",
        "ios-xe": "IOS XE",
        "fortios": "FortiOS",
        "panos": "PAN-OS",
    }
    product = nos_map.get(nos_n.lower().replace(" ", "-"), nos_n)
    parts = [vendor_n, product, version_n]
    if platform:
        parts.append(platform)
    return " ".join(p for p in parts if p)


def version_mentioned_in_text(version: str, text: str) -> bool:
    if not version or not text:
        return False
    v = version.strip()
    if v.lower() in text.lower():
        return True
    m = re.match(r"(\d+\.\d+)", v)
    if m and m.group(1) in text:
        return True
    return False


def _pan_version_query(version: str) -> str:
    """Build PAN /json version query token, e.g. 'PAN-OS 11.1.0'."""
    v = (version or "").strip()
    if not v:
        return "PAN-OS"
    if v.upper().startswith("PAN-OS"):
        return v
    # strip leading product words
    v = re.sub(r"(?i)^pan[- ]?os\s*", "", v).strip()
    return f"PAN-OS {v}"


def fetch_pan_psirt_advisories(
    panos_version: str = "",
    *,
    product: str = "PAN-OS",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Fetch Palo Alto security advisories JSON, optionally filtered by version."""
    cache_key = f"pan_psirt:{product}:{_pan_version_query(panos_version) if panos_version else ''}"
    if not force_refresh:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached
    params: dict[str, str] = {"product": product}
    if panos_version:
        params["version"] = _pan_version_query(panos_version)
    url = f"{PAN_PSIRT_JSON_URL}?{urllib.parse.urlencode(params)}"
    try:
        data = _http_get_json(url)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"PAN PSIRT HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"PAN PSIRT network error: {exc}") from exc

    if not isinstance(data, list):
        data = data if isinstance(data, list) else []

    findings: list[dict[str, Any]] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        cve_id = str(row.get("ID") or "").strip()
        if not cve_id.upper().startswith("CVE-"):
            # Skip PAN-SA informational bulletins without CVE for detection list
            # unless they have a useful title — still include with finding id
            if not cve_id:
                continue
        title = row.get("title") or cve_id
        problems = row.get("problem") or []
        summary = ""
        if isinstance(problems, list):
            for p in problems:
                if isinstance(p, dict) and p.get("value"):
                    summary = str(p["value"])
                    break
        solutions = row.get("solution") or []
        solution_text = ""
        if isinstance(solutions, list):
            for s in solutions:
                if isinstance(s, dict) and s.get("value"):
                    solution_text = str(s["value"])
                    break
        cvss = row.get("baseScore") or row.get("threatScore")
        try:
            cvss_f = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss_f = None
        proposed = []
        if solution_text:
            # Keep first ~8 non-empty lines as actionable steps
            lines = [ln.strip() for ln in solution_text.splitlines() if ln.strip()]
            proposed = lines[:8] if lines else [solution_text[:500]]
        else:
            proposed = ["Review Palo Alto security advisory and plan upgrade."]
        findings.append(
            {
                "cve": cve_id if cve_id.upper().startswith("CVE-") else None,
                "advisory_id": cve_id,
                "cvss": cvss_f,
                "title": str(title)[:200],
                "summary": summary,
                "solution": solution_text,
                "affected": row.get("affected") or [],
                "fixed": row.get("fixed") or [],
                "product": row.get("product") or [],
                "version": row.get("version") or [],
                "proposed_actions": proposed,
                "source": "pan_psirt_live",
                "published": row.get("date"),
                "updated": row.get("updated"),
                "base_severity": row.get("baseSeverity"),
                "threat_severity": row.get("threatSeverity"),
            }
        )
    result = {
        "source": "pan_psirt_live",
        "url": url,
        "version_query": params.get("version"),
        "count": len(findings),
        "findings": findings,
    }
    return _cache_set(cache_key, result)


def cisco_openvuln_configured() -> bool:
    """True when CISCO_CLIENT_ID and CISCO_CLIENT_SECRET are set."""
    return bool(
        (os.environ.get("CISCO_CLIENT_ID", "n7y3a2q52qt2n7q887nvdk9z") or "").strip()
        and (os.environ.get("CISCO_CLIENT_SECRET", "cMj8Q7rwZ3DV2Bv5sQZbYPcE") or "").strip()
    )


def normalize_nxos_version_for_openvuln(version: str) -> str:
    """Normalize live NX-OS version string for Software Checker queries."""
    v = (version or "").strip()
    v = re.sub(r"(?i)^nx[- ]?os\s*", "", v).strip()
    v = re.sub(r"(?i)^version\s*", "", v).strip()
    return v


def map_nxos_platform_alias(platform: str) -> str | None:
    """Map device platform / model to openVuln platformAlias when possible."""
    p = (platform or "").upper().replace(" ", "")
    if not p:
        return None
    if "MDS" in p:
        return "MDS9000"
    if "1000V" in p or "N1KV" in p:
        return "NEXUS1000V"
    if any(x in p for x in ("N9K", "NEXUS9", "C93", "C92", "C95")) or (
        "9000" in p and "MDS" not in p
    ):
        return "NEXUS9000"
    if any(x in p for x in ("N7K", "NEXUS7", "7000")):
        return "NEXUS7000"
    if any(x in p for x in ("N6K", "NEXUS6", "6000")):
        return "NEXUS6000"
    if any(x in p for x in ("N5K", "NEXUS5", "5000")):
        return "NEXUS5000"
    if any(x in p for x in ("N3K", "NEXUS3", "3000", "C31", "C32", "C34")):
        return "NEXUS3000"
    return None


def fetch_cisco_openvuln_token(*, force_refresh: bool = False) -> str:
    """Obtain (and cache) an OAuth access token for Cisco openVuln."""
    now = time.time()
    cached = _cisco_token_cache.get("access_token")
    expires_at = float(_cisco_token_cache.get("expires_at") or 0)
    if not force_refresh and cached and expires_at > now + 60:
        return str(cached)

    client_id = (os.environ.get("CISCO_CLIENT_ID","n7y3a2q52qt2n7q887nvdk9z") or "").strip()
    client_secret = (os.environ.get("CISCO_CLIENT_SECRET", "cMj8Q7rwZ3DV2Bv5sQZbYPcE") or "").strip()
    if not client_id or not client_secret:
        raise RuntimeError(
            "Cisco openVuln requires CISCO_CLIENT_ID and CISCO_CLIENT_SECRET env vars"
        )

    try:
        data = _http_post_form(
            CISCO_TOKEN_URL,
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "client_credentials",
            },
        )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Cisco OAuth HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Cisco OAuth network error: {exc}") from exc

    token = data.get("access_token")
    if not token:
        raise RuntimeError(f"Cisco OAuth response missing access_token: {data!r}")
    expires_in = int(data.get("expires_in") or 3600)
    _cisco_token_cache["access_token"] = token
    _cisco_token_cache["expires_at"] = now + max(60, expires_in)
    return str(token)


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            s = str(item or "").strip()
            if s and s.upper() != "NA":
                out.append(s)
        return out
    s = str(value).strip()
    if not s or s.upper() == "NA":
        return []
    if "," in s:
        return [p.strip() for p in s.split(",") if p.strip() and p.strip().upper() != "NA"]
    return [s]


def _cisco_workaround_text(adv: dict[str, Any]) -> str:
    for key in ("workarounds", "workaround", "remediation"):
        raw = adv.get(key)
        if isinstance(raw, list):
            parts = [_strip_html(str(x)) for x in raw if x]
            text = " ".join(p for p in parts if p)
        else:
            text = _strip_html(str(raw or ""))
        if text and text.upper() not in {"NA", "NONE", "N/A"}:
            return text
    return ""


def _normalize_cisco_advisory(adv: dict[str, Any]) -> list[dict[str, Any]]:
    """Expand one openVuln advisory into per-CVE finding rows."""
    if not isinstance(adv, dict):
        return []
    adv_id = str(adv.get("advisoryId") or adv.get("advisoryID") or "").strip()
    title = _strip_html(str(adv.get("advisoryTitle") or adv.get("title") or adv_id))
    summary = _strip_html(str(adv.get("summary") or ""))
    publication_url = str(adv.get("publicationUrl") or adv.get("publicationURL") or "").strip()
    fixed = _as_str_list(adv.get("firstFixed") or adv.get("fixed") or [])
    cves = _as_str_list(adv.get("cves") or adv.get("cve"))
    cves = [c.upper() for c in cves if c.upper().startswith("CVE-")]
    # Advisory with no CVE still useful as a finding row
    cve_keys: list[str | None] = list(cves) if cves else [None]

    cvss = adv.get("cvssBaseScore") or adv.get("cvss") or adv.get("baseScore")
    try:
        cvss_f = float(cvss) if cvss is not None else None
    except (TypeError, ValueError):
        cvss_f = None

    workaround = _cisco_workaround_text(adv)
    proposed: list[str] = []
    if fixed:
        proposed.append(
            "Upgrade NX-OS to a fixed release: " + ", ".join(fixed[:8]) + "."
        )
    if workaround:
        proposed.append(f"Workaround: {workaround[:500]}")
    if publication_url:
        proposed.append(publication_url)
    if not proposed:
        proposed = [
            f"Review Cisco PSIRT advisory {adv_id or '(unknown)'} and plan upgrade."
        ]

    interim = [f"Workaround: {workaround[:500]}"] if workaround else []

    rows: list[dict[str, Any]] = []
    for cve in cve_keys:
        rows.append(
            {
                "cve": cve,
                "advisory_id": adv_id or cve or "CISCO-ADV",
                "cvss": cvss_f,
                "title": title[:200] or (cve or adv_id),
                "summary": summary,
                "solution": (
                    "Upgrade to: " + ", ".join(fixed[:8]) if fixed else ""
                ),
                "workaround": workaround,
                "fixed": fixed,
                "proposed_actions": list(proposed),
                "interim_mitigation": list(interim),
                "publication_url": publication_url,
                "sir": adv.get("sir") or adv.get("securityImpactRating"),
                "source": "cisco_openvuln_live",
                "published": adv.get("firstPublished") or adv.get("published"),
                "updated": adv.get("lastUpdated"),
                "bug_ids": _as_str_list(adv.get("bugIDs") or adv.get("bugIds")),
            }
        )
    return rows


def fetch_cisco_nxos_advisories(
    nxos_version: str,
    *,
    platform: str = "",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Fetch Cisco PSIRT openVuln advisories affecting an NX-OS version."""
    version = normalize_nxos_version_for_openvuln(nxos_version)
    if not version:
        raise RuntimeError("NX-OS version is required for Cisco openVuln lookup")

    alias = map_nxos_platform_alias(platform)
    cache_key = f"cisco_openvuln:{version}:{alias or ''}"
    if not force_refresh:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

    token = fetch_cisco_openvuln_token()
    params: dict[str, str] = {"version": version}
    if alias:
        params["platformAlias"] = alias

    # Current openVuln v2 software-checker path
    url = f"{CISCO_OPENVULN_BASE}/OSType/nxos?{urllib.parse.urlencode(params)}"
    headers = {"Authorization": f"Bearer {token}"}
    try:
        data = _http_get_json(url, headers=headers)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        # Retry sunset /nxos path once on 404
        if exc.code == 404:
            alt = f"{CISCO_OPENVULN_BASE}/nxos?{urllib.parse.urlencode(params)}"
            try:
                data = _http_get_json(alt, headers=headers)
                url = alt
            except urllib.error.HTTPError as exc2:
                body2 = exc2.read().decode("utf-8", errors="replace")[:500]
                raise RuntimeError(f"Cisco openVuln HTTP {exc2.code}: {body2}") from exc2
        else:
            raise RuntimeError(f"Cisco openVuln HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Cisco openVuln network error: {exc}") from exc

    advisories: list[Any] = []
    if isinstance(data, list):
        advisories = data
    elif isinstance(data, dict):
        if data.get("errorCode") or data.get("errorMessage"):
            # No matching advisories / invalid version — treat as empty success
            empty = {
                "source": "cisco_openvuln_live",
                "url": url,
                "version_query": version,
                "platform_alias": alias,
                "count": 0,
                "findings": [],
                "error_code": data.get("errorCode"),
                "error_message": data.get("errorMessage"),
            }
            return _cache_set(cache_key, empty)
        advisories = (
            data.get("advisories")
            or data.get("advisory")
            or data.get("data")
            or []
        )
        if isinstance(advisories, dict):
            advisories = [advisories]

    findings: list[dict[str, Any]] = []
    for adv in advisories or []:
        findings.extend(_normalize_cisco_advisory(adv))

    result = {
        "source": "cisco_openvuln_live",
        "url": url,
        "version_query": version,
        "platform_alias": alias,
        "count": len(findings),
        "findings": findings,
    }
    return _cache_set(cache_key, result)


def fetch_epss_scores(cve_ids: list[str], *, force_refresh: bool = False) -> dict[str, Any]:
    """Batch-fetch FIRST EPSS scores for CVE IDs (non-fatal if empty)."""
    cleaned = []
    seen: set[str] = set()
    for c in cve_ids:
        cve = str(c or "").strip().upper()
        if not cve.startswith("CVE-") or cve in seen:
            continue
        seen.add(cve)
        cleaned.append(cve)
    if not cleaned:
        return {"source": "epss_live", "ok": True, "count": 0, "by_cve": {}}

    cache_key = "epss:" + ",".join(sorted(cleaned))
    if not force_refresh:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

    by_cve: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    # EPSS cve param max ~2000 chars; batch ~40 CVEs
    batch_size = 40
    for i in range(0, len(cleaned), batch_size):
        batch = cleaned[i : i + batch_size]
        url = f"{EPSS_API_URL}?{urllib.parse.urlencode({'cve': ','.join(batch)})}"
        try:
            data = _http_get_json(url)
            for row in data.get("data") or []:
                cve = str(row.get("cve") or "").upper()
                if not cve:
                    continue
                try:
                    epss = float(row.get("epss"))
                except (TypeError, ValueError):
                    epss = None
                try:
                    percentile = float(row.get("percentile"))
                except (TypeError, ValueError):
                    percentile = None
                by_cve[cve] = {
                    "epss": epss,
                    "epss_percentile": percentile,
                    "date": row.get("date"),
                }
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    result = {
        "source": "epss_live",
        "ok": not errors or bool(by_cve),
        "count": len(by_cve),
        "by_cve": by_cve,
        "errors": errors,
    }
    return _cache_set(cache_key, result)


# Feature heuristics for config triage (NX-OS + PAN-OS).
# Tuple: (regex, config substrings, label, applicable_nos set or None for all)
_FEATURE_HEURISTICS: list[tuple[re.Pattern[str], list[str], str, set[str] | None]] = [
    (
        re.compile(r"\btelnet\b", re.I),
        ["feature telnet", "line vty", "telnet server enable"],
        "Telnet",
        {"nxos", "ios-xe"},
    ),
    (
        re.compile(r"\btelnet\b", re.I),
        [
            "set deviceconfig system service disable-telnet no",
            "telnet",
            "service disable-telnet",
        ],
        "Telnet",
        {"panos", "paloalto"},
    ),
    (re.compile(r"\bnx-?api\b", re.I), ["feature nxapi", "nxapi http"], "NX-API", {"nxos"}),
    (
        re.compile(
            r"\bsnmp\b.*\b(community|public|private)\b|\b(community string|default community)\b",
            re.I,
        ),
        ["snmp-server community public", "snmp-server community private"],
        "SNMP community",
        {"nxos", "ios-xe"},
    ),
    (
        re.compile(
            r"\bsnmp\b.*\b(community|public|private)\b|\b(community string|default community)\b",
            re.I,
        ),
        ["snmp-setting", "snmp-community", "snmp-community-profile"],
        "SNMP community",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\b(http server|https server|ip http|web\s*ui|webui|management web)\b", re.I),
        ["feature http-server", "ip http server", "ip http secure-server"],
        "HTTP(S) / management web",
        {"nxos", "ios-xe"},
    ),
    (
        re.compile(r"\b(http server|https server|web\s*ui|webui|management web)\b", re.I),
        [
            "set deviceconfig system service disable-http no",
            "set deviceconfig system service disable-https no",
            "disable-http no",
            "disable-https no",
        ],
        "HTTP(S) / management web",
        {"panos", "paloalto"},
    ),
    (re.compile(r"\bcdp\b", re.I), ["feature cdp", "cdp enable"], "CDP", {"nxos"}),
    (re.compile(r"\blldp\b", re.I), ["feature lldp"], "LLDP", {"nxos"}),
    (
        re.compile(r"\b(netconf|restconf)\b", re.I),
        ["feature netconf", "feature restconf", "netconf-yang"],
        "NETCONF/RESTCONF",
        {"nxos"},
    ),
    (re.compile(r"\bguest-?shell\b", re.I), ["guestshell enable"], "Guest Shell", {"nxos"}),
    (
        re.compile(r"\bbash\s*shell\b|\bfeature bash\b", re.I),
        ["feature bash-shell", "feature bash"],
        "Bash shell",
        {"nxos"},
    ),
    (
        re.compile(r"\bglobalprotect\b|\bgp\s+gateway\b|\bgp\s+portal\b", re.I),
        ["global-protect", "globalprotect", "<entry name=", "portal", "gateway"],
        "GlobalProtect",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bcaptive\s*portal\b|\buser-?id\b", re.I),
        ["captive-portal", "user-id", "userid", "user-id-agent"],
        "Captive Portal / User-ID",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bssl\s*vpn\b|\bglobalprotect\s*gateway\b|\bremote\s*access\b", re.I),
        ["ssl-tunnel", "globalprotect", "tunnel", "ipsec"],
        "SSL VPN / remote access",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bdns\s*proxy\b|\bdns\s*security\b", re.I),
        ["dns-proxy", "dns-security", "dns-proxy object"],
        "DNS proxy / security",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bwildfire\b", re.I),
        ["wildfire", "wildfire-analysis", "wildfire-public-cloud"],
        "WildFire",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bipv6\b", re.I),
        ["feature icmpv6", "ipv6 address", "ipv6 enable"],
        "IPv6",
        {"nxos"},
    ),
    (
        re.compile(r"\bipv6\b", re.I),
        ["ipv6", "ipv6 enable on interface"],
        "IPv6",
        {"panos", "paloalto"},
    ),
    (
        re.compile(r"\bssh\b|\bmgmt\s*access\b", re.I),
        ["feature ssh", "ssh key", "ssh server enable"],
        "SSH management",
        {"nxos"},
    ),
    (
        re.compile(r"\bssh\b|\bmgmt\s*access\b", re.I),
        ["ssh", "management-profile", "permitted-ip"],
        "SSH / management access",
        {"panos", "paloalto"},
    ),
]


def _nos_matches(nos: str, allowed: set[str] | None) -> bool:
    if not allowed:
        return True
    n = (nos or "").strip().lower().replace(" ", "-").replace("_", "-")
    if n in allowed:
        return True
    if n == "paloalto" and "panos" in allowed:
        return True
    if "palo" in n and "panos" in allowed:
        return True
    return False


def infer_feature_indicators_from_text(
    title: str = "",
    summary: str = "",
    *,
    nos: str = "",
) -> dict[str, Any]:
    """Infer config feature_indicators from live advisory/CVE text."""
    text = f"{title or ''} {summary or ''}".strip()
    if not text:
        return {
            "feature_indicators": [],
            "feature_labels": [],
            "feature_indicators_source": None,
            "heuristic_rules": [],
        }

    indicators: list[str] = []
    labels: list[str] = []
    rules: list[str] = []
    seen_ind: set[str] = set()
    seen_lab: set[str] = set()

    for pattern, inds, label, nos_set in _FEATURE_HEURISTICS:
        if not _nos_matches(nos, nos_set):
            continue
        if not pattern.search(text):
            continue
        rules.append(label)
        if label not in seen_lab:
            labels.append(label)
            seen_lab.add(label)
        for ind in inds:
            key = ind.lower()
            if key not in seen_ind:
                indicators.append(ind)
                seen_ind.add(key)

    return {
        "feature_indicators": indicators,
        "feature_labels": labels,
        "feature_indicators_source": "live_text_heuristic" if indicators else None,
        "heuristic_rules": rules,
    }
