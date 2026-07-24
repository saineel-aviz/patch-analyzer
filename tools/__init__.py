# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Tool entrypoints + engine for the patch-analyzer multi-agent package."""

from __future__ import annotations

import os as _os
import sys as _sys

_PKG_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
for _name in [
    m
    for m in list(_sys.modules)
    if m == "tools" or m.startswith("tools.")
]:
    _mod = _sys.modules.get(_name)
    _f = getattr(_mod, "__file__", None)
    if _name == "tools" and _mod is not None and getattr(_mod, "__path__", None):
        _paths = [str(p) for p in _mod.__path__]
        if any(_os.path.abspath(p).startswith(_PKG_ROOT) for p in _paths):
            continue
    if not _f or not _os.path.abspath(_f).startswith(_PKG_ROOT):
        del _sys.modules[_name]
if _PKG_ROOT not in _sys.path:
    _sys.path.insert(0, _PKG_ROOT)

from .patch_engine import (  # noqa: E402
    assess_readiness_from_inventory,
    config_priority_label,
    detect_findings,
    prepare_finding_for_triage,
    propose_action,
    propose_for_fabric_findings,
    propose_for_triaged_findings,
    sort_findings_by_config_triage,
    summarize_config_triage,
    triage_open_findings,
    triage_with_config,
)
from . import feeds  # noqa: E402
from . import lab_credentials  # noqa: E402
from . import mitigation_store  # noqa: E402
from . import ssh_device  # noqa: E402

__all__ = [
    "assess_readiness_from_inventory",
    "config_priority_label",
    "detect_findings",
    "prepare_finding_for_triage",
    "propose_action",
    "propose_for_fabric_findings",
    "propose_for_triaged_findings",
    "sort_findings_by_config_triage",
    "summarize_config_triage",
    "triage_open_findings",
    "triage_with_config",
    "feeds",
    "lab_credentials",
    "mitigation_store",
    "ssh_device",
]
