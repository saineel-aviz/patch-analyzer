# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Tool entrypoints + engine for the patch-analyzer multi-agent package."""

from __future__ import annotations

import os as _os
import sys as _sys

_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)
from pkg_path import ensure_package  # noqa: E402

ensure_package(__file__)

from .patch_engine import (  # noqa: E402
    assess_readiness_from_inventory,
    config_priority_label,
    detect_findings,
    prepare_finding_for_triage,
    propose_action,
    propose_for_fabric_findings,
    propose_for_triaged_findings,
    propose_triaged_batch,
    sort_findings_by_config_triage,
    summarize_config_triage,
    triage_open_findings,
    triage_with_config,
)
from . import feeds  # noqa: E402
from . import ssh_device  # noqa: E402

__all__ = [
    "assess_readiness_from_inventory",
    "config_priority_label",
    "detect_findings",
    "prepare_finding_for_triage",
    "propose_action",
    "propose_for_fabric_findings",
    "propose_for_triaged_findings",
    "propose_triaged_batch",
    "sort_findings_by_config_triage",
    "summarize_config_triage",
    "triage_open_findings",
    "triage_with_config",
    "feeds",
    "ssh_device",
]
