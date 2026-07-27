"""Agents package — patch-analyzer; clear foreign tools/agents modules."""

from __future__ import annotations

import os as _os
import sys as _sys

_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)
from pkg_path import ensure_package  # noqa: E402

ensure_package(__file__)
