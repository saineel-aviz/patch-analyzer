# SPDX-License-Identifier: LicenseRef-Aviz-Proprietary
"""Ensure this package wins over other tools/agents modules on sys.path."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from typing import Any, TypeVar

F = TypeVar("F", bound=Callable[..., Any])

_PREFIXES = ("tools", "agents", "agent_tools")


def package_root_from(caller_file: str) -> str:
    """Repo root for a file under tools/ or agents/."""
    return os.path.dirname(os.path.dirname(os.path.abspath(caller_file)))


def ensure_package(caller_file: str) -> str:
    """Scrub foreign tools/agents modules and put this repo root on sys.path.

    Call at the top of agents and tool modules before importing ``tools`` / ``agents``.
    """
    root = package_root_from(caller_file)
    for name in list(sys.modules):
        if name not in _PREFIXES and not name.startswith(tuple(f"{p}." for p in _PREFIXES)):
            continue
        mod = sys.modules.get(name)
        path = getattr(mod, "__file__", None)
        if name in ("agents", "tools") and mod is not None and getattr(mod, "__path__", None):
            paths = [str(p) for p in mod.__path__]
            if any(os.path.abspath(p).startswith(root) for p in paths):
                continue
        if not path or not os.path.abspath(path).startswith(root):
            del sys.modules[name]
    if root not in sys.path:
        sys.path.insert(0, root)
    return root


try:
    from ncp import tool as tool
except ImportError:  # pragma: no cover

    def tool(fn: F) -> F:  # type: ignore[misc]
        return fn
