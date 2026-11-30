# winlabkit/core/utils/system.py

"""Locate Windows system binaries without consulting PATH."""

from __future__ import annotations

# Built-in imports
import os
from pathlib import Path


def system_binary(*parts: str) -> Path:
    r"""Return a path below ``%SystemRoot%\System32``.

    A relative or missing ``SYSTEMROOT`` value falls back to ``C:\Windows``,
    so an executable is never resolved from the current directory or PATH.

    Args:
        parts: Path components below ``System32``.
    """
    root = os.environ.get("SYSTEMROOT", "")
    base = Path(root) if root and Path(root).is_absolute() else Path("C:/Windows")
    return base.joinpath("System32", *parts)
