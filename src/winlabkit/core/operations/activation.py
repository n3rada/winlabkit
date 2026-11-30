# winlabkit/core/operations/activation.py

"""Run Microsoft Activation Scripts on a remote Windows host."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING

# External library imports
from loguru import logger

# Local application/library specific imports
from ..media import MAS_METHODS, MAS_URL

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession


def activate(session: PowerShellSession, method: str, *, max_output: int = 0) -> dict:
    """Run MAS with the given method and return the result summary.

    Args:
        session: Connected PowerShell session.
        method: One of ``MAS_METHODS`` (HWID, KMS38, Ohook, TSforge).
        max_output: Output byte limit forwarded to the session.

    Returns:
        Dict with host, method, and exitCode.

    Raises:
        ValueError: Unknown activation method.
    """
    if method not in MAS_METHODS:
        raise ValueError(f"Unknown Activation Method {method!r}; Use One Of {', '.join(sorted(MAS_METHODS))}")
    host = session.config.host
    logger.info("Running MAS Activation (/{}) On {}", method, host)
    result = session.powershell(
        f'iex "& {{$(irm {MAS_URL})}} /{method}"',
        max_output=max_output,
    )
    return {
        "host": host,
        "method": method,
        "exitCode": result.exit_code,
    }
