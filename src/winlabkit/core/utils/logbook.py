# winlabkit/core/utils/logbook.py

"""Configure compact CLI diagnostics without logging secret material."""

from __future__ import annotations

# Built-in imports
import json
import os
import sys
from contextlib import contextmanager
from datetime import UTC
from pathlib import Path
from typing import TYPE_CHECKING, Any

# External library imports
from loguru import logger

# Local application/library specific imports
from ..config import app_directory

if TYPE_CHECKING:
    from collections.abc import Iterator

LEVELS = ("TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL")


def _format_message(record: dict[str, Any]) -> str:
    symbols = {"TRACE": "*", "DEBUG": ".", "INFO": "i", "SUCCESS": "+", "WARNING": "!", "ERROR": "x", "CRITICAL": "!!"}
    symbol = symbols.get(record["level"].name, "?")
    return "<dim>{time:YYYY-MM-DD HH:mm:ss.SSS!UTC} (UTC)</dim> " + f"<level>[{symbol}] {{message}}</level>\n"


def log_directory() -> Path:
    """Return the explicit log directory or the platform's XDG state path."""
    override = os.environ.get("WINLABKIT_LOG_DIR")
    return Path(override).expanduser().absolute() if override else app_directory("state") / "logs"


def _private_opener(path: str, flags: int) -> int:
    descriptor = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if os.name != "nt":
        os.fchmod(descriptor, 0o600)
    return descriptor


def _jsonl_sink(message: Any) -> None:
    record = message.record
    value = {
        "type": "log",
        "time": record["time"].astimezone(UTC).isoformat(),
        "level": record["level"].name,
        "message": record["message"],
    }
    sys.stdout.write(json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


@contextmanager
def cli_logging(level: str = "INFO", *, jsonl: bool = False) -> Iterator[None]:
    """Own stdout and rotating TRACE file sinks for one CLI invocation.

    File logs use UTC, 10 MB rotation, 14-day retention, and ZIP compression.
    WINLABKIT_LOG_DIR, WINLABKIT_LOG_MAX_BYTES, and
    WINLABKIT_LOG_RETENTION_DAYS override those defaults. Tracebacks and local
    variable dumps are disabled. The library never invokes this implicitly.
    """
    if level not in LEVELS:
        raise ValueError("Invalid Log Level")
    try:
        retention = int(os.environ.get("WINLABKIT_LOG_RETENTION_DAYS", "14"))
        if retention < 1:
            raise ValueError
    except ValueError:
        raise ValueError("Invalid Log Retention") from None
    directory = log_directory()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    logger.remove()
    sinks: list[int] = []
    options = {"backtrace": False, "diagnose": False, "filter": "winlabkit"}
    try:
        if jsonl:
            sinks.append(logger.add(_jsonl_sink, level=level, format="{message}", **options))
        else:
            sinks.append(
                logger.add(sys.stdout, level=level, format=_format_message, colorize=sys.stdout.isatty(), **options)
            )
        sinks.append(
            logger.add(
                directory / "winlabkit.log",
                format="{time:YYYY-MM-DD HH:mm:ss.SSS!UTC} (UTC) [{level:7}] {message}",
                rotation=os.environ.get("WINLABKIT_LOG_MAX_BYTES", "10 MB"),
                retention=f"{retention} days",
                compression="zip",
                encoding="utf-8",
                opener=_private_opener,
                level="TRACE",
                **options,
            )
        )
        logger.trace("Logging Initialized")
        yield
    finally:
        for sink in sinks:
            logger.remove(sink)
