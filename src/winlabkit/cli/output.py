# winlabkit/cli/output.py

"""Write command results as JSON documents, JSON Lines, or raw process output."""

from __future__ import annotations

# Built-in imports
import json
import sys
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..core.utils.validation import new_private_file, write_json

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path

    from ..core.transports.base import CommandResult


def emit(value: Any, destination: Path | None = None) -> None:
    """Write one JSON document to a new private file or to standard output."""
    if destination is not None:
        write_json(destination, value)
    else:
        sys.stdout.write(json.dumps(value, ensure_ascii=True, indent=2) + "\n")


def event_lines(pages: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Yield events followed by a checkpoint after each fully consumed page."""
    for page in pages:
        for event in page["events"]:
            yield {"type": "event", "event": event}
        yield {"type": "checkpoint", **{key: value for key, value in page.items() if key != "events"}}


def emit_jsonl(records: Iterable[dict[str, Any]], destination: Path | None, max_bytes: int) -> None:
    """Write bounded JSON Lines, preserving completed lines on interruption.

    Args:
        records: Records written one per line in iteration order.
        destination: New private file, or None for standard output.
        max_bytes: Maximum total bytes written.

    Raises:
        ValueError: The limit is invalid or would be exceeded.
    """
    if max_bytes < 1:
        raise ValueError("Invalid JSON Lines Output Limit")
    output = new_private_file(destination) if destination is not None else None
    written = 0
    try:
        for record in records:
            line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
            if written + len(line) > max_bytes:
                raise ValueError("JSON Lines Output Limit Exceeded")
            if output is None:
                sys.stdout.write(line.decode("utf-8"))
                sys.stdout.flush()
            else:
                output.write(line)
                output.flush()
            written += len(line)
    finally:
        if output is not None:
            output.close()


def write_result(value: CommandResult) -> int:
    """Copy a remote process's streams and map its status to a process exit code."""
    sys.stdout.buffer.write(value.stdout)
    sys.stderr.buffer.write(value.stderr)
    return exit_status(value)


def exit_status(value: CommandResult) -> int:
    """Map a remote status to a local process exit code in 0-255."""
    return value.exit_code if 0 <= value.exit_code <= 255 else 1


class Output:
    """Present results as human JSON or as machine-readable JSON Lines.

    In JSON Lines mode every record is one object with a ``type`` field:
    ``result`` (``data``), ``event`` and ``checkpoint`` for event streams,
    ``process`` (``exitCode``, ``stdout``, ``stderr``), ``log``, and a final
    ``exit`` record with the process ``status``. Agents can parse every
    invocation without reading free text.

    Args:
        jsonl: Emit JSON Lines instead of indented JSON and raw streams.
        max_bytes: Upper bound for each JSON Lines write.
    """

    def __init__(self, *, jsonl: bool = False, max_bytes: int = 1024**3) -> None:
        self.jsonl = jsonl
        self.max_bytes = max_bytes

    def result(self, value: Any, destination: Path | None = None) -> None:
        """Emit one result document."""
        if self.jsonl:
            emit_jsonl(({"type": "result", "data": value},), destination, self.max_bytes)
        else:
            emit(value, destination)

    def events(self, pages: Iterable[dict[str, Any]], destination: Path | None = None) -> None:
        """Emit event pages as event and checkpoint records."""
        emit_jsonl(event_lines(pages), destination, self.max_bytes)

    def process(self, value: CommandResult) -> int:
        """Emit a remote process result and return the local exit status."""
        if not self.jsonl:
            return write_result(value)
        record = {
            "type": "process",
            "exitCode": value.exit_code,
            "stdout": value.stdout.decode("utf-8", errors="replace"),
            "stderr": value.stderr.decode("utf-8", errors="replace"),
        }
        emit_jsonl((record,), None, self.max_bytes)
        return exit_status(value)

    def exit(self, status: int) -> None:
        """Emit the closing ``exit`` record in JSON Lines mode."""
        if self.jsonl:
            emit_jsonl(({"type": "exit", "status": status},), None, self.max_bytes)
