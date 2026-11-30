# winlabkit/core/transports/base.py

"""Define the transport-neutral boundary shared by every Windows session."""

from __future__ import annotations

# Built-in imports
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Return captured bytes and the remote process exit status."""

    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


class EndpointConfig(Protocol):
    """Expose the selected endpoint name without exposing credentials."""

    @property
    def host(self) -> str:
        """Return the explicitly selected endpoint."""
        ...


class PowerShellSession(Protocol):
    """Supply PowerShell and file transfer to transport-agnostic operations.

    Implementations accept native Windows paths for remote files and
    normalize them for their own transport.
    """

    @property
    def config(self) -> EndpointConfig:
        """Return the public endpoint configuration."""
        ...

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run a bounded PowerShell program.

        Args:
            script: Program text. It may be recorded by Script Block Logging.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed to the program as ``$winlabkitSecret``
                without ever appearing in the program text.
        """
        ...

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Read one successful JSON result."""
        ...

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Retrieve a file into a new local file without replacing existing evidence."""
        ...

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Send a local file to exactly the specified remote path."""
        ...
