# winlabkit/core/operations/screenshot.py

"""Capture the screen on a remote Windows host and bring the image back."""

from __future__ import annotations

# Built-in imports
import sys
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options
from ..utils.validation import file_sha256, remote_path

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession


class ScreenCapture:
    """Capture a screenshot from a Windows host with an interactive desktop.

    The target must have Desktop Experience (Server Core is unsupported) and
    an active interactive session.  The screenshot is saved as a PNG on the
    target, transferred to a local file, and the remote copy is deleted.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def capture(
        self,
        destination: Path,
        *,
        screen: int | None = None,
        max_bytes: int = 50 * 1024 * 1024,
    ) -> dict[str, Any]:
        """Capture the target's display into a new local PNG file.

        Args:
            destination: New local ``.png`` file.
            screen: 0-based monitor index, or ``None`` for the full virtual
                screen spanning all monitors.
            max_bytes: Largest screenshot to retrieve.

        Returns:
            Computer name, resolution, screen count, size, SHA-256,
            and the local path.

        Raises:
            FileExistsError: The destination already exists.
            ValueError: The screenshot exceeds *max_bytes*.
        """
        destination = destination.expanduser()
        if destination.exists():
            raise FileExistsError("Screenshot Destination Already Exists")
        result = self.session.powershell_json(
            ps_options({"screen": screen}) + packaged_script("screenshot")
        )
        remote = remote_path(result["path"])
        try:
            if int(result.get("bytes", 0)) > max_bytes:
                raise ValueError("Screenshot Exceeds The Transfer Limit")
            self.session.get(remote, destination, max_bytes=max_bytes)
        finally:
            self._remove(remote)
        return {
            "computerName": result.get("computerName"),
            "width": result["width"],
            "height": result["height"],
            "screens": result["screens"],
            "bytes": destination.stat().st_size,
            "sha256": file_sha256(destination),
            "path": str(destination.absolute()),
        }

    def _remove(self, path: str) -> None:
        """Delete the remote screenshot without hiding an earlier failure."""
        earlier_error = sys.exception()
        try:
            self.session.powershell(
                ps_options({"path": path})
                + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
            )
        except (OSError, RuntimeError, TimeoutError):
            if earlier_error is None:
                raise
