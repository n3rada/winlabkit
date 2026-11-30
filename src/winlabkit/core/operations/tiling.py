# winlabkit/core/operations/tiling.py

"""Tile windows on a target for clean side-by-side screenshots."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

LAYOUTS = frozenset({"left-right", "top-bottom"})


class TilingOperations:
    """Arrange windows on the target's screen for demonstration screenshots.

    Useful for privilege-escalation demos where a low-privilege shell and
    a SYSTEM shell are placed side by side before capturing a screenshot.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def tile(
        self,
        windows: tuple[str, str],
        *,
        layout: str = "left-right",
        screen: int | None = None,
    ) -> dict[str, Any]:
        """Tile two windows side by side on the target.

        Each selector matches by window title substring or exact process
        name. The first visible window that matches is used.

        Args:
            windows: Two selectors, one per slot. For ``left-right`` the
                first goes left; for ``top-bottom`` the first goes on top.
            layout: ``left-right`` or ``top-bottom``.
            screen: Zero-based monitor index; ``None`` uses the primary.

        Returns:
            Dict with layout, screen info, and positioned window details.

        Raises:
            ValueError: Unknown layout or wrong number of selectors.
        """
        if layout not in LAYOUTS:
            raise ValueError(f"Layout Must Be One Of {', '.join(sorted(LAYOUTS))}")
        if len(windows) != 2:
            raise ValueError("Tile Requires Exactly Two Window Selectors")
        return self.session.powershell_json(
            ps_options({"windows": list(windows), "layout": layout, "screen": screen}) + packaged_script("tile_windows")
        )
