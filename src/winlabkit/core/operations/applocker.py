# winlabkit/core/operations/applocker.py

"""Query effective AppLocker policy and enforcement on a Windows target."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession


class AppLockerOperations:
    """Read-only view of AppLocker policy on the target.

    Reports the Application Identity service status, per-collection
    enforcement mode, and every effective rule with its conditions.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def policy(self) -> dict[str, Any]:
        """Return the effective AppLocker policy.

        Returns:
            Dict with service (status, startType), enforcement (per
            collection), rules (list of rule dicts), and optionally
            an error key when the AppLocker module is unavailable.
        """
        return self.session.powershell_json(packaged_script("applocker_policy"))
