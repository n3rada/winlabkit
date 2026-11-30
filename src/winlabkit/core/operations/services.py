# winlabkit/core/operations/services.py

"""List, inspect, and control Windows services on a target."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

VALID_ACTIONS = frozenset({"start", "stop", "restart"})
VALID_STATUSES = frozenset({"Running", "Stopped", "Paused", "StartPending", "StopPending"})


class ServiceOperations:
    """List, inspect, and control Windows services on the target.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def list(self, *, filter_text: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        """List services, optionally filtered by name substring or status.

        Args:
            filter_text: Case-insensitive substring matched against the
                service name and display name.
            status: Filter to services in this status (``Running``,
                ``Stopped``, ``Paused``, etc.).

        Returns:
            One dict per service with name, displayName, status, and
            startType.
        """
        if status and status not in VALID_STATUSES:
            raise ValueError(f"Status Must Be One Of {', '.join(sorted(VALID_STATUSES))}")
        result = self.session.powershell_json(
            ps_options({"filter": filter_text, "status": status}) + packaged_script("service_list")
        )
        return result if isinstance(result, list) else [result]

    def info(self, name: str) -> dict[str, Any]:
        """Return detailed information about one service.

        Args:
            name: Service name (not display name). Must not be empty.

        Returns:
            Dict with name, displayName, status, startType, binaryPath,
            serviceAccount, pid, dependencies, and description.

        Raises:
            ValueError: The service name is empty.
        """
        name = name.strip()
        if not name:
            raise ValueError("Service Name Must Not Be Empty")
        return self.session.powershell_json(ps_options({"name": name}) + packaged_script("service_info"))

    def control(self, name: str, action: str) -> dict[str, Any]:
        """Start, stop, or restart a service.

        Args:
            name: Service name. Must not be empty.
            action: ``start``, ``stop``, or ``restart``.

        Returns:
            Dict with name, status after the action, and action taken.

        Raises:
            ValueError: The name is empty or the action is unknown.
        """
        name = name.strip()
        if not name:
            raise ValueError("Service Name Must Not Be Empty")
        if action not in VALID_ACTIONS:
            raise ValueError(f"Action Must Be One Of {', '.join(sorted(VALID_ACTIONS))}")
        return self.session.powershell_json(
            ps_options({"name": name, "action": action}) + packaged_script("service_control")
        )
