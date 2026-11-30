# winlabkit/core/operations/schtasks.py

"""Enumerate and inspect Windows Task Scheduler tasks over an existing session."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

VALID_STATES = frozenset({"Unknown", "Disabled", "Queued", "Ready", "Running"})


class ScheduledTaskOperations:
    """Read-only view of Windows Task Scheduler entries.

    Useful for spotting persistence mechanisms, privilege-escalation vectors
    (high-privilege tasks running user-writable binaries), and hidden tasks.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def list(
        self,
        *,
        path: str | None = None,
        state: str | None = None,
    ) -> list[dict[str, Any]]:
        r"""List scheduled tasks with security-relevant fields.

        Args:
            path: Task path glob filter (e.g. ``"\\Microsoft\\*"``).
                ``None`` returns all tasks.
            state: Filter to tasks in this state (``Ready``, ``Running``,
                ``Disabled``, ``Queued``, or ``Unknown``).

        Returns:
            One dict per task with path, state, actions, userId, runLevel,
            logonType, author, and hidden flag.
        """
        if state and state not in VALID_STATES:
            raise ValueError(f"State Must Be One Of {', '.join(sorted(VALID_STATES))}")
        result = self.session.powershell_json(
            ps_options({"path": path, "state": state}) + packaged_script("schtask_list")
        )
        return result if isinstance(result, list) else [result]

    def detail(self, task_path: str) -> dict[str, Any]:
        r"""Return full details for one scheduled task.

        Args:
            task_path: Full task path including name, e.g.
                ``"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"``.

        Returns:
            Task metadata, principal, actions, triggers, and runtime info.

        Raises:
            ValueError: The task path is empty or malformed.
        """
        task_path = task_path.strip()
        if not task_path or not task_path.startswith("\\"):
            raise ValueError("Task Path Must Start With A Backslash")
        last_sep = task_path.rfind("\\")
        folder = task_path[: last_sep + 1] if last_sep > 0 else "\\"
        name = task_path[last_sep + 1 :]
        if not name:
            raise ValueError("Task Path Must Include A Task Name After The Last Backslash")
        return self.session.powershell_json(
            ps_options({"taskPath": folder, "taskName": name})
            + packaged_script("schtask_detail")
        )
