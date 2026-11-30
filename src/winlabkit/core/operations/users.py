# winlabkit/core/operations/users.py

"""Create, list, and remove local user accounts on a Windows target."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession


class UserOperations:
    """Manage local user accounts on the target.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def add(
        self,
        username: str,
        password: str,
        *,
        full_name: str = "",
        description: str = "",
        groups: tuple[str, ...] = (),
        no_expiry: bool = True,
    ) -> dict[str, Any]:
        """Create a local user account and optionally add it to groups.

        Args:
            username: Account name. Must not be empty.
            password: Initial password. Sent through the session, never
                embedded in script text.
            full_name: Display name shown in the user list.
            description: Account description.
            groups: Local groups to add the user to after creation.
            no_expiry: Set the password to never expire.

        Returns:
            Dict with username, sid, enabled, and groups.

        Raises:
            ValueError: The username is empty.
        """
        username = username.strip()
        if not username:
            raise ValueError("Username Must Not Be Empty")
        return self.session.powershell_json(
            ps_options(
                {
                    "username": username,
                    "fullName": full_name,
                    "description": description,
                    "groups": list(groups),
                    "noExpiry": no_expiry,
                }
            )
            + packaged_script("user_add"),
            secret=password,
        )

    def list(self) -> list[dict[str, Any]]:
        """List all local user accounts with their group memberships.

        Returns:
            One dict per user with username, sid, enabled, fullName,
            description, lastLogon, and groups.
        """
        result = self.session.powershell_json(packaged_script("user_list"))
        return result if isinstance(result, list) else [result]

    def remove(self, username: str) -> dict[str, Any]:
        """Remove a local user account.

        Args:
            username: Account name to remove. Must not be empty.

        Returns:
            Dict with username, sid, and removed flag.

        Raises:
            ValueError: The username is empty.
        """
        username = username.strip()
        if not username:
            raise ValueError("Username Must Not Be Empty")
        return self.session.powershell_json(ps_options({"username": username}) + packaged_script("user_remove"))
