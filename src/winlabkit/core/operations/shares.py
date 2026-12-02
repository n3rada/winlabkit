# winlabkit/core/operations/shares.py

"""Create, list, and remove SMB shares with explicit share and NTFS permissions."""

from __future__ import annotations

# Built-in imports
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options
from ..utils.validation import remote_path

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

NTFS_RIGHTS = ("read", "modify", "full")
_SHARE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}")
# Local, BUILTIN, NT AUTHORITY, or DOMAIN\user names; no wildcards or separators.
_ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._$-]{0,63}(?:\\[A-Za-z0-9][A-Za-z0-9 ._$-]{0,103})?")


def _account(value: str) -> str:
    if not _ACCOUNT.fullmatch(value):
        raise ValueError("Invalid Account Name")
    return value


@dataclass(frozen=True, slots=True)
class ShareSpec:
    """Describe one share and the permissions to grant.

    Args:
        name: Share name, such as ``test``.
        path: Folder on the target.
        full: Accounts with Full share access.
        change: Accounts with Change share access.
        read: Accounts with Read share access.
        ntfs: ``(account, right)`` folder grants, right in :data:`NTFS_RIGHTS`,
            inherited by subfolders and files.
        create_path: Create the folder when it does not exist.
        description: Optional share description.
    """

    name: str
    path: str
    full: tuple[str, ...] = ()
    change: tuple[str, ...] = ()
    read: tuple[str, ...] = ()
    ntfs: tuple[tuple[str, str], ...] = ()
    create_path: bool = True
    description: str = ""

    def options(self) -> dict[str, Any]:
        """Validate and serialize the request for the target script."""
        if not _SHARE.fullmatch(self.name) or self.name.endswith("$"):
            raise ValueError("Invalid Share Name")
        remote_path(self.path)
        if not (self.full or self.change or self.read):
            raise ValueError("Grant At Least One Account Share Access")
        for account, right in self.ntfs:
            _account(account)
            if right not in NTFS_RIGHTS:
                raise ValueError("NTFS Rights Must Be read, modify, Or full")
        if len(self.description) > 256 or any(ord(character) < 32 for character in self.description):
            raise ValueError("Invalid Share Description")
        return {
            "name": self.name,
            "path": self.path,
            "full": [_account(account) for account in self.full],
            "change": [_account(account) for account in self.change],
            "read": [_account(account) for account in self.read],
            "ntfs": [{"account": account, "right": right} for account, right in self.ntfs],
            "createPath": self.create_path,
            "description": self.description,
        }


class ShareOperations:
    """Manage SMB shares on the session's target; requires an elevated account.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def create(self, spec: ShareSpec) -> dict[str, Any]:
        """Create the share, grant NTFS rights, and return the resulting permissions."""
        return self.session.powershell_json(ps_options(spec.options()) + packaged_script("share_create"))

    def list(self) -> list[dict[str, Any]]:
        """List non-administrative shares with their share permissions."""
        rows = self.session.powershell_json(
            "$rows=@(Get-SmbShare|Where-Object{-not $_.Special}|ForEach-Object{$s=$_;"
            "[pscustomobject]@{name=$s.Name;path=$s.Path;description=$s.Description;"
            "access=@(Get-SmbShareAccess -Name $s.Name|ForEach-Object{"
            "[pscustomobject]@{account=$_.AccountName;type=$_.AccessControlType.ToString();"
            "right=$_.AccessRight.ToString()}})}});ConvertTo-Json -InputObject $rows -Depth 4 -Compress"
        )
        return rows if isinstance(rows, list) else []

    def remove(self, name: str) -> dict[str, Any]:
        """Stop sharing a folder; the folder and its contents are kept."""
        if not _SHARE.fullmatch(name):
            raise ValueError("Invalid Share Name")
        return self.session.powershell_json(
            ps_options({"name": name})
            + "if(-not(Get-SmbShare -Name $q.name -ErrorAction SilentlyContinue)){throw 'operation: Share Not Found'};"
            "Remove-SmbShare -Name $q.name -Force -ErrorAction Stop;"
            "[pscustomobject]@{computerName=$env:COMPUTERNAME;removed=$q.name}|ConvertTo-Json -Compress"
        )
