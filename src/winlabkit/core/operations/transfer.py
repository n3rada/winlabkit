# winlabkit/core/operations/transfer.py

"""Copy whole folders to and from a target as one bounded ZIP archive."""

from __future__ import annotations

# Built-in imports
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import ps_options
from ..utils.validation import remote_path

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

# System.IO.Compression.ZipFile is available in Windows PowerShell 5.1 and supports ZIP64.
# https://learn.microsoft.com/dotnet/api/system.io.compression.zipfile
_ZIP = "Add-Type -AssemblyName System.IO.Compression.FileSystem;"
_STAGE = "Join-Path ([IO.Path]::GetTempPath()) ('winlabkit-'+[guid]::NewGuid().ToString('N')+'.zip')"


class FolderTransfer:
    """Pull or push a directory tree through any session's file transfer.

    The tree is zipped on the sending side, moved with the session's bounded
    ``get`` or ``put``, and extracted into a destination that must not exist.
    Local extraction rejects entries that would escape the destination, and
    the remote archive is removed in all cases.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def pull(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> dict[str, Any]:
        """Copy a remote directory into a new local directory.

        Args:
            source: Existing directory on the target.
            destination: New local directory.
            max_bytes: Limit for both the archive and its extracted contents.

        Raises:
            FileExistsError: The destination already exists.
            ValueError: A limit is exceeded or an entry would escape the destination.
        """
        destination = destination.expanduser().absolute()
        if destination.exists():
            raise FileExistsError("Folder Destination Already Exists")
        staged = self.session.powershell_json(
            ps_options({"source": remote_path(source)})
            + _ZIP
            + "$s=Get-Item -LiteralPath $q.source -Force -ErrorAction Stop;"
            "if(-not $s.PSIsContainer){throw 'winlabkit: Source Is Not A Directory'};"
            f"$z={_STAGE};"
            "[IO.Compression.ZipFile]::CreateFromDirectory($s.FullName,$z,[IO.Compression.CompressionLevel]::Optimal,$false);"
            "[pscustomobject]@{path=$z;bytes=(Get-Item -LiteralPath $z).Length}|ConvertTo-Json -Compress"
        )
        archive = remote_path(staged["path"])
        try:
            if int(staged.get("bytes", 0)) > max_bytes:
                raise ValueError("Remote Folder Archive Exceeds The Transfer Limit")
            with tempfile.TemporaryDirectory(prefix="winlabkit-") as scratch:
                local = Path(scratch) / "pull.zip"
                self.session.get(archive, local, max_bytes=max_bytes)
                files, size = extract_archive(local, destination, max_bytes)
        finally:
            self._remove(archive)
        return {"source": source, "destination": str(destination), "files": files, "bytes": size}

    def push(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> dict[str, Any]:
        """Copy a local directory into a new directory on the target.

        Symbolic links are refused so no file outside ``source`` is sent.

        Raises:
            ValueError: The source is invalid, contains links, or exceeds the limit.
        """
        source = source.expanduser().absolute()
        target = remote_path(destination)
        if not source.is_dir():
            raise ValueError("Source Is Not A Directory")
        with tempfile.TemporaryDirectory(prefix="winlabkit-") as scratch:
            local = Path(scratch) / "push.zip"
            files, size = _archive(source, local, max_bytes)
            stage = remote_path(
                self.session.powershell_json(f"[pscustomobject]@{{path={_STAGE}}}|ConvertTo-Json -Compress")["path"]
            )
            try:
                self.session.put(local, stage, max_bytes=max_bytes)
                result = self.session.powershell_json(
                    ps_options({"stage": stage, "destination": target})
                    + _ZIP
                    + "if(Test-Path -LiteralPath $q.destination){throw 'winlabkit: Folder Destination Already Exists'};"
                    "[IO.Compression.ZipFile]::ExtractToDirectory($q.stage,$q.destination);"
                    "[pscustomobject]@{path=(Get-Item -LiteralPath $q.destination).FullName}|ConvertTo-Json -Compress"
                )
            finally:
                self._remove(stage)
        return {"source": str(source), "destination": result.get("path", target), "files": files, "bytes": size}

    def _remove(self, path: str) -> None:
        """Remove a remote archive without hiding an earlier failure."""
        earlier_error = sys.exception()
        try:
            self.session.powershell(
                ps_options({"path": path}) + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
            )
        except (OSError, RuntimeError, TimeoutError):
            if earlier_error is None:
                raise


def _archive(source: Path, archive: Path, max_bytes: int) -> tuple[int, int]:
    """Zip a directory tree, refusing links and enforcing the size limit."""
    files = size = 0
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as output:
        for path in sorted(source.rglob("*")):
            if path.is_symlink():
                raise ValueError("Folder Contains A Symbolic Link")
            if path.is_file():
                size += path.stat().st_size
                if size > max_bytes:
                    raise ValueError("Local Folder Exceeds The Transfer Limit")
                output.write(path, path.relative_to(source).as_posix())
                files += 1
    if archive.stat().st_size > max_bytes:
        raise ValueError("Local Folder Archive Exceeds The Transfer Limit")
    return files, size


def extract_archive(archive: Path, destination: Path, max_bytes: int) -> tuple[int, int]:
    """Extract into a new directory, rejecting escaping names and oversized contents."""
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if sum(member.file_size for member in members) > max_bytes:
            raise ValueError("Folder Contents Exceed The Transfer Limit")
        for member in members:
            name = PurePosixPath(member.filename.replace("\\", "/"))
            if name.is_absolute() or ".." in name.parts or ":" in member.filename:
                raise ValueError("Folder Archive Entry Escapes The Destination")
        destination.mkdir(parents=True, exist_ok=False, mode=0o700)
        root = destination.resolve()
        files = size = 0
        for member in members:
            target = (destination / member.filename.replace("\\", "/")).resolve()
            if not target.is_relative_to(root):
                raise ValueError("Folder Archive Entry Escapes The Destination")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(member) as reader, target.open("xb") as writer:
                while chunk := reader.read(65536):
                    writer.write(chunk)
            files += 1
            size += member.file_size
    return files, size
