# winlabkit/core/sysinternals.py

"""Download the official Sysinternals Suite into the local cache on demand.

The Sysinternals license forbids publishing the tools for others to copy, so
winlabkit never ships them: each user downloads Microsoft's own archive.
https://learn.microsoft.com/sysinternals/license-terms
"""

from __future__ import annotations

# Built-in imports
import shutil
import tempfile
import urllib.request
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

# Local application/library specific imports
from .config import app_directory
from .operations.transfer import extract_archive

# Official downloads from https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite
# The main suite carries x86 and x64 binaries; ARM64 targets need the separate ARM64 suite.
SUITE_URLS = {
    "x64": "https://download.sysinternals.com/files/SysinternalsSuite.zip",
    "arm64": "https://download.sysinternals.com/files/SysinternalsSuite-ARM64.zip",
}
_MAX_ARCHIVE = 1024**3
# Binary name candidates per target architecture, most specific first.
_VARIANTS = {"x64": ("{0}64.exe", "{0}.exe"), "x86": ("{0}.exe",), "arm64": ("{0}64a.exe", "{0}64.exe", "{0}.exe")}


def _suite(architecture: str) -> str:
    """Return which suite serves a target architecture."""
    if architecture not in _VARIANTS:
        raise ValueError("Unsupported Architecture")
    return "arm64" if architecture == "arm64" else "x64"


def suite_directory(architecture: str = "x64") -> Path:
    """Return the cache directory of the suite serving ``architecture``."""
    suite = _suite(architecture)
    return app_directory("cache") / "sysinternals" / ("suite" if suite == "x64" else "suite-arm64")


def tool_binary(tool: str, architecture: str) -> Path | None:
    """Return the cached executable of ``tool`` (such as ``procdump``) for a target architecture."""
    directory = suite_directory(architecture)
    for pattern in _VARIANTS[architecture]:
        candidate = directory / pattern.format(tool)
        if candidate.is_file():
            return candidate
    return None


def fetch_suite(*, architecture: str = "x64", refresh: bool = False, timeout: float = 600) -> dict[str, object]:
    """Download and extract a suite into the cache unless it is already there.

    Args:
        architecture: Target architecture the suite must serve: ``x64``, ``x86``, or ``arm64``.
        refresh: Replace an existing cached copy with a fresh download.
        timeout: Socket timeout in seconds for the download.

    Returns:
        The cache directory, file count, and download time.

    Raises:
        ValueError: The download exceeds 1 GiB or is not a valid archive.
        OSError: The download failed.
    """
    directory = suite_directory(architecture)
    if directory.is_dir() and not refresh:
        return {"path": str(directory), "files": sum(1 for _ in directory.iterdir()), "downloaded": False}
    directory.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    url = SUITE_URLS[_suite(architecture)]
    request = urllib.request.Request(url, headers={"User-Agent": f"winlabkit/{version('winlabkit')}"})
    with tempfile.TemporaryDirectory(prefix="winlabkit-", dir=directory.parent) as scratch:
        archive = Path(scratch) / "SysinternalsSuite.zip"
        with urllib.request.urlopen(request, timeout=timeout) as response, archive.open("xb") as output:
            received = 0
            while chunk := response.read(1024 * 1024):
                received += len(chunk)
                if received > _MAX_ARCHIVE:
                    raise ValueError("Sysinternals Download Exceeds 1 GiB")
                output.write(chunk)
        staged = Path(scratch) / "suite"
        files, _ = extract_archive(archive, staged, 4 * _MAX_ARCHIVE)
        if directory.exists():
            shutil.rmtree(directory)
        staged.rename(directory)
    return {"path": str(directory), "files": files, "downloaded": True, "at": datetime.now(UTC).isoformat()}
