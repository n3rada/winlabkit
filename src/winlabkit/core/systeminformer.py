# winlabkit/core/systeminformer.py

"""Download the official portable System Informer release into the local cache on demand.

System Informer is MIT licensed; winlabkit still fetches it from the project's
official GitHub releases instead of shipping binaries, and verifies the archive
against the SHA-256 digest GitHub publishes for the release asset.
https://github.com/winsiderss/systeminformer
"""

from __future__ import annotations

# Built-in imports
import hashlib
import json
import re
import shutil
import tempfile
import urllib.request
from importlib.metadata import version
from pathlib import Path

# Local application/library specific imports
from .config import app_directory
from .operations.transfer import extract_archive

RELEASE_API = "https://api.github.com/repos/winsiderss/systeminformer/releases/latest"
_MAX_ARCHIVE = 256 * 1024**2
# Architecture folders inside the portable archive.
ARCH_FOLDERS = {"x64": "amd64", "arm64": "arm64", "x86": "i386"}


def _request(url: str, timeout: float) -> urllib.request.Request:
    return urllib.request.Request(url, headers={"User-Agent": f"winlabkit/{version('winlabkit')}"})


def cache_root() -> Path:
    """Return ``<XDG cache>/winlabkit/systeminformer``."""
    return app_directory("cache") / "systeminformer"


def cached_release() -> Path | None:
    """Return the newest extracted release directory in the cache, or None."""
    root = cache_root()
    releases = sorted(path for path in root.glob("v*") if path.is_dir()) if root.is_dir() else []
    return releases[-1] if releases else None


def arch_directory(release: Path, architecture: str) -> Path:
    """Return the folder holding ``SystemInformer.exe`` for a target architecture."""
    folder = release / ARCH_FOLDERS.get(architecture, "")
    if architecture not in ARCH_FOLDERS or not (folder / "SystemInformer.exe").is_file():
        raise ValueError("The System Informer Release Has No Build For This Architecture")
    return folder


def fetch_release(*, refresh: bool = False, timeout: float = 300) -> dict[str, object]:
    """Download the latest portable release unless one is cached.

    Raises:
        ValueError: The release has no portable archive, the archive is too
            large, or its SHA-256 does not match the published digest.
        OSError: A download failed.
    """
    existing = cached_release()
    if existing is not None and not refresh:
        return {"path": str(existing), "release": existing.name, "downloaded": False}
    with urllib.request.urlopen(_request(RELEASE_API, timeout), timeout=timeout) as response:
        release = json.loads(response.read(1024 * 1024))
    tag = str(release.get("tag_name") or "")
    if not re.fullmatch(r"v[0-9][0-9.]{0,30}", tag):
        raise ValueError("Unexpected System Informer Release Tag")
    assets = [asset for asset in release.get("assets", []) if str(asset.get("name", "")).endswith("-bin.zip")]
    if len(assets) != 1:
        raise ValueError("The System Informer Release Has No Portable Archive")
    asset = assets[0]
    digest = str(asset.get("digest") or "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("The System Informer Release Asset Has No SHA-256 Digest")
    url = str(asset.get("browser_download_url") or "")
    if not url.startswith(f"https://github.com/winsiderss/systeminformer/releases/download/{tag}/"):
        raise ValueError("Unexpected System Informer Download Location")
    root = cache_root()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="winlabkit-", dir=root) as scratch:
        archive = Path(scratch) / "systeminformer-bin.zip"
        hasher = hashlib.sha256()
        with urllib.request.urlopen(_request(url, timeout), timeout=timeout) as response, archive.open("xb") as output:
            received = 0
            while chunk := response.read(1024 * 1024):
                received += len(chunk)
                if received > _MAX_ARCHIVE:
                    raise ValueError("System Informer Download Exceeds 256 MiB")
                hasher.update(chunk)
                output.write(chunk)
        if f"sha256:{hasher.hexdigest()}" != digest:
            raise ValueError("System Informer Archive Does Not Match Its Published SHA-256")
        staged = Path(scratch) / tag
        files, _ = extract_archive(archive, staged, 4 * _MAX_ARCHIVE)
        destination = root / tag
        if destination.exists():
            shutil.rmtree(destination)
        staged.rename(destination)
    return {"path": str(destination), "release": tag, "files": files, "sha256": digest, "downloaded": True}
