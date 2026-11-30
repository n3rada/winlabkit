# winlabkit/core/utils/validation.py

"""Validate explicit endpoints and create owner-only evidence files."""

from __future__ import annotations

# Built-in imports
import hashlib
import ipaddress
import json
import math
import os
import re
from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from pathlib import Path


def validate_host(value: str) -> str:
    """Return one DNS name or IP address without accepting URLs or user information."""
    if not value or len(value) > 253 or any(character.isspace() for character in value):
        raise ValueError("Invalid Host")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        name = value.removesuffix(".")
        if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in name.split(".")):
            raise ValueError("Invalid Host") from None
    return value


def validate_endpoint(host: str, port: int, timeout: float) -> None:
    """Validate a finite network deadline and TCP endpoint."""
    validate_host(host)
    if type(port) is not int or not 1 <= port <= 65535 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Invalid Connection Options")


def validate_vm_name(value: str) -> str:
    """Return a Hyper-V object name made of letters, digits, spaces, and ``._()-``.

    Hyper-V accepts names up to 100 characters. This narrower alphabet keeps
    names safe as process arguments, such as for ``vmconnect.exe``.

    Raises:
        ValueError: The name is empty, too long, padded, or uses other characters.
    """
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9 ._()-]{0,98}[A-Za-z0-9._()-])?", value):
        raise ValueError("Invalid Hyper-V Name")
    return value


def remote_path(value: str) -> str:
    """Validate a literal remote path without changing its target semantics."""
    if not value or any(character in value for character in ("\0", "\r", "\n")):
        raise ValueError("Invalid Remote Path")
    return value


def file_sha256(path: Path) -> str:
    """Return the hexadecimal SHA-256 of a file, reading it in 1 MiB chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def new_private_file(path: Path) -> BinaryIO:
    """Open a new owner-only file without following or replacing an existing entry."""
    descriptor = os.open(path.expanduser(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(descriptor, "wb")


def write_json(path: Path, value: Any) -> None:
    """Write one UTF-8 JSON document into a new owner-only evidence file."""
    with new_private_file(path) as output:
        output.write((json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode("utf-8"))
