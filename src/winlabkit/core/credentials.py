# winlabkit/core/credentials.py

"""Hold explicit protocol credentials without displaying their secret material."""

from __future__ import annotations

# Built-in imports
import json
import os
import re
import stat
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

# Local application/library specific imports
from .utils.validation import validate_host

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class Credentials:
    """Describe explicitly selected NTLM or Kerberos authentication material."""

    username: str
    domain: str = ""
    password: str = field(default="", repr=False)
    lm_hash: str = field(default="", repr=False)
    nt_hash: str = field(default="", repr=False)
    aes_key: str = field(default="", repr=False)
    kerberos: bool = False
    kdc_host: str | None = None
    ccache: str | None = None

    def __post_init__(self) -> None:
        """Reject malformed identities and cryptographic inputs before connecting."""
        if not self.username or any(character in self.username + self.domain for character in ("\0", "\r", "\n")):
            raise ValueError("Invalid Credentials Identity")
        for value in (self.lm_hash, self.nt_hash):
            if value and not re.fullmatch(r"[0-9a-fA-F]{32}", value):
                raise ValueError("Invalid Credential Hash")
        if self.aes_key and not re.fullmatch(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{64})", self.aes_key):
            raise ValueError("Invalid Kerberos AES Key")
        if self.kerberos and not self.kdc_host:
            raise ValueError("Kerberos Requires An Explicit KDC Host")
        if self.kdc_host:
            validate_host(self.kdc_host)


def secret_environment(name: str | None) -> str | None:
    """Read an explicitly named environment variable without exposing its value."""
    if name is None:
        return None
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or name not in os.environ:
        raise ValueError("Credential Environment Variable Is Unavailable")
    return os.environ[name]


def credential_document(path: Path | None) -> dict[str, str]:
    """Read a small, owner-only JSON credential document selected by the caller."""
    if path is None:
        return {}
    with path.expanduser().open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError("Invalid Credential File")
        if os.name != "nt" and info.st_mode & 0o077:
            raise ValueError("Credential File Must Be Owner-Only")
        value = json.loads(source.read(65537))
    fields = {"username", "domain", "password", "lm_hash", "nt_hash", "aes_key"}
    if (
        not isinstance(value, dict)
        or value.keys() - fields
        or not all(isinstance(item, str) for item in value.values())
    ):
        raise ValueError("Invalid Credential File")
    return value
