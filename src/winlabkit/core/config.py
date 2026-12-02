# winlabkit/core/config.py

"""Define connection profile fields, their validation, and application directories."""

from __future__ import annotations

# Built-in imports
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Local application/library specific imports
from .utils.validation import validate_endpoint, validate_host, validate_vm_name

PATH_FIELDS = frozenset({"identity", "known_hosts", "credentials_file", "ccache"})
SECRET_FIELDS = frozenset({"password", "lm_hash", "nt_hash", "aes_key"})
GUEST_FIELDS = frozenset({"vm", "vm_transport", "hyperv_profile"})
STRING_FIELDS = (
    PATH_FIELDS
    | SECRET_FIELDS
    | GUEST_FIELDS
    | {
        "host",
        "username",
        "domain",
        "transport",
        "password_env",
        "nt_hash_env",
        "aes_key_env",
        "server_name",
        "kdc_host",
    }
)
# Windows mandatory integrity levels, keyed to their label SIDs (S-1-16-<RID>).
INTEGRITY_LEVELS = {"untrusted": 0, "low": 4096, "medium": 8192, "high": 12288, "system": 16384}
BOOL_FIELDS = frozenset({"kerberos", "accept_new", "ask_password"})
NUMBER_FIELDS = frozenset({"port", "timeout", "max_output", "max_bytes"})
CONNECTION_FIELDS = STRING_FIELDS | BOOL_FIELDS | NUMBER_FIELDS


def app_directory(kind: str) -> Path:
    """Return the application directory for config, state, data, or cache.

    An absolute ``XDG_<KIND>_HOME`` value is an explicit choice and wins on
    every platform. Otherwise Windows uses ``%LOCALAPPDATA%`` and other
    systems use the XDG Base Directory defaults. Relative environment values
    are ignored, as the XDG specification requires. No directory is created.

    Args:
        kind: One of ``config``, ``state``, ``data``, or ``cache``.

    Returns:
        The ``winlabkit`` directory beneath the selected base.

    Raises:
        ValueError: ``kind`` is not a supported directory kind.
    """
    defaults = {"config": ".config", "state": ".local/state", "data": ".local/share", "cache": ".cache"}
    if kind not in defaults:
        raise ValueError("Invalid Application Directory Kind")
    selected = os.environ.get(f"XDG_{kind.upper()}_HOME", "")
    local = os.environ.get("LOCALAPPDATA", "")
    if selected and Path(selected).is_absolute():
        base = Path(selected)
    elif os.name == "nt":
        base = Path(local) if local and Path(local).is_absolute() else Path.home() / "AppData/Local"
    else:
        base = Path.home() / defaults[kind]
    return base / "winlabkit"


def validate_profile_name(name: str) -> str:
    """Return a profile name of letters, digits, ``_``, ``.``, and ``-``."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError("Invalid Profile Name")
    return name


def validate_integrity_level(value: str) -> str:
    """Return one of :data:`INTEGRITY_LEVELS` or raise ``ValueError``."""
    if value not in INTEGRITY_LEVELS:
        raise ValueError("Invalid Integrity Level")
    return value


def integrity_from_rid(rid: int) -> str:
    """Map a mandatory label RID, such as 8192 or 8448, to its integrity level name."""
    level = "untrusted"
    for name, threshold in sorted(INTEGRITY_LEVELS.items(), key=lambda item: item[1]):
        if rid >= threshold:
            level = name
    return level


@dataclass(frozen=True, slots=True)
class AccountIdentity:
    """Describe a Windows account as observed through a session.

    Args:
        username: Account name without the domain.
        domain: Domain or computer name that owns the account.
        integrity_level: Mandatory integrity level, a key of :data:`INTEGRITY_LEVELS`.
        groups: Group memberships as ``{"name": ..., "sid": ...}`` objects.
        privileges: Token privileges as ``{"name": ..., "state": ...}`` objects.
    """

    username: str = ""
    domain: str = ""
    integrity_level: str | None = None
    groups: tuple[dict[str, str], ...] = ()
    privileges: tuple[dict[str, str], ...] = ()

    def __post_init__(self) -> None:
        """Validate the integrity level and the shape of groups and privileges."""
        if self.integrity_level is not None:
            validate_integrity_level(self.integrity_level)
        for rows, keys in ((self.groups, {"name", "sid"}), (self.privileges, {"name", "state"})):
            if any(not isinstance(row, dict) or row.keys() != keys for row in rows):
                raise ValueError("Invalid Account Identity")
            if any(not all(isinstance(value, str) for value in row.values()) for row in rows):
                raise ValueError("Invalid Account Identity")


def validate_profile(values: dict[str, Any]) -> None:
    """Validate profile field names, types, endpoint, and output limits.

    Raises:
        ValueError: A field is unknown, mistyped, or out of range.
    """
    if values.keys() - CONNECTION_FIELDS:
        raise ValueError("Unknown Profile Field")
    for key, value in values.items():
        valid = (
            (key in STRING_FIELDS and isinstance(value, str))
            or (key in BOOL_FIELDS and type(value) is bool)
            or (
                key in NUMBER_FIELDS
                and type(value) in (int, float)
                and abs(value) <= 2**63 - 1
                and math.isfinite(value)
            )
        )
        if not valid:
            raise ValueError("Invalid Profile Field Type")
    if "host" in values:
        validate_host(values["host"])
    if values.get("transport", "ssh") not in ("ssh", "winrm", "wmi", "auto"):
        raise ValueError("Invalid Host Transport")
    for key in ("server_name", "kdc_host"):
        if values.get(key):
            validate_host(values[key])
    if "host" in values and "vm" in values:
        raise ValueError("A Profile Targets Either A Host Or A VM")
    if "vm" in values:
        validate_vm_name(values["vm"])
    if values.get("vm_transport", "ssh") not in ("ssh", "direct"):
        raise ValueError("Invalid VM Transport")
    if "hyperv_profile" in values:
        validate_profile_name(values["hyperv_profile"])
    validate_endpoint(values.get("host", "localhost"), values.get("port", 22), values.get("timeout", 60))
    for key in ("max_output", "max_bytes"):
        if key in values and (type(values[key]) is not int or values[key] < 1):
            raise ValueError("Invalid Profile Output Limit")
