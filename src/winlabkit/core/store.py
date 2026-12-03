# winlabkit/core/store.py

"""Keep connection profiles, account identities, and protected secrets in SQLite."""

from __future__ import annotations

# Built-in imports
import json
import os
import re
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

# Local application/library specific imports
from .config import (
    PATH_FIELDS,
    SECRET_FIELDS,
    AccountIdentity,
    app_directory,
    validate_profile,
    validate_profile_name,
)
from .utils.secrets import default_box

if TYPE_CHECKING:
    from .utils.secrets import SecretBox

_SCHEMA_VERSION = 1
# Profiles describe accounts and how to reach them; hosts describe machines. Each secret is
# a separately sealed row bound to its owner and field.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    name         TEXT PRIMARY KEY,
    kind         TEXT NOT NULL DEFAULT 'unknown'
                 CHECK (kind IN ('unknown', 'local', 'remote', 'hyperv-vm', 'ec2')),
    address      TEXT,
    vm           TEXT,
    domain       TEXT,
    part_of_domain INTEGER,
    model        TEXT,
    os_caption   TEXT,
    os_version   TEXT,
    os_build     TEXT,
    os_ubr       INTEGER,
    architecture TEXT,
    last_boot    TEXT,
    secure_boot  INTEGER,
    bitlocker    INTEGER,
    defender     TEXT,
    winget       TEXT,
    identity     TEXT,
    collected_at TEXT,
    updated_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_addresses (
    host      TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    address   TEXT NOT NULL,
    interface TEXT,
    prefix    INTEGER,
    family    TEXT CHECK (family IN ('IPv4', 'IPv6')),
    PRIMARY KEY (host, address)
);
CREATE TABLE IF NOT EXISTS host_hotfixes (
    host         TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    id           TEXT NOT NULL,
    installed_on TEXT,
    PRIMARY KEY (host, id)
);
CREATE TABLE IF NOT EXISTS host_drivers (
    host         TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    version      TEXT,
    sha256       TEXT,
    path         TEXT,
    collected_at TEXT NOT NULL,
    PRIMARY KEY (host, name)
);
CREATE TABLE IF NOT EXISTS host_debug (
    host        TEXT PRIMARY KEY REFERENCES hosts(name) ON DELETE CASCADE,
    enabled     INTEGER NOT NULL,
    transport   TEXT CHECK (transport IN ('net', 'serial')),
    debugger_ip TEXT,
    port        INTEGER,
    bus_params  TEXT,
    debug_port  INTEGER,
    baud_rate   INTEGER,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_verifier (
    host       TEXT PRIMARY KEY REFERENCES hosts(name) ON DELETE CASCADE,
    flags      INTEGER,
    standard   INTEGER NOT NULL DEFAULT 0,
    drivers    TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_debug_network (
    host        TEXT PRIMARY KEY REFERENCES hosts(name) ON DELETE CASCADE,
    snapshot    TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_network (
    host        TEXT PRIMARY KEY REFERENCES hosts(name) ON DELETE CASCADE,
    snapshot    TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_tools (
    host       TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    tool       TEXT NOT NULL,
    path       TEXT NOT NULL,
    files      INTEGER,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (host, tool)
);
CREATE TABLE IF NOT EXISTS host_dumps (
    id         INTEGER PRIMARY KEY,
    host       TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    pid        INTEGER,
    process    TEXT,
    type       TEXT NOT NULL,
    bytes      INTEGER NOT NULL,
    sha256     TEXT NOT NULL,
    local_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_shares (
    host         TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    path         TEXT NOT NULL,
    share_access TEXT NOT NULL DEFAULT '[]',
    ntfs_access  TEXT NOT NULL DEFAULT '[]',
    created_at   TEXT NOT NULL,
    PRIMARY KEY (host, name)
);
CREATE TABLE IF NOT EXISTS host_captures (
    id         INTEGER PRIMARY KEY,
    host       TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    tool       TEXT NOT NULL,
    bytes      INTEGER NOT NULL,
    sha256     TEXT NOT NULL,
    local_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_crashes (
    host        TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    occurred_at TEXT NOT NULL,
    source      TEXT NOT NULL,
    bugcheck    TEXT,
    parameters  TEXT NOT NULL DEFAULT '[]',
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (host, occurred_at, source)
);
CREATE TABLE IF NOT EXISTS host_activations (
    host         TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    method       TEXT NOT NULL,
    exit_code    INTEGER NOT NULL,
    activated_at TEXT NOT NULL,
    PRIMARY KEY (host, activated_at)
);
CREATE TABLE IF NOT EXISTS host_secrets (
    host   TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
    field  TEXT NOT NULL CHECK (field IN ('kdnet_key')),
    scheme TEXT NOT NULL,
    value  BLOB NOT NULL,
    PRIMARY KEY (host, field)
);
CREATE TABLE IF NOT EXISTS profiles (
    name            TEXT PRIMARY KEY,
    username        TEXT NOT NULL DEFAULT '',
    domain          TEXT NOT NULL DEFAULT '',
    integrity_level TEXT CHECK (integrity_level IN ('untrusted', 'low', 'medium', 'high', 'system')),
    groups          TEXT NOT NULL DEFAULT '[]',
    privileges      TEXT NOT NULL DEFAULT '[]',
    settings        TEXT NOT NULL,
    host            TEXT REFERENCES hosts(name) ON DELETE SET NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
    profile TEXT NOT NULL REFERENCES profiles(name) ON DELETE CASCADE,
    field   TEXT NOT NULL CHECK (field IN ('password', 'lm_hash', 'nt_hash', 'aes_key')),
    scheme  TEXT NOT NULL,
    value   BLOB NOT NULL,
    PRIMARY KEY (profile, field)
);
"""
_IDENTITY_COLUMNS = ("username", "domain")
HOST_KINDS = ("unknown", "local", "remote", "hyperv-vm", "ec2")


def store_path(path: Path | None = None) -> Path:
    """Return an explicit database path or ``<XDG data>/winlabkit/winlabkit.db``."""
    return path.expanduser().absolute() if path is not None else app_directory("data") / "winlabkit.db"


def _context(profile: str, field: str) -> bytes:
    return f"winlabkit\0{profile}\0{field}".encode()


def _host_context(host: str, field: str) -> bytes:
    return f"winlabkit\0host:{host}\0{field}".encode()


def validate_host_name(value: str) -> str:
    """Return an uppercase Windows computer name (NetBIOS characters, at most 63)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", value):
        raise ValueError("Invalid Host Name")
    return value.upper()


class ProfileStore:
    """Own one SQLite connection to the profile database.

    Each profile row holds the account's username, domain, integrity level,
    groups, and privileges as columns, and the other connection fields as
    validated JSON. Each password, hash, or key is sealed separately by a
    :class:`~winlabkit.core.utils.secrets.SecretBox` bound to its profile and
    field. The database is created owner-only and, on POSIX systems, refused
    when other users can access it. Use as a context manager; the connection
    closes on exit.

    Args:
        path: Database file; created with its directory when missing.
        box: Secret protection. Defaults to DPAPI on Windows and AES-GCM with
            a key file beside the database elsewhere.
    """

    def __init__(self, path: Path, box: SecretBox | None = None) -> None:
        self.path = path
        self._box = box
        self._connection: sqlite3.Connection | None = None

    def __enter__(self) -> Self:
        """Create or open the database and apply the schema."""
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            info = os.stat(self.path, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Invalid Profile Database") from None
            if os.name != "nt" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
                raise ValueError("Profile Database Must Be Owner-Only") from None
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > _SCHEMA_VERSION:
                raise ValueError("Profile Database Is From A Newer winlabkit")
            with connection:
                connection.executescript(_SCHEMA)
                connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        except BaseException:
            connection.close()
            raise
        self._connection = connection
        return self

    def __exit__(self, *_: object) -> None:
        """Close the database connection."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def _db(self) -> sqlite3.Connection:
        if self._connection is None:
            raise RuntimeError("Profile Store Is Not Open")
        return self._connection

    def _secret_box(self) -> SecretBox:
        if self._box is None:
            self._box = default_box(self.path.parent)
        return self._box

    def names(self) -> list[str]:
        """Return every profile name in sorted order."""
        return [row[0] for row in self._db().execute("SELECT name FROM profiles ORDER BY name")]

    def matching_profiles(self, host: str, *, username: str | None = None, domain: str | None = None) -> list[str]:
        """Find profiles for an exact endpoint without decrypting credentials.

        Args:
            host: Explicit target string; aliases and DNS are not resolved.
            username: Optional exact account-name filter.
            domain: Optional exact domain filter.

        Returns:
            Matching profile names in sorted order. The caller must resolve
            ambiguity before loading any profile's secrets.
        """
        rows = self._db().execute("SELECT name, username, domain, settings FROM profiles ORDER BY name")
        return [
            name
            for name, account, realm, settings in rows
            if json.loads(settings).get("host") == host
            and (username is None or account == username)
            and (domain is None or realm == domain)
        ]

    def describe(self, name: str) -> dict[str, Any]:
        """Return identity columns, settings, and stored secret names, never their values."""
        row = self._row(name)
        fields = self._db().execute("SELECT field FROM secrets WHERE profile = ? ORDER BY field", (name,))
        return {
            "name": name,
            "username": row["username"],
            "domain": row["domain"],
            "integrityLevel": row["integrity_level"],
            "groups": json.loads(row["groups"]),
            "privileges": json.loads(row["privileges"]),
            "settings": json.loads(row["settings"]),
            "host": row["host"],
            "secrets": [field for (field,) in fields],
        }

    def load(self, name: str) -> dict[str, Any]:
        """Return connection fields with decrypted secrets and ``Path`` path fields.

        Raises:
            ValueError: The profile is missing or a secret cannot be opened by
                this account or key.
        """
        row = self._row(name)
        values = json.loads(row["settings"])
        values.update({key: row[key] for key in _IDENTITY_COLUMNS if row[key]})
        validate_profile(values)
        box = None
        rows = self._db().execute("SELECT field, scheme, value FROM secrets WHERE profile = ?", (name,))
        for field, scheme, sealed in rows:
            box = box or self._secret_box()
            if scheme != box.scheme:
                raise ValueError("Stored Secret Uses A Scheme Unavailable On This System")
            values[field] = box.open(sealed, _context(name, field)).decode("utf-8")
        for key in PATH_FIELDS & values.keys():
            values[key] = Path(values[key])
        return values

    def save(self, name: str, values: dict[str, Any], identity: AccountIdentity | None = None) -> None:
        """Create or replace one profile, its identity, and its secrets atomically.

        Relative paths become absolute. Secrets present in ``values`` are sealed;
        secrets absent from ``values`` are removed from the profile.

        Args:
            name: Profile name to create or replace.
            values: Connection fields, including any secrets to store.
            identity: Observed or declared account identity. Its username and
                domain fill in values the connection fields leave empty.

        Raises:
            ValueError: The name or a field is invalid.
        """
        validate_profile_name(name)
        identity = identity or AccountIdentity()
        normalized = {
            key: str(Path(value).expanduser().absolute()) if key in PATH_FIELDS else value
            for key, value in values.items()
        }
        validate_profile(normalized)
        username = normalized.pop("username", "") or identity.username
        domain = normalized.pop("domain", "") or identity.domain
        secrets = {key: normalized.pop(key) for key in SECRET_FIELDS & normalized.keys()}
        box = self._secret_box() if secrets else None
        now = datetime.now(UTC).isoformat()
        with self._db() as connection:
            connection.execute(
                "INSERT INTO profiles (name, username, domain, integrity_level, groups, privileges, settings, "
                "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
                "username = excluded.username, domain = excluded.domain, "
                "integrity_level = excluded.integrity_level, groups = excluded.groups, "
                "privileges = excluded.privileges, settings = excluded.settings, updated_at = excluded.updated_at",
                (
                    name,
                    username,
                    domain,
                    identity.integrity_level,
                    json.dumps(list(identity.groups), ensure_ascii=True),
                    json.dumps(list(identity.privileges), ensure_ascii=True),
                    json.dumps(normalized, ensure_ascii=True, sort_keys=True),
                    now,
                    now,
                ),
            )
            connection.execute("DELETE FROM secrets WHERE profile = ?", (name,))
            for field, value in secrets.items():
                if box is None:
                    raise RuntimeError("Secret Protection Is Unavailable")
                sealed = box.seal(value.encode("utf-8"), _context(name, field))
                connection.execute(
                    "INSERT INTO secrets (profile, field, scheme, value) VALUES (?, ?, ?, ?)",
                    (name, field, box.scheme, sealed),
                )

    def remove(self, name: str) -> bool:
        """Delete one profile and its secrets; return whether it existed."""
        validate_profile_name(name)
        with self._db() as connection:
            return connection.execute("DELETE FROM profiles WHERE name = ?", (name,)).rowcount > 0

    def link_profile(self, profile: str, host: str) -> None:
        """Associate a saved profile with the host it reaches."""
        validate_profile_name(profile)
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            if not connection.execute("UPDATE profiles SET host = ? WHERE name = ?", (host, profile)).rowcount:
                raise ValueError("Profile Does Not Exist")

    def profile_host(self, profile: str) -> str | None:
        """Return the host linked to a profile, or None."""
        validate_profile_name(profile)
        row = self._db().execute("SELECT host FROM profiles WHERE name = ?", (profile,)).fetchone()
        if row is None:
            raise ValueError("Profile Does Not Exist")
        return row[0]

    def record_inventory(
        self, inventory: dict[str, Any], *, kind: str = "unknown", address: str | None = None, vm: str | None = None
    ) -> str:
        """Upsert a host from ``scripts/host_inventory.ps1`` output and return its name.

        Network snapshots, addresses, and hotfixes are replaced; drivers are upserted by name, so
        earlier driver versions for other names are kept.
        """
        if kind not in HOST_KINDS:
            raise ValueError("Invalid Host Kind")
        host = validate_host_name(str(inventory.get("computerName") or ""))
        now = datetime.now(UTC).isoformat()

        def flag(value: Any) -> int | None:
            return None if value is None else int(bool(value))

        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "UPDATE hosts SET kind = ?, address = COALESCE(?, address), vm = COALESCE(?, vm), domain = ?, "
                "part_of_domain = ?, model = ?, os_caption = ?, os_version = ?, os_build = ?, os_ubr = ?, "
                "architecture = ?, last_boot = ?, secure_boot = ?, bitlocker = ?, defender = ?, winget = ?, "
                "collected_at = ?, updated_at = ? WHERE name = ?",
                (
                    kind,
                    address,
                    vm,
                    inventory.get("domain"),
                    flag(inventory.get("partOfDomain")),
                    inventory.get("model"),
                    inventory.get("osCaption"),
                    inventory.get("osVersion"),
                    inventory.get("osBuild"),
                    inventory.get("ubr"),
                    inventory.get("architecture"),
                    inventory.get("lastBoot"),
                    flag(inventory.get("secureBoot")),
                    flag(inventory.get("bitLocker")),
                    json.dumps(inventory.get("defender"), ensure_ascii=True),
                    json.dumps(inventory.get("winget"), ensure_ascii=True),
                    now,
                    now,
                    host,
                ),
            )
            connection.execute("DELETE FROM host_addresses WHERE host = ?", (host,))
            if inventory.get("network") is not None:
                connection.execute(
                    "INSERT OR REPLACE INTO host_network (host, snapshot, updated_at) VALUES (?, ?, ?)",
                    (host, json.dumps(inventory["network"], ensure_ascii=True), now),
                )
            connection.executemany(
                "INSERT OR REPLACE INTO host_addresses (host, address, interface, prefix, family) VALUES (?, ?, ?, ?, ?)",
                [
                    (host, row.get("address"), row.get("interface"), row.get("prefix"), row.get("family"))
                    for row in inventory.get("addresses") or ()
                    if row.get("address")
                ],
            )
            connection.execute("DELETE FROM host_hotfixes WHERE host = ?", (host,))
            connection.executemany(
                "INSERT OR REPLACE INTO host_hotfixes (host, id, installed_on) VALUES (?, ?, ?)",
                [
                    (host, row.get("id"), row.get("installedOn"))
                    for row in inventory.get("hotfixes") or ()
                    if row.get("id")
                ],
            )
            connection.executemany(
                "INSERT OR REPLACE INTO host_drivers (host, name, version, sha256, path, collected_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (host, row.get("name"), row.get("version"), row.get("sha256"), row.get("path"), now)
                    for row in inventory.get("drivers") or ()
                    if row.get("name")
                ],
            )
        return host

    def record_debug(self, host: str, settings: dict[str, Any], key: str | None = None) -> None:
        """Store the kernel debug state reported by the target, sealing a KDNET key.

        Args:
            host: Target computer name.
            settings: ``enabled`` plus the ``transport`` values that were applied.
            key: KDNET key returned when debugging was enabled; replaces any stored key.
        """
        host = validate_host_name(host)
        now = datetime.now(UTC).isoformat()
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT INTO host_debug (host, enabled, transport, debugger_ip, port, bus_params, debug_port, "
                "baud_rate, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(host) DO UPDATE SET "
                "enabled = excluded.enabled, transport = COALESCE(excluded.transport, host_debug.transport), "
                "debugger_ip = COALESCE(excluded.debugger_ip, host_debug.debugger_ip), "
                "port = COALESCE(excluded.port, host_debug.port), "
                "bus_params = COALESCE(excluded.bus_params, host_debug.bus_params), "
                "debug_port = COALESCE(excluded.debug_port, host_debug.debug_port), "
                "baud_rate = COALESCE(excluded.baud_rate, host_debug.baud_rate), updated_at = excluded.updated_at",
                (
                    host,
                    int(bool(settings.get("enabled"))),
                    settings.get("transport"),
                    settings.get("debuggerIp"),
                    settings.get("port"),
                    settings.get("busParams") or None,
                    settings.get("debugPort"),
                    settings.get("baudRate"),
                    now,
                ),
            )
            if key:
                box = self._secret_box()
                connection.execute(
                    "INSERT OR REPLACE INTO host_secrets (host, field, scheme, value) VALUES (?, 'kdnet_key', ?, ?)",
                    (host, box.scheme, box.seal(key.encode("utf-8"), _host_context(host, "kdnet_key"))),
                )
            if settings.get("network") is not None:
                connection.execute(
                    "INSERT OR REPLACE INTO host_debug_network (host, snapshot, updated_at) VALUES (?, ?, ?)",
                    (host, json.dumps(settings["network"]), now),
                )

    def record_verifier(self, host: str, *, flags: int | None, drivers: tuple[str, ...], standard: bool) -> None:
        """Store the Driver Verifier configuration applied to the target."""
        host = validate_host_name(host)
        now = datetime.now(UTC).isoformat()
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT OR REPLACE INTO host_verifier (host, flags, standard, drivers, updated_at) VALUES (?, ?, ?, ?, ?)",
                (host, flags, int(standard), json.dumps(sorted(name.lower() for name in drivers)), now),
            )

    def record_identity(self, host: str, identity: str) -> None:
        """Store the SSH identity file path for a host."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "UPDATE hosts SET identity = ?, updated_at = ? WHERE name = ?",
                (identity, datetime.now(UTC).isoformat(), host),
            )

    def host_identity(self, host: str) -> str | None:
        """Return the stored SSH identity file path for a host, or None."""
        row = self._db().execute("SELECT identity FROM hosts WHERE name = ?", (validate_host_name(host),)).fetchone()
        return row[0] if row else None

    def identity_by_address(self, address: str) -> str | None:
        """Return the stored SSH identity for a host matched by address."""
        row = (
            self._db()
            .execute("SELECT identity FROM hosts WHERE address = ? AND identity IS NOT NULL", (address,))
            .fetchone()
        )
        return row[0] if row else None

    def record_tool(self, host: str, tool: str, path: str, files: int) -> None:
        """Remember where a tool set, such as ``sysinternals``, was installed on a host."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT OR REPLACE INTO host_tools (host, tool, path, files, updated_at) VALUES (?, ?, ?, ?, ?)",
                (host, tool, path, files, datetime.now(UTC).isoformat()),
            )

    def tool_path(self, host: str, tool: str) -> str | None:
        """Return the recorded installation path of a tool set on a host, or None."""
        row = (
            self._db()
            .execute("SELECT path FROM host_tools WHERE host = ? AND tool = ?", (validate_host_name(host), tool))
            .fetchone()
        )
        return row[0] if row else None

    def record_dump(self, host: str, dump: dict[str, Any]) -> None:
        """Remember a retrieved process dump by its process, type, size, hash, and local path."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT INTO host_dumps (host, pid, process, type, bytes, sha256, local_path, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    host,
                    dump.get("pid"),
                    dump.get("process"),
                    dump["type"],
                    dump["bytes"],
                    dump["sha256"],
                    dump["path"],
                    datetime.now(UTC).isoformat(),
                ),
            )

    def record_share(self, host: str, share: dict[str, Any]) -> None:
        """Remember a share and the permissions it was created with."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT OR REPLACE INTO host_shares (host, name, path, share_access, ntfs_access, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    host,
                    share["name"],
                    share["path"],
                    json.dumps(share.get("shareAccess") or [], ensure_ascii=True),
                    json.dumps(share.get("ntfsAccess") or [], ensure_ascii=True),
                    datetime.now(UTC).isoformat(),
                ),
            )

    def forget_share(self, host: str, name: str) -> None:
        """Remove a share record after the share was removed."""
        with self._db() as connection:
            connection.execute("DELETE FROM host_shares WHERE host = ? AND name = ?", (validate_host_name(host), name))

    def record_capture(self, host: str, tool: str, capture: dict[str, Any]) -> None:
        """Remember a retrieved trace, such as a Process Monitor capture."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT INTO host_captures (host, tool, bytes, sha256, local_path, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (host, tool, capture["bytes"], capture["sha256"], capture["path"], datetime.now(UTC).isoformat()),
            )

    def record_crashes(self, host: str, events: list[dict[str, Any]]) -> int:
        """Remember crash events once each; returns how many were new."""
        host = validate_host_name(host)
        now = datetime.now(UTC).isoformat()
        with self._db() as connection:
            self._ensure_host(connection, host)
            before = connection.total_changes
            connection.executemany(
                "INSERT OR IGNORE INTO host_crashes (host, occurred_at, source, bugcheck, parameters, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        host,
                        event["time"],
                        event["source"],
                        event.get("bugcheck"),
                        json.dumps(event.get("parameters") or [], ensure_ascii=True),
                        now,
                    )
                    for event in events
                    if event.get("time") and event.get("source")
                ],
            )
            return connection.total_changes - before

    def record_activation(self, host: str, method: str, exit_code: int) -> None:
        """Remember an activation run on the target."""
        host = validate_host_name(host)
        with self._db() as connection:
            self._ensure_host(connection, host)
            connection.execute(
                "INSERT INTO host_activations (host, method, exit_code, activated_at) VALUES (?, ?, ?, ?)",
                (host, method, exit_code, datetime.now(UTC).isoformat()),
            )

    def host_for_vm(self, vm: str) -> str | None:
        """Return the recorded host whose Hyper-V VM name is ``vm``, or None."""
        row = self._db().execute("SELECT name FROM hosts WHERE vm = ? ORDER BY updated_at DESC", (vm,)).fetchone()
        return row[0] if row else None

    def host_names(self) -> list[str]:
        """Return every host name in sorted order."""
        return [row[0] for row in self._db().execute("SELECT name FROM hosts ORDER BY name")]

    def describe_host(self, name: str) -> dict[str, Any]:
        """Return everything known about a host, naming stored secrets without their values."""
        name = validate_host_name(name)
        db = self._db()
        db.row_factory = sqlite3.Row
        try:
            host = db.execute("SELECT * FROM hosts WHERE name = ?", (name,)).fetchone()
            if host is None:
                raise ValueError("Host Does Not Exist")
            debug = db.execute("SELECT * FROM host_debug WHERE host = ?", (name,)).fetchone()
            verifier = db.execute("SELECT * FROM host_verifier WHERE host = ?", (name,)).fetchone()

            def without_host(row: sqlite3.Row) -> dict[str, Any]:
                # dict(row) maps column names; iterating a Row would yield values instead.
                values = dict(row)
                values.pop("host", None)
                return values

            def rows(query: str) -> list[dict[str, Any]]:
                return [without_host(row) for row in db.execute(query, (name,))]

            result = dict(host)
            result["defender"] = json.loads(host["defender"]) if host["defender"] else None
            result["winget"] = json.loads(host["winget"]) if host["winget"] else None
            result["addresses"] = rows("SELECT * FROM host_addresses WHERE host = ? ORDER BY family, address")
            network = db.execute("SELECT snapshot, updated_at FROM host_network WHERE host = ?", (name,)).fetchone()
            result["network"] = json.loads(network[0]) if network else None
            result["networkCollectedAt"] = network[1] if network else None
            result["hotfixes"] = rows("SELECT * FROM host_hotfixes WHERE host = ? ORDER BY installed_on, id")
            result["drivers"] = rows("SELECT * FROM host_drivers WHERE host = ? ORDER BY name")
            result["tools"] = rows("SELECT * FROM host_tools WHERE host = ? ORDER BY tool")
            result["dumps"] = rows("SELECT * FROM host_dumps WHERE host = ? ORDER BY created_at")
            result["captures"] = rows("SELECT * FROM host_captures WHERE host = ? ORDER BY created_at")
            result["crashes"] = [
                crash | {"parameters": json.loads(crash["parameters"])}
                for crash in rows("SELECT * FROM host_crashes WHERE host = ? ORDER BY occurred_at")
            ]
            result["shares"] = [
                share
                | {"share_access": json.loads(share["share_access"]), "ntfs_access": json.loads(share["ntfs_access"])}
                for share in rows("SELECT * FROM host_shares WHERE host = ? ORDER BY name")
            ]
            result["debug"] = without_host(debug) if debug else None
            network = db.execute("SELECT snapshot FROM host_debug_network WHERE host = ?", (name,)).fetchone()
            result["debugNetwork"] = json.loads(network[0]) if network else None
            result["verifier"] = (
                {
                    "flags": verifier["flags"],
                    "standard": bool(verifier["standard"]),
                    "drivers": json.loads(verifier["drivers"]),
                    "updatedAt": verifier["updated_at"],
                }
                if verifier
                else None
            )
            result["secrets"] = [row[0] for row in db.execute("SELECT field FROM host_secrets WHERE host = ?", (name,))]
            result["profiles"] = [
                row[0] for row in db.execute("SELECT name FROM profiles WHERE host = ? ORDER BY name", (name,))
            ]
            return result
        finally:
            db.row_factory = None

    def debug_target(self, name: str) -> dict[str, Any]:
        """Return a host's stored debug settings with the decrypted KDNET key, for attaching a debugger.

        Raises:
            ValueError: The host has no recorded kernel debug settings.
        """
        name = validate_host_name(name)
        db = self._db()
        row = db.execute(
            "SELECT enabled, transport, debugger_ip, port, debug_port, baud_rate FROM host_debug WHERE host = ?",
            (name,),
        ).fetchone()
        if row is None:
            raise ValueError("No Kernel Debug Settings Are Recorded For This Host")
        enabled, transport, debugger_ip, port, debug_port, baud_rate = row
        return {
            "host": name,
            "enabled": bool(enabled),
            "transport": transport,
            "debuggerIp": debugger_ip,
            "port": port,
            "debugPort": debug_port,
            "baudRate": baud_rate,
            "key": self.kernel_debug_key(name),
        }

    def kernel_debug_key(self, name: str) -> str | None:
        """Decrypt one selected host's KDNET key, or return None when absent.

        Raises:
            ValueError: The host name is invalid or the stored key cannot be
                opened by this account or encryption provider.
        """
        name = validate_host_name(name)
        secret = (
            self._db()
            .execute("SELECT scheme, value FROM host_secrets WHERE host = ? AND field = 'kdnet_key'", (name,))
            .fetchone()
        )
        if secret is None:
            return None
        box = self._secret_box()
        if secret[0] != box.scheme:
            raise ValueError("Stored Secret Uses A Scheme Unavailable On This System")
        return box.open(secret[1], _host_context(name, "kdnet_key")).decode("utf-8")

    def remove_host(self, name: str) -> bool:
        """Delete a host and all its recorded facts and secrets; linked profiles are kept."""
        name = validate_host_name(name)
        with self._db() as connection:
            return connection.execute("DELETE FROM hosts WHERE name = ?", (name,)).rowcount > 0

    def ensure_host(
        self, name: str, *, kind: str = "unknown", address: str | None = None, vm: str | None = None
    ) -> str:
        """Create a host row when missing and fill in its kind, address, and VM name.

        Collected inventory fields are left untouched.
        """
        if kind not in HOST_KINDS:
            raise ValueError("Invalid Host Kind")
        name = validate_host_name(name)
        with self._db() as connection:
            self._ensure_host(connection, name)
            connection.execute(
                "UPDATE hosts SET kind = CASE WHEN kind = 'unknown' THEN ? ELSE kind END, "
                "address = COALESCE(?, address), vm = COALESCE(?, vm), updated_at = ? WHERE name = ?",
                (kind, address, vm, datetime.now(UTC).isoformat(), name),
            )
        return name

    @staticmethod
    def _ensure_host(connection: sqlite3.Connection, host: str) -> None:
        connection.execute(
            "INSERT OR IGNORE INTO hosts (name, updated_at) VALUES (?, ?)", (host, datetime.now(UTC).isoformat())
        )

    def _row(self, name: str) -> sqlite3.Row:
        validate_profile_name(name)
        cursor = self._db().execute(
            "SELECT username, domain, integrity_level, groups, privileges, settings, host FROM profiles WHERE name = ?",
            (name,),
        )
        cursor.row_factory = sqlite3.Row
        row = cursor.fetchone()
        if row is None:
            raise ValueError("Profile Does Not Exist")
        return row


def load_profile(path: Path, name: str) -> dict[str, Any]:
    """Open the store at ``path``, load one profile with its secrets, and close it."""
    with ProfileStore(path) as store:
        return store.load(name)
