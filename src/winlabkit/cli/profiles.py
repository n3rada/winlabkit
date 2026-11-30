# winlabkit/cli/profiles.py

"""Manage saved profiles in the SQLite store."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.config import CONNECTION_FIELDS, GUEST_FIELDS, SECRET_FIELDS, AccountIdentity
from ..core.operations.windows import WindowsOperations
from ..core.store import ProfileStore, store_path
from .arguments import resolve_credentials
from .targets import open_target

if TYPE_CHECKING:
    import argparse

    from .output import Output

# Indirect secret sources describe how to read a secret at run time; they are never stored
# alongside an encrypted copy of the same secret.
_SOURCE_FIELDS = ("password_env", "nt_hash_env", "aes_key_env", "credentials_file", "ask_password")


def run_profile(args: argparse.Namespace, out: Output) -> int:
    """Show the database path, or list, show, add, or remove one profile."""
    path = store_path(args.store)
    if args.profile_action == "path":
        out.result({"path": str(path)})
        return 0
    if args.profile_action == "add":
        values = _profile_values(args)
        identity = _identity(args)
    with ProfileStore(path) as store:
        if args.profile_action == "list":
            out.result({"profiles": store.names()})
        elif args.profile_action == "show":
            out.result(store.describe(args.name))
        elif args.profile_action == "remove":
            if not store.remove(args.name):
                raise ValueError("Profile Does Not Exist")
            out.result({"removed": args.name})
        else:
            store.save(args.name, values, identity)
            out.result(store.describe(args.name) | {"path": str(path)})
    return 0


def _identity(args: argparse.Namespace) -> AccountIdentity:
    """Detect the account identity over the selected target, or use the declared level."""
    if not args.detect_identity:
        return AccountIdentity(integrity_level=args.integrity_level)
    with open_target(args) as target:
        return WindowsOperations(target.session).identity()


def _profile_values(args: argparse.Namespace) -> dict[str, object]:
    """Collect the host or guest target, connection options, and requested secrets."""
    if bool(args.host) == bool(args.vm):
        raise ValueError("A Profile Needs Exactly One Of --host Or --vm")
    values = {
        key: getattr(args, key) for key in CONNECTION_FIELDS - SECRET_FIELDS if getattr(args, key, None) is not None
    }
    values = {key: value for key, value in values.items() if value is not False or key == "accept_new"}
    if not getattr(args, "timeout_explicit", True):
        # A stored default would pin every later command to it, overriding operation-specific defaults.
        values.pop("timeout", None)
    if not args.vm:
        values = {key: value for key, value in values.items() if key not in GUEST_FIELDS}
    if not args.store_credentials:
        return values
    credentials = resolve_credentials(args, protocol=False)
    values["username"] = credentials.username
    values["domain"] = credentials.domain
    for key in SECRET_FIELDS:
        if secret := getattr(credentials, key):
            values[key] = secret
    for key in _SOURCE_FIELDS:
        values.pop(key, None)
    return values
