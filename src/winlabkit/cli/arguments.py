# winlabkit/cli/arguments.py

"""Merge one explicitly selected profile with CLI overrides and credential sources."""

from __future__ import annotations

# Built-in imports
import argparse
import getpass
import sys
from pathlib import Path

# Local application/library specific imports
from ..core.config import SECRET_FIELDS
from ..core.credentials import Credentials, credential_document, secret_environment
from ..core.store import load_profile, store_path
from .parser import build_parser

# Flags that name a credential source. Any explicit one disables every stored secret.
SOURCE_FLAGS = frozenset(
    {
        "--ask-password",
        "--password-env",
        "--nt-hash-env",
        "--credentials-file",
        "--identity",
    }
)


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    """Apply one explicitly selected profile before parsing CLI overrides.

    Args:
        argv: Arguments without the program name, or None for ``sys.argv``.

    Returns:
        Parsed arguments with ``profile_credentials`` holding only the stored
        secrets that remain selected.

    Raises:
        ValueError: The profile is invalid, its host would be overridden, or
            its identity would change without explicit credentials.
        OSError: The profile database cannot be opened.
    """
    bootstrap = argparse.ArgumentParser(add_help=False)
    bootstrap.add_argument("--store", type=Path)
    bootstrap.add_argument("--profile")
    selected, _ = bootstrap.parse_known_args(argv)
    root = build_parser()
    stored = load_profile(store_path(selected.store), selected.profile) if selected.profile else {}
    root.set_defaults(**{key: value for key, value in stored.items() if key not in SECRET_FIELDS})
    arguments = root.parse_args(argv)
    if stored.get("host") and arguments.host != stored["host"]:
        raise ValueError("Profile Host Cannot Be Overridden; Select The Matching Profile")
    raw = sys.argv[1:] if argv is None else argv
    explicit = {value.split("=", 1)[0] for value in raw} & SOURCE_FLAGS
    if explicit:
        for flag in SOURCE_FLAGS - explicit:
            setattr(arguments, flag[2:].replace("-", "_"), False if flag == "--ask-password" else None)
    elif any(key in stored and getattr(arguments, key) != stored[key] for key in ("username", "domain")):
        raise ValueError("Profile Identity Override Requires Explicit Credentials")
    arguments.profile_credentials = {} if explicit else {key: stored[key] for key in SECRET_FIELDS & stored.keys()}
    return arguments


def resolve_credentials(args: argparse.Namespace, *, protocol: bool) -> Credentials:
    """Resolve only explicitly selected credential sources.

    Args:
        args: Parsed arguments from :func:`parse_arguments`.
        protocol: Require a password, hash, or Kerberos source (SMB and LDAP).

    Returns:
        Immutable credentials whose secrets are hidden from ``repr``.

    Raises:
        ValueError: A required credential is missing or malformed.
    """
    values = dict(getattr(args, "profile_credentials", {}))
    if args.credentials_file:
        values = credential_document(args.credentials_file)
    username = args.username or values.get("username", "")
    password = secret_environment(args.password_env)
    if args.ask_password:
        password = getpass.getpass("Password: ")
    if password is None:
        password = values.get("password", "")
    lm_hash, nt_hash = values.get("lm_hash", ""), values.get("nt_hash", "")
    hashes = secret_environment(args.nt_hash_env)
    if hashes is not None:
        lm_hash, separator, nt_hash = hashes.partition(":")
        if not separator:
            lm_hash, nt_hash = "", lm_hash
    if protocol and not (args.password_env or args.ask_password or "password" in values or nt_hash):
        raise ValueError("Protocol Credentials Are Required")
    return Credentials(
        username=username,
        domain=args.domain if args.domain is not None else values.get("domain", ""),
        password=password,
        lm_hash=lm_hash,
        nt_hash=nt_hash,
    )


def password_selected(args: argparse.Namespace) -> bool:
    """Return whether the caller explicitly selected any password source."""
    return bool(
        args.password_env
        or args.ask_password
        or args.credentials_file
        or "password" in getattr(args, "profile_credentials", {})
    )
