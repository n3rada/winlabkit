# winlabkit/cli/arguments.py

"""Resolve one target's profile, CLI overrides, and credential sources."""

from __future__ import annotations

# Built-in imports
import argparse
import getpass
import sys
from pathlib import Path

# Local application/library specific imports
from ..core.config import SECRET_FIELDS
from ..core.credentials import Credentials, credential_document, secret_environment
from ..core.store import ProfileStore, load_profile, store_path
from ..core.utils.validation import validate_host
from .parser import build_parser, default_timeout

# Flags that name a credential source. Any explicit one disables every stored secret.
SOURCE_FLAGS = frozenset(
    {
        "--ask-password",
        "--password",
        "--password-env",
        "--hashes",
        "--nt-hash-env",
        "--aes-key",
        "--aes-key-env",
        "--ccache",
        "--credentials-file",
        "--identity",
    }
)
_SOURCE_ALIASES = {"-hashes": "--hashes", "-aesKey": "--aes-key"}


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    """Apply an explicit or uniquely matching profile before CLI overrides.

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
    raw = list(sys.argv[1:] if argv is None else argv)
    root = build_parser()
    commands = next(action.choices for action in root._actions if isinstance(action, argparse._SubParsersAction))
    positional_host = raw[0] if raw and not raw[0].startswith("-") and raw[0] not in commands else None
    if positional_host is not None:
        validate_host(positional_host)
        raw = ["--host", positional_host, *raw[1:]]
    bootstrap = argparse.ArgumentParser(add_help=False)
    bootstrap.add_argument("--store", type=Path)
    bootstrap.add_argument("--profile")
    bootstrap.add_argument("--host")
    bootstrap.add_argument("--username")
    bootstrap.add_argument("--domain")
    bootstrap.add_argument("--local", action="store_true")
    bootstrap.add_argument("--vm")
    selected, _ = bootstrap.parse_known_args(raw)
    if positional_host is not None and selected.host != positional_host:
        raise ValueError("Positional Host Cannot Be Overridden")
    if not selected.profile and selected.host and not (selected.local or selected.vm):
        validate_host(selected.host)
        path = store_path(selected.store)
        if path.exists():
            with ProfileStore(path) as store:
                matches = store.matching_profiles(selected.host, username=selected.username, domain=selected.domain)
            if len(matches) > 1:
                root.error("Several Profiles Match This Host; Select --profile NAME Or Specify --username And --domain")
            if matches:
                selected.profile = matches[0]
                root.set_defaults(profile=selected.profile)
    stored = load_profile(store_path(selected.store), selected.profile) if selected.profile else {}
    root.set_defaults(**{key: value for key, value in stored.items() if key not in SECRET_FIELDS})
    arguments = root.parse_args(raw)
    if positional_host is not None and arguments.host != positional_host:
        raise ValueError("Positional Host Cannot Be Overridden")
    if stored.get("host") and arguments.host != stored["host"]:
        raise ValueError("Profile Host Cannot Be Overridden; Select The Matching Profile")
    flags = {value.split("=", 1)[0] for value in raw}
    flags = {_SOURCE_ALIASES.get(flag, flag) for flag in flags}
    arguments.port_explicit = "--port" in flags
    # --timeout defaults to None, so any value here came from the command line, abbreviations
    # included, or from the profile. Only then does the per-command default apply.
    arguments.timeout_explicit = arguments.timeout is not None
    if not arguments.timeout_explicit:
        arguments.timeout = default_timeout(arguments)
    if arguments.action == "mssql" and "--port" not in flags:
        arguments.port = None
    if "--transport" in flags and arguments.transport != stored.get("transport", "ssh") and "--port" not in flags:
        arguments.port = None
    if "--transport" in flags and arguments.transport in ("wmi", "winrm") and "--identity" not in flags:
        arguments.identity = None
    explicit = flags & SOURCE_FLAGS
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
    password = getattr(args, "password", None)
    if password is None:
        password = secret_environment(args.password_env)
    if args.ask_password:
        password = getpass.getpass("Password: ")
    if password is None:
        password = values.get("password", "")
    lm_hash, nt_hash = values.get("lm_hash", ""), values.get("nt_hash", "")
    hashes = getattr(args, "hashes", None)
    if hashes is None:
        hashes = secret_environment(args.nt_hash_env)
    if hashes is not None:
        lm_hash, separator, nt_hash = hashes.partition(":")
        if not separator:
            lm_hash, nt_hash = "", lm_hash
    aes_key = getattr(args, "aes_key", None)
    if aes_key is None:
        aes_key = secret_environment(getattr(args, "aes_key_env", None))
    if aes_key is None:
        aes_key = values.get("aes_key", "")
    ccache = getattr(args, "ccache", None)
    if protocol and not (
        getattr(args, "password", None) is not None
        or args.password_env
        or args.ask_password
        or "password" in values
        or nt_hash
        or aes_key
        or ccache
    ):
        raise ValueError("Protocol Credentials Are Required")
    return Credentials(
        username=username,
        domain=args.domain if args.domain is not None else values.get("domain", ""),
        password=password,
        lm_hash=lm_hash,
        nt_hash=nt_hash,
        aes_key=aes_key,
        kerberos=bool(getattr(args, "kerberos", False)),
        kdc_host=getattr(args, "kdc_host", None),
        ccache=str(ccache) if ccache else None,
    )


def password_selected(args: argparse.Namespace) -> bool:
    """Return whether the caller explicitly selected any password source."""
    return bool(
        getattr(args, "password", None) is not None
        or args.password_env
        or args.ask_password
        or args.credentials_file
        or "password" in getattr(args, "profile_credentials", {})
    )
