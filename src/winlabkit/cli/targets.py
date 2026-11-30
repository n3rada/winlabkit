# winlabkit/cli/targets.py

"""Open the one explicitly selected target as a PowerShell session."""

from __future__ import annotations

# Built-in imports
import sqlite3
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

# External library imports
from loguru import logger

# Local application/library specific imports
from ..core.operations.hyperv import HyperVOperations
from ..core.platform import detect, require
from ..core.store import ProfileStore, load_profile, store_path
from ..core.transports.automatic import automatic_session
from ..core.transports.direct import DirectConfig, PowerShellDirectSession
from ..core.transports.local import LocalConfig, LocalPowerShellSession
from ..core.transports.ssh import SshConfig, WindowsSession
from ..core.transports.winrm import WinRmConfig, WinRmSession
from ..core.transports.wmi import WmiConfig, WmiSession
from .arguments import password_selected, resolve_credentials

if TYPE_CHECKING:
    import argparse
    from collections.abc import Iterator

    from ..core.credentials import Credentials
    from ..core.transports.base import PowerShellSession

TargetKind = Literal["ssh", "local", "direct", "winrm", "wmi"]


@dataclass(frozen=True, slots=True)
class Target:
    """Pair an open session with how it was reached."""

    kind: TargetKind
    session: PowerShellSession
    address: str | None = None
    vm: str | None = None

    @property
    def host_kind(self) -> str:
        """Return the lab database kind for the reached machine."""
        return "hyperv-vm" if self.vm else "local" if self.kind == "local" else "remote"


def selected_target(args: argparse.Namespace) -> str:
    """Return ``host``, ``local``, or ``vm`` after enforcing exactly one selection.

    Raises:
        ValueError: None or several targets are selected, or guest-only options
            are used without ``--vm``.
    """
    chosen = [name for name, value in (("host", args.host), ("local", args.local), ("vm", args.vm)) if value]
    if args.host and getattr(args, "profile", None) and (args.local or args.vm):
        raise ValueError("Local And Guest Targets Cannot Use A Profile That Stores A Host")
    if len(chosen) != 1:
        raise ValueError("Select Exactly One Target: --host, --local, Or --vm")
    if chosen[0] != "vm" and (args.vm_address or args.vm_wait or args.hyperv_profile or args.vm_transport != "ssh"):
        raise ValueError("Guest Options Require --vm")
    if chosen[0] != "host" and getattr(args, "transport", "ssh") not in ("ssh",):
        raise ValueError("--transport Requires --host")
    return chosen[0]


def _remember_credentials(args: argparse.Namespace, target: Target, credentials: Credentials | None = None) -> None:
    """Store working credentials in a profile for passwordless reuse.

    Only acts when an explicit password source was provided. Updates the
    existing profile or auto-creates one named ``<host>-<username>``.
    """
    if not password_selected(args):
        return
    credentials = credentials or resolve_credentials(args, protocol=False)
    if not credentials.password:
        return
    profile_name = getattr(args, "profile", None)
    if not profile_name:
        base = target.vm or target.address or "default"
        profile_name = f"{base}-{credentials.username}".lower()
    values: dict[str, Any] = {"password": credentials.password}
    if target.address:
        values["host"] = target.address
        values["transport"] = target.kind
        values["port"] = getattr(target.session.config, "port", 135 if target.kind == "wmi" else 22)
        values["kerberos"] = credentials.kerberos
        if credentials.kdc_host:
            values["kdc_host"] = credentials.kdc_host
        if args.server_name:
            values["server_name"] = args.server_name
    if credentials.username:
        values["username"] = credentials.username
    if credentials.domain:
        values["domain"] = credentials.domain
    identity = _resolve_identity(args, target.address) if target.kind == "ssh" else None
    if identity:
        values["identity"] = identity
    with ProfileStore(store_path(args.store)) as store:
        existing = store.load(profile_name) if profile_name in store.names() else {}
        if target.address and target.kind != "ssh":
            existing.pop("identity", None)
        existing.update(values)
        store.save(profile_name, existing)


def _lab_credentials(username: str) -> tuple[str, str]:
    """Return (username, password) from lab defaults for the given username.

    Matches against the administrator and lowpriv roles. When the username is
    empty or unrecognized, falls back to the administrator defaults.
    """
    from ..core.operations.unattend import load_defaults

    for role in ("administrator", "lowpriv"):
        defaults = load_defaults(role)
        if defaults["username"].casefold() == username.casefold():
            return defaults["username"], defaults["password"]
    if not username:
        defaults = load_defaults("administrator")
        return defaults["username"], defaults["password"]
    raise ValueError(
        "PowerShell Direct Requires A Password Source; "
        "Pass --password-env, --ask-password, Or Use A Lab Default Username"
    )


def _resolve_identity(args: argparse.Namespace, host: str | None = None) -> str | None:
    """Look up an SSH identity from the lab database, then fall back to key files."""
    from ..core.config import app_directory

    target = host or args.host
    vm = getattr(args, "vm", None)
    try:
        with ProfileStore(store_path(args.store)) as store:
            stored = None
            for name in (target, vm):
                if not name or stored:
                    continue
                try:
                    stored = store.host_identity(name)
                except ValueError:
                    continue  # IP addresses and dotted names are not host record names.
            if not stored and target:
                stored = store.identity_by_address(target)
            if stored and Path(stored).is_file():
                return stored
    except (OSError, ValueError, sqlite3.Error) as error:
        # The lab database is optional here; key files below still apply.
        logger.debug("Stored Identity Lookup Skipped: {}", type(error).__name__)
    for name in (vm, target):
        if name:
            candidate = app_directory("data") / "keys" / f"{name}_ed25519"
            if candidate.is_file():
                return str(candidate)
    return None


def ssh_config(
    args: argparse.Namespace, host: str | None = None, *, credentials: Credentials | None = None
) -> SshConfig:
    """Build an SSH endpoint from the explicit CLI credential sources.

    When no ``--identity`` is given, looks up the lab database for a stored
    identity path, then falls back to a winlabkit-generated key matching the
    target hostname under ``<data>/keys/``.
    """
    credentials = credentials or resolve_credentials(args, protocol=False)
    identity = args.identity
    if not identity and not password_selected(args):
        identity = _resolve_identity(args, host)
    return SshConfig(
        host or args.host,
        credentials.username,
        port=args.port or 22,
        password=credentials.password if password_selected(args) else None,
        identity=Path(identity) if identity else None,
        known_hosts=args.known_hosts,
        accept_new=args.accept_new,
        timeout=args.timeout,
        max_output=args.max_output,
    )


def _winrm_config(args: argparse.Namespace, credentials: Credentials) -> WinRmConfig:
    port = args.port or 5985
    return WinRmConfig(
        args.host,
        credentials.username,
        credentials.password,
        domain=credentials.domain,
        port=port,
        use_ssl=port == 5986,
        timeout=args.timeout,
        max_output=args.max_output,
    )


def _wmi_config(args: argparse.Namespace, credentials: Credentials) -> WmiConfig:
    if args.port not in (None, 135):
        raise ValueError("WMI Uses RPC Endpoint Mapper Port 135")
    return WmiConfig(
        args.host,
        credentials,
        server_name=args.server_name,
        timeout=args.timeout,
        max_output=args.max_output,
    )


def _hyperv_profile_config(args: argparse.Namespace) -> SshConfig:
    """Build the Hyper-V host endpoint only from its saved profile.

    Every explicit credential flag belongs to the guest, so the host uses the
    profile's stored password, identity file, or the SSH agent.
    """
    stored = load_profile(store_path(args.store), args.hyperv_profile)
    if not stored.get("host") or not stored.get("username"):
        raise ValueError("The Hyper-V Profile Needs A Host And Username")
    password = stored.get("password")
    identity = stored.get("identity")
    return SshConfig(
        stored["host"],
        stored["username"],
        port=int(stored.get("port", 22)),
        password=password,
        identity=identity,
        known_hosts=stored.get("known_hosts", args.known_hosts),
        accept_new=bool(stored.get("accept_new", False)),
        timeout=args.timeout,
        max_output=args.max_output,
    )


@contextmanager
def hyperv_host(args: argparse.Namespace) -> Iterator[PowerShellSession]:
    """Open the Hyper-V host for ``--vm``: a saved SSH profile, or this machine.

    macOS and Linux have no local Hyper-V, so they must name a remote host
    with ``--hyperv-profile``.
    """
    if not args.hyperv_profile and not detect().capabilities()["hypervLocal"]:
        raise ValueError("No Local Hyper-V On This Machine; Pass --hyperv-profile With A Saved Windows Host")
    if args.hyperv_profile:
        with WindowsSession(_hyperv_profile_config(args)) as session:
            yield session
    else:
        with LocalPowerShellSession(LocalConfig(timeout=args.timeout, max_output=args.max_output)) as session:
            yield session


@contextmanager
def open_target(args: argparse.Namespace) -> Iterator[Target]:
    """Open the selected target and close everything it opened on exit.

    ``--host`` uses the selected remote transport, ``--local`` runs PowerShell here, and ``--vm`` reaches
    a guest either over SSH at the single address Hyper-V reports (or the
    explicit ``--vm-address``) or through PowerShell Direct on its host.

    When an explicit password source was provided and the command succeeds,
    the credentials are stored in a profile for passwordless reuse.

    Raises:
        ValueError: The target selection or its credentials are invalid.
    """
    selected = selected_target(args)
    target: Target | None = None
    with ExitStack() as stack:
        if selected == "host":
            transport = args.transport
            credentials = resolve_credentials(args, protocol=transport == "wmi")
            if transport == "auto":
                if args.port:
                    raise ValueError("--transport auto Uses Standard Ports; Select A Transport For --port")
                has_password = password_selected(args)
                has_protocol = has_password or bool(credentials.nt_hash or credentials.aes_key or credentials.ccache)
                use_ssh = has_password or bool(args.identity) or not has_protocol
                kind, session = stack.enter_context(
                    automatic_session(
                        host=args.host,
                        timeout=args.timeout,
                        ssh=ssh_config(args, credentials=credentials) if use_ssh else None,
                        winrm=_winrm_config(args, credentials) if has_password and credentials.password else None,
                        wmi=_wmi_config(args, credentials) if has_protocol else None,
                    )
                )
                target = Target(kind, session, address=args.host)
            elif transport == "wmi":
                if args.identity:
                    raise ValueError("SSH Identities Do Not Apply To WMI")
                target = Target(
                    "wmi", stack.enter_context(WmiSession(_wmi_config(args, credentials))), address=args.host
                )
            elif transport == "winrm":
                target = Target(
                    "winrm", stack.enter_context(WinRmSession(_winrm_config(args, credentials))), address=args.host
                )
            else:
                target = Target(
                    "ssh",
                    stack.enter_context(WindowsSession(ssh_config(args, credentials=credentials))),
                    address=args.host,
                )
            yield target
            _remember_credentials(args, target, credentials)
            return
        if selected == "local":
            require("local")
            config = LocalConfig(timeout=args.timeout, max_output=args.max_output)
            yield Target("local", stack.enter_context(LocalPowerShellSession(config)))
            return
        if args.vm_transport == "direct":
            host = stack.enter_context(hyperv_host(args))
            credentials = resolve_credentials(args, protocol=False)
            password = credentials.password
            username = credentials.username
            if not password_selected(args):
                username, password = _lab_credentials(credentials.username)
            if credentials.domain:
                username = f"{credentials.domain}\\{username}"
            direct = PowerShellDirectSession(host, DirectConfig(args.vm, username, password))
            target = Target("direct", stack.enter_context(direct), vm=args.vm)
            yield target
            _remember_credentials(args, target)
            return
        if args.vm_wait >= args.timeout:
            raise ValueError("--vm-wait Must Be Shorter Than --timeout")
        with hyperv_host(args) as host:
            address = HyperVOperations(host).address(args.vm, preferred=args.vm_address, wait=args.vm_wait)
        target = Target(
            "ssh", stack.enter_context(WindowsSession(ssh_config(args, address))), address=address, vm=args.vm
        )
        yield target
        _remember_credentials(args, target)
