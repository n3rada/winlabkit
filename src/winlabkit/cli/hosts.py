# winlabkit/cli/hosts.py

"""Collect, show, and use what the lab database knows about each host."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..core.operations.debugging import launch_windbg
from ..core.operations.windows import WindowsOperations
from ..core.platform import require
from ..core.store import ProfileStore, store_path
from .targets import open_target

if TYPE_CHECKING:
    import argparse

    from .output import Output
    from .targets import Target


def run_host(args: argparse.Namespace, out: Output) -> int:
    """Collect an inventory over the selected target, or list, show, or remove hosts."""
    path = store_path(args.store)
    if args.host_action == "collect":
        with open_target(args) as target:
            inventory = WindowsOperations(target.session).inventory(tuple(args.driver or ()))
        with ProfileStore(path) as store:
            name = store.record_inventory(inventory, kind=target.host_kind, address=target.address, vm=target.vm)
            if args.profile:
                store.link_profile(args.profile, name)
            out.result(store.describe_host(name), args.output)
        return 0
    with ProfileStore(path) as store:
        if args.host_action == "list":
            out.result({"hosts": store.host_names()})
        elif args.host_action == "show":
            out.result(store.describe_host(args.name), args.output)
        else:
            if not store.remove_host(args.name):
                raise ValueError("Host Does Not Exist")
            out.result({"removed": args.name.upper()})
    return 0


def run_attach(args: argparse.Namespace, out: Output) -> int:
    """Launch WinDbg for a host's recorded KDNET settings, or for an explicit COM pipe."""
    require("windbgAttach")
    if args.pipe:
        command = launch_windbg(pipe=args.pipe, target_ip=args.target_ip)
        out.result({"debugger": "started", "command": command})
        return 0
    with ProfileStore(store_path(args.store)) as store:
        name = args.computer or (store.profile_host(args.profile) if args.profile else None)
        if not name:
            raise ValueError("Select A Host With --computer Or A Profile Linked To A Host")
        settings = store.debug_target(name)
        port = args.port or settings.get("port")
        key = args.key or settings.get("key")
        if args.port or args.key:
            store.record_debug(name, {"transport": "net", "port": port}, key)
    if not port or not key:
        raise ValueError("No KDNET Port Or Key Found; Run kernel-debug enable First Or Pass --port And --key")
    if not settings.get("debuggerIp") and not args.target_ip:
        raise ValueError("KDNET Listen Mode Requires --target-ip With The Debugger Transport Address")
    command = launch_windbg(port=port, key=key, target_ip=args.target_ip)
    out.result({"host": settings["host"], "debugger": "started", "command": command})
    return 0


def record_debug(args: argparse.Namespace, target: Target, value: dict[str, Any]) -> None:
    """Save the kernel debug state a ``kernel-debug`` command reported, with any new KDNET key."""
    applied: dict[str, Any] = {"enabled": value.get("debug") == "Yes", "network": value.get("network")}
    if args.debug_action == "enable" and not args.serial:
        applied |= {
            "transport": "net",
            "debuggerIp": value.get("settings", {}).get("hostip")
            or value.get("settings", {}).get("hostipv6")
            or args.host_ip,
            "port": args.debug_port,
            "busParams": value.get("settings", {}).get("busparams") or args.bus_params,
        }
    elif args.debug_action == "enable" and args.serial:
        applied |= {"transport": "serial", "debugPort": args.com_port, "baudRate": args.baud_rate}
    settings = value.get("settings") or {}
    if settings.get("debugtype") == "NET":
        applied |= {
            "transport": "net",
            "debuggerIp": settings.get("hostip") or settings.get("hostipv6") or "",
            "port": int(settings.get("port", 5364)),
            "busParams": settings.get("busparams"),
        }
    with ProfileStore(store_path(args.store)) as store:
        name = _ensure(args, store, target, value)
        store.record_debug(name, applied, value.get("key"))


def record_verifier(args: argparse.Namespace, target: Target, value: dict[str, Any]) -> None:
    """Save the Driver Verifier configuration a ``verifier`` command applied."""
    with ProfileStore(store_path(args.store)) as store:
        name = _ensure(args, store, target, value)
        if args.verifier_action == "enable":
            flags = None if args.standard else args.flags
            store.record_verifier(name, flags=flags, drivers=tuple(args.drivers), standard=args.standard)
        elif args.verifier_action == "reset":
            store.record_verifier(name, flags=0, drivers=(), standard=False)


def _ensure(args: argparse.Namespace, store: ProfileStore, target: Target, value: dict[str, Any]) -> str:
    """Make sure the reporting host exists and link the active profile to it."""
    name = store.ensure_host(
        str(value.get("computerName") or ""), kind=target.host_kind, address=target.address, vm=target.vm
    )
    if args.profile:
        store.link_profile(args.profile, name)
    return name
