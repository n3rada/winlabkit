# winlabkit/cli/remote.py

"""Run commands, transfers, evidence, and kernel debugging on the selected target."""

from __future__ import annotations

# Built-in imports
import sys
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.operations.debugging import (
    DriverVerifierOperations,
    KernelDebugNet,
    KernelDebugOperations,
    KernelDebugSerial,
)
from ..core.operations.transfer import FolderTransfer
from ..core.operations.windows import CHANNELS, EventHistoryQuery, EventQuery, WindowsOperations
from ..core.store import ProfileStore, store_path
from ..core.transports.ssh import WindowsSession
from ..core.utils.powershell import check_status
from .hosts import record_debug, record_verifier
from .targets import open_target

if TYPE_CHECKING:
    import argparse

    from .output import Output
    from .targets import Target

EVENT_ACTIONS = frozenset({"events", "sysmon"})


def event_query(args: argparse.Namespace, fixed: tuple[str, ...] | None = None) -> EventQuery:
    """Build an event filter from parsed arguments, optionally pinning its channels."""
    return EventQuery(
        channels=fixed or tuple(getattr(args, "channel", None) or CHANNELS),
        since=args.since or ("" if getattr(args, "all_history", False) else "30m"),
        until=args.until,
        ids=tuple(int(value.strip()) for value in args.ids.split(",") if value.strip()),
        contains=args.contains,
        max_events=args.max_events,
        include_xml=args.xml,
        all_channels=getattr(args, "all", False),
    )


def run_remote(args: argparse.Namespace, out: Output) -> int:
    """Open the selected target, run one command, and return its exit status."""
    with open_target(args) as target:
        session = target.session
        if args.action == "exec":
            if not isinstance(session, WindowsSession):
                raise ValueError("exec Requires An SSH Target; Use ps Instead")
            return out.process(session.execute(args.command, max_output=args.max_output))
        if args.action == "ps":
            if args.script is not None:
                script = args.script
            elif args.file:
                script = args.file.read_text(encoding="utf-8")
            else:
                script = sys.stdin.read()
            return out.process(session.powershell(script, max_output=args.max_output))
        if args.action == "put":
            session.put(args.source, args.destination, max_bytes=args.max_bytes)
            out.result({"destination": args.destination})
            return 0
        if args.action == "get":
            session.get(args.source, args.destination, max_bytes=args.max_bytes)
            out.result({"path": str(args.destination)})
            return 0
        if args.action == "pull":
            out.result(FolderTransfer(session).pull(args.source, args.destination, max_bytes=args.max_bytes))
            return 0
        if args.action == "push":
            out.result(FolderTransfer(session).push(args.source, args.destination, max_bytes=args.max_bytes))
            return 0
        if args.action == "kernel-debug":
            return run_kernel_debug(args, target, out)
        if args.action == "verifier":
            return run_verifier(args, target, out)
        if args.action == "screenshot":
            return run_screenshot(args, target, out)
        if args.action == "schtasks":
            return run_schtasks(args, target, out)
        if args.action == "activate":
            return run_activate(args, target, out)
        if args.action == "crash":
            return run_crash_check(args, target, out)
        if args.action == "user":
            return run_user(args, target, out)
        if args.action == "service":
            return run_service(args, target, out)
        if args.action == "applocker":
            return run_applocker(args, target, out)
        if args.action == "tile":
            return run_tile(args, target, out)
        if args.action == "ssh-init":
            return run_ssh_init(args, target, out)
        if args.action == "winget-init":
            return run_winget_init(args, target, out)
        if args.action == "sudo-init":
            return run_sudo_init(args, target, out)
        if args.action == "winrm-init":
            return run_winrm_init(args, target, out)
        if args.action == "reboot":
            return run_reboot(args, target, out)
        return run_operations(args, WindowsOperations(session), out)


def run_activate(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Run Microsoft Activation Scripts on the target and record the result."""
    from ..core.operations.activation import activate

    summary = activate(target.session, args.method, max_output=args.max_output)
    with ProfileStore(store_path(args.store)) as store:
        store.ensure_host(summary["host"], kind=target.host_kind, address=target.address, vm=target.vm)
        store.record_activation(summary["host"], summary["method"], summary["exitCode"])
    out.result(summary, args.output)
    return 0 if summary["exitCode"] == 0 else 1


def run_schtasks(args: argparse.Namespace, target: Target, out: Output) -> int:
    """List or inspect scheduled tasks on the target."""
    from ..core.operations.schtasks import ScheduledTaskOperations

    ops = ScheduledTaskOperations(target.session)
    if args.schtasks_action == "list":
        for task in ops.list(path=args.path, state=args.state):
            out.result(task, args.output)
        return 0
    result = ops.detail(args.task)
    out.result(result, args.output)
    return 0


def run_screenshot(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Capture the target's screen and save it as a local PNG."""
    from ..core.operations.screenshot import ScreenCapture

    result = ScreenCapture(target.session).capture(
        args.destination, screen=getattr(args, "screen", None), max_bytes=args.max_bytes
    )
    out.result(result, args.output)
    return 0


def run_crash_check(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Report bugchecks, unclean shutdowns, and dumps on the target, recording new crash events."""
    report = WindowsOperations(target.session).crash_history(args.since)
    with ProfileStore(store_path(args.store)) as store:
        host = store.ensure_host(
            str(report["computerName"]), kind=target.host_kind, address=target.address, vm=target.vm
        )
        report["newlyRecorded"] = store.record_crashes(host, report.get("events") or [])
    out.result(report, args.output)
    return 0


def _resolve_host_ip(args: argparse.Namespace) -> str:
    """Return the WinDbg host IP, auto-detecting the Default Switch gateway for VM targets."""
    if args.host_ip:
        return args.host_ip
    if getattr(args, "vm", None):
        from ..core.transports.local import LocalConfig, LocalPowerShellSession

        with LocalPowerShellSession(LocalConfig(timeout=args.timeout)) as session:
            result = session.powershell_json(
                "(Get-NetIPAddress -InterfaceAlias 'vEthernet (Default Switch)'"
                " -AddressFamily IPv4 -ErrorAction Stop"
                " | Select-Object -First 1).IPAddress | ConvertTo-Json"
            )
            return str(result)
    raise ValueError("--host-ip Is Required For Non-VM Targets")


def run_kernel_debug(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Read or change kernel debugging on the target and record it in the lab database."""
    operations = KernelDebugOperations(target.session)
    if args.debug_action == "network":
        out.result(operations.network(_resolve_host_ip(args), bus_params=args.bus_params), args.output)
        return 0
    if args.debug_action == "status":
        value = operations.status()
    elif args.debug_action == "configure-network":
        value = operations.configure_network(bus_params=args.bus_params)
    elif args.debug_action == "repair":
        value = operations.repair_script()
    elif args.debug_action == "listen":
        value = operations.listen(dhcp=args.dhcp)
    elif args.debug_action == "cleanup":
        value = operations.cleanup()
    elif args.debug_action == "off":
        value = operations.disable()
    elif args.debug_action == "enable" and args.serial:
        value = operations.enable(KernelDebugSerial(args.com_port, args.baud_rate))
    elif args.debug_action == "enable":
        host_ip = _resolve_host_ip(args)
        key = args.key
        if not key:
            name = operations.status().get("computerName")
            if not name:
                raise ValueError("Target Did Not Report Its Computer Name")
            with ProfileStore(store_path(args.store)) as store:
                key = store.kernel_debug_key(str(name)) or ""
        value = operations.enable(
            KernelDebugNet(host_ip, args.debug_port, key, args.bus_params, args.allow_shared_nic, args.dhcp)
        )
    else:
        value = operations.status()
    record_debug(args, target, value)
    out.result({**value, "key": None}, args.output)
    return 0


def run_verifier(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Read, enable, or reset Driver Verifier on the target and record the change."""
    operations = DriverVerifierOperations(target.session)
    if args.verifier_action == "status":
        value = operations.status()
    elif args.verifier_action == "reset":
        value = operations.reset()
    else:
        value = operations.enable(tuple(args.drivers), flags=args.flags, standard=args.standard)
    record_verifier(args, target, value)
    out.result(value, args.output)
    return 0


def run_user(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Create, list, or remove local user accounts on the target."""
    import os

    from ..core.operations.users import UserOperations

    ops = UserOperations(target.session)
    if args.user_action == "list":
        for user in ops.list():
            out.result(user, args.output)
        return 0
    if args.user_action == "remove":
        out.result(ops.remove(args.username), args.output)
        return 0
    password = os.environ.get(args.user_password_env, "")
    if not password:
        raise ValueError(f"Environment Variable {args.user_password_env} Is Empty Or Not Set")
    out.result(
        ops.add(
            args.username,
            password,
            full_name=args.full_name,
            description=args.user_description,
            groups=tuple(args.group),
            no_expiry=not args.expire,
        ),
        args.output,
    )
    return 0


def run_service(args: argparse.Namespace, target: Target, out: Output) -> int:
    """List, inspect, or control Windows services on the target."""
    from ..core.operations.services import ServiceOperations

    ops = ServiceOperations(target.session)
    if args.service_action == "list":
        for svc in ops.list(filter_text=getattr(args, "filter", None), status=args.status):
            out.result(svc, args.output)
        return 0
    if args.service_action == "info":
        out.result(ops.info(args.name), args.output)
        return 0
    out.result(ops.control(args.name, args.service_action), args.output)
    return 0


def run_applocker(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Query AppLocker policy on the target."""
    from ..core.operations.applocker import AppLockerOperations

    out.result(AppLockerOperations(target.session).policy(), args.output)
    return 0


def run_tile(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Tile two windows side by side on the target."""
    from ..core.operations.tiling import TilingOperations

    result = TilingOperations(target.session).tile(
        (args.left, args.right),
        layout=args.layout,
        screen=getattr(args, "screen", None),
    )
    out.result(result, args.output)
    return 0


def run_ssh_init(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Install OpenSSH Server, optionally generate and deploy an SSH key pair."""
    from ..core.operations.ssh_setup import SshSetupOperations, generate_host_key

    public_key: str | None = None
    key_path = None
    if not getattr(args, "no_key", False):
        key_name = getattr(args, "profile", None) or target.vm or target.address or "target"
        key_path, public_key = generate_host_key(key_name)

    result = SshSetupOperations(target.session).init(port=args.ssh_port, public_key=public_key)

    if key_path and result.get("keyDeployed"):
        result["identityFile"] = str(key_path)
        with ProfileStore(store_path(args.store)) as store:
            host_name = store.ensure_host(
                str(result.get("computerName", key_name)).upper(),
                kind=target.host_kind,
                address=target.address,
                vm=target.vm,
            )
            store.record_identity(host_name, str(key_path))
            result["hostUpdated"] = host_name
            if getattr(args, "profile", None):
                profile_name = args.profile
                profile = store.load(profile_name)
                profile["identity"] = str(key_path)
                store.save(profile_name, profile)
                result["profileUpdated"] = profile_name

    out.result(result, args.output)
    return 0


def run_winget_init(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Install the Windows Package Manager (winget) on the target."""
    from ..core.operations.ssh_setup import WingetSetupOperations

    result = WingetSetupOperations(target.session).init()
    out.result(result, args.output)
    return 0


def run_sudo_init(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Enable Windows native sudo on the target."""
    from ..core.operations.ssh_setup import SudoSetupOperations

    result = SudoSetupOperations(target.session).init(mode=args.mode)
    out.result(result, args.output)
    return 0


def run_winrm_init(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Enable WinRM with NTLM authentication on the target."""
    from ..core.operations.ssh_setup import WinRmSetupOperations

    result = WinRmSetupOperations(target.session).init()
    out.result(result, args.output)
    return 0


def run_reboot(args: argparse.Namespace, target: Target, out: Output) -> int:
    """Restart the target machine."""
    force = "-Force " if args.force else ""
    result = target.session.powershell(f"Restart-Computer {force}-ErrorAction Stop")
    check_status(result.exit_code, result.stderr)
    out.result({"rebooted": True})
    return 0


def run_operations(args: argparse.Namespace, operations: WindowsOperations, out: Output) -> int:
    """Run one transport-agnostic Windows operation and emit its result."""
    if args.action == "logs":
        value = operations.logs(args.match)
    elif args.action == "findexe":
        value = operations.find_executable(args.name)
    elif args.action == "export-events":
        operations.export_events(args.channel, args.destination)
        out.result({"path": str(args.destination)})
        return 0
    elif args.action == "events":
        value = operations.events(event_query(args))
    elif args.action == "sysmon":
        if args.all_history:
            history = EventHistoryQuery(
                event_query(args, ("sysmon",)), args.after_record, args.through_record, args.history_timeout
            )
            out.events(operations.event_pages(history), args.output)
            return 0
        if args.after_record or args.through_record is not None:
            raise ValueError("Record Cursors Require --all-history")
        value = operations.events(event_query(args, ("sysmon",)))
    elif args.action == "defender":
        if args.defender_action == "status":
            value = operations.defender_status()
        elif args.defender_action == "detections":
            value = operations.defender_detections(args.since, args.contains)
        elif args.defender_action == "scan":
            value = operations.defender_scan(args.path)
        else:
            value = operations.events(event_query(args, ("defender",)))
            if out.jsonl:
                out.events((value,), args.output)
                return 0
    else:
        value = operations.evidence(event_query(args), args.output_dir)
        out.result(value)
        return int(any(item["status"] == "failed" for item in value["files"].values()))
    if out.jsonl and args.action in EVENT_ACTIONS:
        out.events((value,), args.output)
    else:
        out.result(value, args.output)
    return 0
