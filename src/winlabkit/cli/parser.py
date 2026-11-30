# winlabkit/cli/parser.py

"""Build the command tree without opening connections or reading secrets."""

from __future__ import annotations

# Built-in imports
import argparse
import re
from importlib.metadata import version
from pathlib import Path

# Local application/library specific imports
from ..core.media import MEDIA_PAGES
from ..core.utils.logbook import LEVELS

DEFAULT_TIMEOUT = 60.0
# Checkpoint commands on a running VM save or merge memory and disk state, which
# routinely outlasts the general default.
_VM_ACTION_TIMEOUTS = {"checkpoint": 600.0, "restore": 600.0, "checkpoint-remove": 600.0}


def default_timeout(args: argparse.Namespace) -> float:
    """Return the per-call deadline for a command when neither ``--timeout`` nor its profile sets one.

    ``vm lab`` and ``vm provision`` run guest steps, such as installing
    OpenSSH, through single host calls, so each call may take as long as the
    whole provisioning deadline.
    """
    if getattr(args, "action", None) != "vm":
        return DEFAULT_TIMEOUT
    if args.vm_action in ("lab", "provision"):
        return float(args.provision_timeout)
    return _VM_ACTION_TIMEOUTS.get(args.vm_action, DEFAULT_TIMEOUT)


def _output(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output", type=Path, help="New Local JSON File")


def _event_arguments(parser: argparse.ArgumentParser, *, channels: bool = True, output: bool = True) -> None:
    if channels:
        group = parser.add_mutually_exclusive_group()
        group.add_argument("--channel", action="append", help="Channel Name Or Alias; Repeat To Add More")
        group.add_argument("--all", action="store_true", help="Query Every Enabled Event Log")
    parser.add_argument("--since", help="ISO 8601 Timestamp Or Relative Duration; Default 30m")
    parser.add_argument("--until", default="", help="ISO 8601 End Timestamp")
    parser.add_argument("--ids", default="", help="Comma-Separated Event IDs")
    parser.add_argument("--contains", default="", help="Case-Insensitive Literal Filter")
    parser.add_argument("--max-events", type=int, default=1000, help="Maximum Events Examined Per Channel")
    parser.add_argument("--xml", action="store_true", help="Include Original Event XML")
    if output:
        _output(parser)
        # SUPPRESS keeps this alias from resetting the global --jsonl flag to False.
        parser.add_argument(
            "--jsonl", action="store_true", default=argparse.SUPPRESS, help="Emit Records As JSON Lines"
        )


def _target_arguments(root: argparse.ArgumentParser) -> None:
    targets = root.add_argument_group("Target Selection", "Select exactly one: --host, --local, or --vm")
    targets.add_argument("--host", help="Explicit Target Host")
    targets.add_argument(
        "--transport",
        choices=("ssh", "winrm", "wmi", "auto"),
        default="ssh",
        help="Reach --host Over SSH, WinRM, WMI, Or Automatically Select A Working Transport",
    )
    targets.add_argument("--local", action="store_true", help="Target This Windows Machine")
    targets.add_argument("--vm", help="Target A Hyper-V Guest By Exact Name")
    targets.add_argument(
        "--vm-transport", choices=("ssh", "direct"), default="ssh", help="Reach The Guest Over SSH Or PowerShell Direct"
    )
    targets.add_argument("--vm-address", help="Guest Address To Use When Hyper-V Reports Several")
    targets.add_argument("--vm-wait", type=float, default=0, help="Seconds To Wait For A Guest IPv4 Address")
    targets.add_argument("--hyperv-profile", help="Saved SSH Profile Of A Remote Hyper-V Host; Default Is Local")


def _connection_arguments(root: argparse.ArgumentParser) -> None:
    root.add_argument("--username", help="Explicit Account Name")
    root.add_argument("--domain", default=None, help="NTLM Domain Or Kerberos Realm")
    root.add_argument("--port", type=int, help="Service Port Override")
    root.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Deadline In Seconds; Default 60, 600 For Checkpoint Commands, --provision-timeout For vm lab/provision",
    )
    root.add_argument("--credentials-file", type=Path, help="Owner-Only JSON Credential File")
    passwords = root.add_mutually_exclusive_group()
    passwords.add_argument("--password", help="Explicit Account Password")
    passwords.add_argument("--password-env", help="Environment Variable Holding The Password")
    passwords.add_argument("--ask-password", action="store_true", help="Prompt For The Password")
    hashes = root.add_mutually_exclusive_group()
    hashes.add_argument("--hashes", "-hashes", help="Explicit NT Or LM:NT Hashes")
    hashes.add_argument("--nt-hash-env", help="Environment Variable Holding NT Or LM:NT Hashes")
    aes = root.add_mutually_exclusive_group()
    aes.add_argument("--aes-key", "-aesKey", help="Explicit Kerberos AES Key")
    aes.add_argument("--aes-key-env", help="Environment Variable Holding A Kerberos AES Key")
    root.add_argument("--kerberos", "-k", action="store_true", help="Use Explicit Kerberos Credentials")
    root.add_argument("--kdc-host", "-dc-ip", help="Explicit Kerberos KDC Host")
    root.add_argument("--server-name", help="Service Hostname For Kerberos; Network Traffic Uses --host")
    root.add_argument("--ccache", type=Path, help="Explicit Kerberos Credential Cache")
    root.add_argument("--identity", type=Path, help="SSH Private Key File")
    root.add_argument("--known-hosts", type=Path, default=Path.home() / ".ssh/known_hosts", help="SSH Host-Key File")
    root.add_argument("--accept-new", action="store_true", help="Accept New SSH Keys; Reject Changed Keys")
    root.add_argument("--max-output", type=int, default=128 * 1024**2, help="Maximum Captured Command Bytes")
    root.add_argument("--max-bytes", type=int, default=1024**3, help="Maximum File Transfer Bytes")


def _profile_commands(commands: argparse._SubParsersAction) -> None:
    profiles = commands.add_parser("profile", help="Manage Saved Targets And Their Protected Credentials")
    profile_commands = profiles.add_subparsers(dest="profile_action", required=True)
    profile_commands.add_parser("path", help="Show The Profile Database Path")
    profile_commands.add_parser("list", help="List Profile Names")
    show = profile_commands.add_parser("show", help="Show Settings And Stored Secret Names, Never Values")
    show.add_argument("name", help="Profile Name")
    add = profile_commands.add_parser("add", help="Create Or Replace A Profile From The Connection Options")
    add.add_argument("name", help="Profile Name")
    add.add_argument(
        "--store-credentials", action="store_true", help="Encrypt And Store The Selected Password, Hashes, Or Key"
    )
    identity = add.add_mutually_exclusive_group()
    identity.add_argument(
        "--detect-identity", action="store_true", help="Connect And Record Integrity Level, Groups, And Privileges"
    )
    identity.add_argument(
        "--integrity-level", choices=("untrusted", "low", "medium", "high", "system"), help="Declare The Level"
    )
    remove = profile_commands.add_parser("remove", help="Delete A Profile And Its Secrets")
    remove.add_argument("name", help="Profile Name")


def _remote_commands(commands: argparse._SubParsersAction) -> None:
    connect = commands.add_parser("connect", help="Check Standard Management And SQL Ports On The Selected Host")
    connect.add_argument(
        "--authenticate", action="store_true", help="Also Open The Selected Windows Transport And Read Identity"
    )
    _output(connect)
    execute = commands.add_parser("exec", help="Execute A Remote SSH Command")
    execute.add_argument("command")
    powershell = commands.add_parser("ps", help="Run PowerShell Source Through Standard Input")
    source = powershell.add_mutually_exclusive_group(required=True)
    source.add_argument("--script", help="PowerShell Source")
    source.add_argument("--file", type=Path, help="UTF-8 PowerShell Source File")
    source.add_argument("--stdin", action="store_true", help="Read PowerShell Source From Standard Input")
    put = commands.add_parser("put", help="Upload A File Through SFTP")
    put.add_argument("source", type=Path)
    put.add_argument("destination")
    get = commands.add_parser("get", help="Download A File Through SFTP")
    get.add_argument("source")
    get.add_argument("destination", type=Path)
    pull = commands.add_parser("pull", help="Copy A Remote Folder Into A New Local Folder")
    pull.add_argument("source", help="Existing Remote Directory")
    pull.add_argument("destination", type=Path, help="New Local Directory")
    push = commands.add_parser("push", help="Copy A Local Folder Into A New Remote Folder")
    push.add_argument("source", type=Path, help="Existing Local Directory")
    push.add_argument("destination", help="New Remote Directory")
    find = commands.add_parser("findexe", help="Find An Executable Without Running It")
    find.add_argument("name")
    _output(find)


def _evidence_commands(commands: argparse._SubParsersAction) -> None:
    logs = commands.add_parser("logs", help="List Windows Event Log Channels")
    logs.add_argument("--match", default="*")
    _output(logs)
    export = commands.add_parser("export-events", help="Export An Original EVTX Log")
    export.add_argument("channel")
    export.add_argument("destination", type=Path)
    _event_arguments(commands.add_parser("events", help="Read Structured Windows Events"))
    sysmon = commands.add_parser("sysmon", help="Read Sysmon Events")
    _event_arguments(sysmon, channels=False)
    sysmon.add_argument(
        "--all", "--all-history", dest="all_history", action="store_true", help="Read Retained History As JSON Lines"
    )
    sysmon.add_argument("--after-record", type=int, default=0, help="Resume After This Record ID")
    sysmon.add_argument("--through-record", type=int, help="Resume Through The Original Upper Record ID")
    sysmon.add_argument("--history-timeout", type=float, default=600, help="History Collection Deadline In Seconds")
    defender = commands.add_parser("defender", help="Inspect Defender Or Scan One Path")
    defender_commands = defender.add_subparsers(dest="defender_action", required=True)
    _output(defender_commands.add_parser("status", help="Read Protection Status And Preferences"))
    detections = defender_commands.add_parser("detections", help="Read Detection History")
    detections.add_argument("--since", default="1h")
    detections.add_argument("--contains", default="")
    _output(detections)
    _event_arguments(defender_commands.add_parser("events", help="Read Defender Events"), channels=False)
    scan = defender_commands.add_parser("scan", help="Run A Custom Scan Of One Existing Path")
    scan.add_argument("path")
    _output(scan)
    crash = commands.add_parser("crash", help="Check The Target For Bugchecks, Unclean Shutdowns, And Dumps")
    crash_commands = crash.add_subparsers(dest="crash_action", required=True)
    check = crash_commands.add_parser("check", help="Report And Record Crash Evidence")
    check.add_argument("--since", default="7d", help="ISO 8601 Time Or Relative Duration, Such As 24h")
    _output(check)
    screenshot = commands.add_parser("screenshot", help="Capture The Target's Screen As A PNG")
    screenshot.add_argument("destination", type=Path, help="New Local .png File")
    screenshot.add_argument("--screen", type=int, help="0-Based Monitor Index; Default Captures All Screens")
    _output(screenshot)
    schtasks = commands.add_parser("schtasks", help="Inspect Windows Task Scheduler Entries")
    schtask_commands = schtasks.add_subparsers(dest="schtasks_action", required=True)
    schtask_list = schtask_commands.add_parser("list", help="List Tasks With Security-Relevant Fields")
    schtask_list.add_argument("--path", help="Task Path Glob, Such As \\Microsoft\\Windows\\*")
    schtask_list.add_argument(
        "--state", choices=("Ready", "Running", "Disabled", "Queued", "Unknown"), help="Show Only Tasks In This State"
    )
    _output(schtask_list)
    schtask_info = schtask_commands.add_parser("info", help="Show Full Details For One Task")
    schtask_info.add_argument(
        "task", help="Full Task Path, Such As \\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan"
    )
    _output(schtask_info)
    evidence = commands.add_parser("evidence", help="Collect Defender And Event Log Evidence")
    _event_arguments(evidence, output=False)
    evidence.add_argument("--output-dir", type=Path, required=True, help="New Local Evidence Directory")


def parse_size(value: str) -> int:
    """Parse bytes or a binary size such as ``4GB`` (``1GB`` is 1024**3, as in PowerShell)."""
    units = {"": 1, "B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
    match = re.fullmatch(r"(\d{1,15})\s*([KMGT]?B?)", value.strip().upper())
    if not match or match[2] not in units:
        raise argparse.ArgumentTypeError("Size Must Be Bytes Or A Number With KB, MB, GB, Or TB")
    return int(match[1]) * units[match[2]]


def _debug_commands(commands: argparse._SubParsersAction) -> None:
    debug = commands.add_parser("kernel-debug", help="Read Or Configure Boot Kernel Debugging On The Target")
    debug_commands = debug.add_subparsers(dest="debug_action", required=True)
    _output(debug_commands.add_parser("status", help="Show Debug State Without The KDNET Key"))
    _output(debug_commands.add_parser("repair", help="Save A Manual Network Repair Script On The Target Desktop"))
    listen = debug_commands.add_parser("listen", help="Remove The Fixed WinDbg Host; Retain The KDNET Key And Port")
    listen.add_argument(
        "--dhcp",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Set KDNET DHCP; Omit To Preserve The Existing Address Mode",
    )
    _output(listen)
    _output(debug_commands.add_parser("cleanup", help="Remove Stale KDNET Adapters While Kernel Debugging Is Off"))
    network = debug_commands.add_parser("network", help="Inspect The Debug NIC's Current Network Configuration")
    network.add_argument("--host-ip", default="", help="WinDbg Host Address; Auto-Detected For --vm Targets")
    network.add_argument("--bus-params", default="", help="Optional Debug NIC bus.device.function")
    _output(network)
    configure = debug_commands.add_parser(
        "configure-network", help="Match The Dedicated NIC To Management IPv4 Addressing"
    )
    configure.add_argument("--bus-params", default="", help="Existing KDNET NIC bus.device.function")
    _output(configure)
    enable = debug_commands.add_parser("enable", help="Enable Kernel Debugging; Defaults To KDNET")
    enable.add_argument("--host-ip", default="", help="WinDbg Host Address; Auto-Detected For --vm Targets")
    enable.add_argument("--port", dest="debug_port", type=int, default=50000, help="Debugger Port 49152-65535")
    enable.add_argument("--key", default="", help="Explicit Key; Otherwise Reuse The Stored Or Current Key")
    enable.add_argument(
        "--dhcp",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="KDNET DHCP With APIPA Fallback; Independent Of Windows NIC Addressing (Default: Enabled)",
    )
    enable.add_argument(
        "--bus-params", default="", help="Debug NIC bus.device.function; Defaults To The Route To WinDbg"
    )
    enable.add_argument(
        "--allow-shared-nic", action="store_true", help="Explicitly Permit A NIC Carrying A Default Route"
    )
    enable.add_argument("--serial", action="store_true", help="Use Serial Instead Of KDNET")
    enable.add_argument("--com-port", type=int, default=1, help="COM Port Number For --serial")
    enable.add_argument("--baud-rate", type=int, default=115200, help="Baud Rate For --serial")
    _output(enable)
    _output(debug_commands.add_parser("off", help="Turn Kernel Debugging Off"))
    attach = debug_commands.add_parser("attach", help="Start WinDbg Locally For A Host's Recorded KDNET Settings")
    attach.add_argument("--computer", help="Host Name In The Lab Database; Default Is The Profile's Host")
    attach.add_argument("--pipe", help="Attach To A Hyper-V COM Pipe Instead, Such As Set By vm debug")
    attach.add_argument("--port", type=int, help="Override KDNET Port; Updates The Database")
    attach.add_argument("--key", help="Override KDNET Key; Updates The Database")
    attach.add_argument("--target-ip", help="KDNET Target Address For A Debugger-Initiated Connection")
    verifier = commands.add_parser("verifier", help="Read Or Configure Driver Verifier On The Target")
    verifier_commands = verifier.add_subparsers(dest="verifier_action", required=True)
    _output(verifier_commands.add_parser("status", help="Show Settings That Apply After The Next Boot"))
    enable = verifier_commands.add_parser("enable", help="Verify Named Drivers From The Next Boot")
    enable.add_argument("drivers", nargs="+", help="Driver Binary Names, Such As srv2.sys")
    options = enable.add_mutually_exclusive_group()
    options.add_argument(
        "--flags", type=lambda value: int(value, 0), default=0x1, help="Option Bits; Default 0x1 Is Special Pool"
    )
    options.add_argument("--standard", action="store_true", help="Use The Standard Option Set")
    _output(enable)
    _output(verifier_commands.add_parser("reset", help="Clear All Settings From The Next Boot"))


def _vm_commands(commands: argparse._SubParsersAction) -> None:
    vm = commands.add_parser("vm", help="Manage Hyper-V VMs On The --host Or --local Hyper-V Host")
    vm_commands = vm.add_subparsers(dest="vm_action", required=True)
    _output(vm_commands.add_parser("list", help="List Virtual Machines"))
    address = vm_commands.add_parser("ip", help="Show Guest Addresses Reported By Hyper-V")
    address.add_argument("name")
    address.add_argument("--wait", type=float, default=0, help="Seconds To Wait For A Routable IPv4 Address")
    _output(address)
    create = vm_commands.add_parser("create", help="Create A VM In A New <root>\\<name> Directory")
    create.add_argument("name")
    create.add_argument("--root", required=True, help="Existing Directory On The Hyper-V Host")
    create.add_argument("--switch", required=True, help="Existing Virtual Switch")
    create.add_argument("--disk", choices=("differencing", "copy", "blank"), default="differencing")
    create.add_argument("--parent", help="Template VHD Or VHDX For Differencing And Copy Disks")
    create.add_argument("--protect-parent", action="store_true", help="Mark A Writable Differencing Parent Read-Only")
    create.add_argument("--disk-size", type=parse_size, help="Blank Disk Size, Such As 64GB")
    create.add_argument("--iso", help="Installer ISO Attached As First Boot Device")
    create.add_argument("--memory", type=parse_size, default=4 * 1024**3, help="Startup Memory, Such As 4GB")
    create.add_argument("--cpus", type=int, default=2)
    create.add_argument("--generation", type=int, choices=(1, 2), default=2)
    create.add_argument("--no-secure-boot", action="store_true", help="Create A Generation 2 VM With Secure Boot Off")
    create.add_argument("--start", action="store_true", help="Start The VM After Creation")
    _output(create)
    for action, text in (("start", "Start A VM"), ("checkpoints", "List Checkpoints"), ("console", "Open VMConnect")):
        command = vm_commands.add_parser(action, help=text)
        command.add_argument("name")
        _output(command)
    stop = vm_commands.add_parser("stop", help="Shut Down A VM")
    stop.add_argument("name")
    stop.add_argument("--turn-off", action="store_true", help="Power Off Immediately Without Guest Shutdown")
    _output(stop)
    remove = vm_commands.add_parser("remove", help="Remove A Stopped VM")
    remove.add_argument("name")
    remove.add_argument("--delete-files", action="store_true", help="Also Delete Its winlabkit-Created Directory")
    _output(remove)
    for action, text in (
        ("checkpoint", "Create A Named Checkpoint"),
        ("restore", "Apply A Checkpoint, Discarding Current State"),
        ("checkpoint-remove", "Delete A Checkpoint"),
    ):
        command = vm_commands.add_parser(action, help=text)
        command.add_argument("name")
        command.add_argument("checkpoint")
        _output(command)
    crashes = vm_commands.add_parser("crashes", help="Show VM Health And Host-Recorded Guest Resets Or Fatal Errors")
    crashes.add_argument("name")
    crashes.add_argument("--since", default="24h", help="ISO 8601 Time Or Relative Duration, Such As 2h")
    _output(crashes)
    copy = vm_commands.add_parser("copy", help="Copy A Local File Into A Guest With Copy-VMFile, No Guest Credentials")
    copy.add_argument("name")
    copy.add_argument("source", type=Path, help="Local File")
    copy.add_argument("destination", help="Full File Path Inside The Guest")
    copy.add_argument("--force", action="store_true", help="Replace An Existing Guest File")
    _output(copy)
    lab = vm_commands.add_parser("lab", help="Create A Lab VM, Install Windows Unattended, And Provision SSH")
    lab.add_argument("name", nargs="?", default=None, help="VM Name; Auto-Generated When Omitted")
    iso_source = lab.add_mutually_exclusive_group(required=True)
    iso_source.add_argument(
        "--edition",
        choices=tuple(MEDIA_PAGES),
        help="Windows Edition To Download Or Use From Cache",
    )
    iso_source.add_argument("--iso", help="Path To An Existing ISO File")
    lab.add_argument("--switch", help="Virtual Switch; Auto-Detects An External Switch When Omitted")
    lab.add_argument("--root", help="Parent Directory For The VM Folder; Default Is The Data Directory")
    lab.add_argument("--memory", type=parse_size, default=4 * 1024**3, help="Startup Memory, Such As 4GB")
    lab.add_argument("--cpus", type=int, default=2)
    lab.add_argument("--disk-size", type=parse_size, default=64 * 1024**3, help="Blank Disk Size, Such As 64GB")
    lab.add_argument("--language", default="en-us", help="ISO Language Tag; Default en-us")
    lab.add_argument("--cache-dir", type=Path, help="Local ISO Cache Directory; Default Is The Application Cache")
    lab.add_argument("--start", action="store_true", help="Start The VM Without Provisioning (Implied By Default)")
    lab.add_argument(
        "--no-provision",
        action="store_true",
        help="Create And Start The VM Without Waiting For Install Or Provisioning",
    )
    lab.add_argument("--admin-password-env", help="Env Var For Administrator Password; Default From Lab Defaults")
    lab.add_argument("--lowpriv-username", default="", help="Low-Privilege Account Name; Default From Lab Defaults")
    lab.add_argument("--lowpriv-password-env", help="Env Var For Low-Privilege Password; Default From Lab Defaults")
    lab.add_argument("--computer-name", help="NetBIOS Name; Default Derived From VM Name")
    lab.add_argument("--timezone", default="UTC", help="Windows Timezone String")
    lab.add_argument("--locale", default="en-US", help="Windows System Locale")
    lab.add_argument(
        "--keep-defender",
        action="store_true",
        help="Leave Windows Defender Enabled; Default Disables It For Lab Use",
    )
    lab.add_argument(
        "--keep-vbs",
        action="store_true",
        help="Leave Virtualization-Based Security Enabled; Default Disables It",
    )
    lab.add_argument("--activate", action="store_true", help="Run MAS Activation After Install")
    lab.add_argument("--activate-method", default="HWID", help="MAS Method (HWID, KMS38, Ohook, TSforge)")
    lab.add_argument(
        "--provision-timeout",
        type=float,
        default=2400,
        help="Total Deadline For Install And Provisioning In Seconds",
    )
    _output(lab)
    provision = vm_commands.add_parser("provision", help="Provision An Existing Running VM Via PowerShell Direct")
    provision.add_argument("name")
    provision.add_argument("--admin-password-env", help="Env Var For Administrator Password")
    provision.add_argument("--lowpriv-username", default="", help="Low-Privilege Account Name")
    provision.add_argument("--lowpriv-password-env", help="Env Var For Low-Privilege Password")
    provision.add_argument("--activate", action="store_true", help="Run MAS Activation")
    provision.add_argument("--activate-method", default="HWID", help="MAS Method")
    provision.add_argument(
        "--provision-timeout",
        type=float,
        default=1800,
        help="Total Deadline For Provisioning In Seconds",
    )
    _output(provision)
    defaults_cmd = vm_commands.add_parser("defaults", help="Manage Lab Credential Defaults")
    defaults_sub = defaults_cmd.add_subparsers(dest="defaults_action", required=True)
    defaults_sub.add_parser("show", help="Show Current Defaults (Passwords Masked)")
    defaults_init = defaults_sub.add_parser("init", help="Set Lab Credential Defaults")
    defaults_init.add_argument("--admin-username", default="Administrator")
    defaults_init.add_argument("--admin-password-env", required=True, help="Env Var Holding Administrator Password")
    defaults_init.add_argument("--lowpriv-username", default="labuser")
    defaults_init.add_argument("--lowpriv-password-env", required=True, help="Env Var Holding Low-Privilege Password")
    defaults_sub.add_parser("reset", help="Remove Custom Defaults And Use Built-In Values")
    debug = vm_commands.add_parser("debug", help="Attach A COM Port To A Host Pipe For Kernel Debugging")
    debug.add_argument("name")
    debug.add_argument("--pipe", required=True, help="Pipe Name Without \\\\.\\pipe\\")
    debug.add_argument("--com-port", type=int, choices=(1, 2), default=1)
    debug.add_argument("--disable-secure-boot", action="store_true", help="Turn Secure Boot Off On A Stopped Gen 2 VM")
    _output(debug)


def _host_commands(commands: argparse._SubParsersAction) -> None:
    hosts = commands.add_parser("host", help="Collect And Show What The Lab Database Knows About Hosts")
    host_commands = hosts.add_subparsers(dest="host_action", required=True)
    collect = host_commands.add_parser("collect", help="Record OS, Patches, Addresses, And Drivers Of The Target")
    collect.add_argument("--driver", action="append", help="Driver To Version And Hash, Such As srv2.sys; Repeatable")
    _output(collect)
    host_commands.add_parser("list", help="List Recorded Hosts")
    show = host_commands.add_parser("show", help="Show Everything Recorded For A Host, Without Secret Values")
    show.add_argument("name")
    _output(show)
    remove = host_commands.add_parser("remove", help="Delete A Host And Its Recorded Facts")
    remove.add_argument("name")


def _tool_commands(commands: argparse._SubParsersAction) -> None:
    tools = commands.add_parser("tools", help="Download Analysis Toolkits Locally And Install Them On Targets")
    tool_commands = tools.add_subparsers(dest="tools_action", required=True)
    fetch = tool_commands.add_parser("fetch", help="Download An Official Toolkit Into The Local Cache")
    fetch.add_argument("toolkit", nargs="?", choices=("sysinternals", "systeminformer"), default="sysinternals")
    fetch.add_argument("--refresh", action="store_true", help="Replace The Cached Copy")
    fetch.add_argument(
        "--arch", choices=("x64", "arm64"), default="x64", help="Sysinternals Suite; x64 Also Serves x86"
    )
    push = tool_commands.add_parser("push", help="Copy A Toolkit To The Target And Verify Its Signatures")
    push.add_argument("toolkit", nargs="?", choices=("sysinternals", "systeminformer"), default="sysinternals")
    push.add_argument(
        "--destination", help="New Directory; Default C:\\Tools\\Sysinternals Or C:\\Tools\\SystemInformer"
    )
    push.add_argument("--file", action="append", help="Sysinternals Only: Push Just This File; Repeatable")
    runner = commands.add_parser(
        "sysinternals", help="Run A Sysinternals Console Tool On The Target, Installing It Once"
    )
    runner.add_argument("tool", help="Base Name, Such As handle, listdlls, sigcheck, pslist")
    runner.add_argument("tool_args", nargs=argparse.REMAINDER, help="Arguments Passed Literally To The Tool")
    runner.add_argument("--tools-dir", default="C:\\Tools\\Sysinternals", help=argparse.SUPPRESS)
    procmon = commands.add_parser("procmon", help="Capture System Activity With Process Monitor")
    procmon_commands = procmon.add_subparsers(dest="procmon_action", required=True)
    start = procmon_commands.add_parser("start", help="Start A Capture That Survives The Session")
    stop = procmon_commands.add_parser("stop", help="Stop The Capture And Retrieve The .pml")
    stop.add_argument("destination", type=Path, help="New Local .pml File")
    for command in (start, stop):
        command.add_argument("--name", default="capture", help="Capture Name, To Run Several Side By Side")
        command.add_argument("--tools-dir", default="C:\\Tools\\Sysinternals", help=argparse.SUPPRESS)
    shares = commands.add_parser("share", help="Create, List, Or Remove SMB Shares And Record Them")
    share_commands = shares.add_subparsers(dest="share_action", required=True)
    create = share_commands.add_parser("create", help="Create A Share With Share And NTFS Permissions")
    create.add_argument("name", help="Share Name")
    create.add_argument("path", help="Folder On The Target; Created When Missing")
    create.add_argument("--full", action="append", default=[], help="Account With Full Share Access; Repeatable")
    create.add_argument("--change", action="append", default=[], help="Account With Change Share Access; Repeatable")
    create.add_argument("--read", action="append", default=[], help="Account With Read Share Access; Repeatable")
    create.add_argument(
        "--ntfs", action="append", default=[], help="Folder Grant ACCOUNT:read|modify|full, Inherited; Repeatable"
    )
    create.add_argument("--description", default="")
    _output(create)
    _output(share_commands.add_parser("list", help="List Non-Administrative Shares"))
    remove_share = share_commands.add_parser("remove", help="Stop Sharing; The Folder Is Kept")
    remove_share.add_argument("name")
    procdump = commands.add_parser(
        "procdump", help="Dump One Process; Installs ProcDump On First Use And Reuses It Afterwards"
    )
    procdump.add_argument("process", help="Process ID, Or Exact Name Matching One Process")
    procdump.add_argument("destination", type=Path, help="New Local .dmp File")
    procdump.add_argument("--type", choices=("mini", "plus", "full"), default="plus", help="ProcDump -mm, -mp, Or -ma")
    procdump.add_argument(
        "--tools-dir", default="C:\\Tools\\Sysinternals", help="Install Directory When None Is Recorded For The Host"
    )
    _output(procdump)


def _ec2_commands(commands: argparse._SubParsersAction) -> None:
    ec2 = commands.add_parser("ec2", help="Manage Lab EC2 Instances With A ~/.aws Profile")
    ec2_commands = ec2.add_subparsers(dest="ec2_action", required=True)
    listing = ec2_commands.add_parser("list", help="List winlabkit-Managed Instances")
    listing.add_argument("--all", dest="include_unmanaged", action="store_true", help="Include Every Instance")
    _output(listing)
    for action, text in (("show", "Show One Instance"), ("reboot", "Reboot An Instance"), ("console", "Read Console")):
        command = ec2_commands.add_parser(action, help=text)
        command.add_argument("instance_id")
        _output(command)
    create = ec2_commands.add_parser("create", help="Launch One Tagged Instance From Existing Resources")
    create.add_argument("name", help="Name Tag")
    create.add_argument("--ami", required=True, help="AMI ID")
    create.add_argument("--type", dest="instance_type", required=True, help="Instance Type, Such As t3.large")
    create.add_argument("--subnet", required=True, help="Existing Subnet ID")
    create.add_argument(
        "--security-group", action="append", required=True, help="Existing Security Group ID; Repeat To Add More"
    )
    create.add_argument("--key-name", help="Existing Key Pair, Needed For Windows Passwords")
    create.add_argument("--user-data", type=Path, help="UTF-8 Launch Script File, At Most 16 KB")
    create.add_argument("--volume-size", type=int, help="Root Volume Size In GiB")
    create.add_argument("--dry-run", action="store_true", help="Only Check Permissions")
    create.add_argument("--wait", action="store_true", help="Wait Until Running Within --timeout")
    _output(create)
    for action, text in (("start", "Start An Instance"), ("terminate", "Terminate A winlabkit Instance")):
        command = ec2_commands.add_parser(action, help=text)
        command.add_argument("instance_id")
        command.add_argument("--wait", action="store_true", help="Wait For The Final State Within --timeout")
        _output(command)
    stop = ec2_commands.add_parser("stop", help="Stop An Instance")
    stop.add_argument("instance_id")
    stop.add_argument("--force", action="store_true", help="Skip The Orderly Guest Shutdown")
    stop.add_argument("--wait", action="store_true", help="Wait Until Stopped Within --timeout")
    _output(stop)
    password = ec2_commands.add_parser("password", help="Decrypt The Windows Administrator Password")
    password.add_argument("instance_id")
    password.add_argument("--key-file", type=Path, required=True, help="Launch Key Pair RSA Private Key")
    passphrase = password.add_mutually_exclusive_group()
    passphrase.add_argument("--key-passphrase-env", help="Environment Variable Holding The Key Passphrase")
    passphrase.add_argument("--ask-key-passphrase", action="store_true", help="Prompt For The Key Passphrase")
    _output(password)


def _mssql_commands(commands: argparse._SubParsersAction) -> None:
    mssql = commands.add_parser("mssql", help="Query And Run Actions On A SQL Server Via mssqlclient-ng")
    mssql.add_argument("--database", help="Initial Database Context")
    mssql.add_argument("--windows-auth", action="store_true", help="Use Windows Authentication")
    mssql.add_argument("--impersonate", action="append", default=[], help="EXECUTE AS Login; Repeat For Cascading")
    mssql.add_argument(
        "--aes-key-env", default=argparse.SUPPRESS, help="Environment Variable Holding A Kerberos AES Key"
    )
    mssql.add_argument("--kerberos", action="store_true", default=argparse.SUPPRESS, help="Use Kerberos Authentication")
    mssql.add_argument("--kdc-host", default=argparse.SUPPRESS, help="Explicit Kerberos KDC Host")
    mssql_commands = mssql.add_subparsers(dest="mssql_action", required=True)
    _output(mssql_commands.add_parser("info", help="Show Server Version, User, And Database"))
    query = mssql_commands.add_parser("query", help="Execute A SQL Query And Print Rows")
    query.add_argument("sql", help="T-SQL Statement")
    _output(query)
    _output(mssql_commands.add_parser("actions", help="List Available mssqlclient-ng Actions"))
    run = mssql_commands.add_parser("run", help="Run A Registered mssqlclient-ng Action")
    run.add_argument("action_name", help="Action Name Or Alias")
    run.add_argument("action_args", nargs="*", help="Arguments For The Action")
    _output(run)


def _media_commands(commands: argparse._SubParsersAction) -> None:
    activate = commands.add_parser("activate", help="Run Microsoft Activation Scripts On The Target")
    activate.add_argument(
        "--method", choices=("HWID", "KMS38", "Ohook", "TSforge"), default="HWID", help="Activation Method"
    )
    _output(activate)
    media = commands.add_parser("media", help="Browse And Download Windows Installation Media")
    media_commands = media.add_subparsers(dest="media_action", required=True)
    media_list = media_commands.add_parser("list", help="List Available ISO Download Links")
    media_list.add_argument(
        "edition",
        choices=(
            "windows-11",
            "windows-10",
            "windows-ltsc",
            "windows-arm",
            "windows-server",
            "windows-8.1",
            "windows-8",
            "windows-7",
        ),
        help="Windows Edition Page",
    )
    media_list.add_argument("--language", help="Filter By Language Tag, Such As en-us")
    _output(media_list)
    media_download = media_commands.add_parser("download", help="Stream-Download An ISO From A Mirror Link")
    media_download.add_argument("url", help="Mirror URL From The list Subcommand")
    media_download.add_argument("destination", type=Path, help="New Local ISO File")
    _output(media_download)
    _output(media_commands.add_parser("cache", help="List Cached ISOs In The Local Image Cache"))
    keys = commands.add_parser("keys", help="Look Up Product Keys From massgrave.dev")
    keys.add_argument("--product", help="Case-Insensitive Substring Filter (e.g. sql, visual, xp)")
    _output(keys)


def _user_commands(commands: argparse._SubParsersAction) -> None:
    user = commands.add_parser("user", help="Manage Local User Accounts On The Target")
    user_commands = user.add_subparsers(dest="user_action", required=True)
    add = user_commands.add_parser("add", help="Create A Local User Account")
    add.add_argument("username", help="Account Name")
    add.add_argument(
        "--password-env", dest="user_password_env", required=True, help="Environment Variable Holding The Password"
    )
    add.add_argument("--full-name", default="", help="Display Name")
    add.add_argument("--description", dest="user_description", default="", help="Account Description")
    add.add_argument("--group", action="append", default=[], help="Local Group To Join; Repeat To Add More")
    add.add_argument("--expire", action="store_true", help="Let The Password Expire Normally")
    _output(add)
    user_list = user_commands.add_parser("list", help="List Local User Accounts")
    _output(user_list)
    remove = user_commands.add_parser("remove", help="Remove A Local User Account")
    remove.add_argument("username", help="Account Name To Remove")
    _output(remove)


def _service_commands(commands: argparse._SubParsersAction) -> None:
    service = commands.add_parser("service", help="Manage Windows Services On The Target")
    service_commands = service.add_subparsers(dest="service_action", required=True)
    svc_list = service_commands.add_parser("list", help="List Services")
    svc_list.add_argument("--filter", help="Case-Insensitive Name Or Display Name Substring")
    svc_list.add_argument(
        "--status",
        choices=("Running", "Stopped", "Paused", "StartPending", "StopPending"),
        help="Show Only Services In This Status",
    )
    _output(svc_list)
    svc_info = service_commands.add_parser("info", help="Show Full Details For One Service")
    svc_info.add_argument("name", help="Service Name")
    _output(svc_info)
    for action, text in (
        ("start", "Start A Service"),
        ("stop", "Stop A Service"),
        ("restart", "Restart A Service"),
    ):
        cmd = service_commands.add_parser(action, help=text)
        cmd.add_argument("name", help="Service Name")
        _output(cmd)


def _applocker_commands(commands: argparse._SubParsersAction) -> None:
    applocker = commands.add_parser("applocker", help="Inspect AppLocker Policy On The Target")
    applocker_commands = applocker.add_subparsers(dest="applocker_action", required=True)
    _output(applocker_commands.add_parser("status", help="Show Service Status, Enforcement Modes, And Rules"))


def _setup_commands(commands: argparse._SubParsersAction) -> None:
    ssh_init = commands.add_parser("ssh-init", help="Install And Configure OpenSSH Server On The Target")
    ssh_init.add_argument("--ssh-port", type=int, default=22, help="TCP Port For sshd; Default 22")
    ssh_init.add_argument("--no-key", action="store_true", help="Skip SSH Key Pair Generation And Deployment")
    _output(ssh_init)
    winrm_init = commands.add_parser("winrm-init", help="Enable WinRM With NTLM Authentication On The Target")
    _output(winrm_init)
    winget_init = commands.add_parser("winget-init", help="Install The Windows Package Manager (winget) On The Target")
    _output(winget_init)
    sudo_init = commands.add_parser(
        "sudo-init",
        help="Enable Windows Native sudo For Inline Elevation (Windows 11 24H2+)",
    )
    sudo_init.add_argument(
        "--mode",
        choices=("inline", "disableInput", "forceNewWindow"),
        default="inline",
        help="sudo Mode; Default inline (Required For Output Capture)",
    )
    _output(sudo_init)
    reboot = commands.add_parser("reboot", help="Restart The Target Machine")
    reboot.add_argument("--force", action="store_true", help="Force Reboot Without Waiting For Applications")
    _output(reboot)


def _tile_commands(commands: argparse._SubParsersAction) -> None:
    tile = commands.add_parser("tile", help="Tile Windows Side By Side For Screenshots")
    tile.add_argument("left", help="Window Title Substring Or Process Name For The Left Half")
    tile.add_argument("right", help="Window Title Substring Or Process Name For The Right Half")
    tile.add_argument(
        "--layout",
        choices=("left-right", "top-bottom"),
        default="left-right",
        help="Arrangement; Default Is Side By Side",
    )
    tile.add_argument("--screen", type=int, help="0-Based Monitor Index; Default Is Primary")
    _output(tile)


def _ioctl_commands(commands: argparse._SubParsersAction) -> None:
    ioctl = commands.add_parser("ioctl", help="Decode And Look Up Windows IOCTL Codes")
    ioctl_commands = ioctl.add_subparsers(dest="ioctl_action", required=True)
    ioctl_decode = ioctl_commands.add_parser("decode", help="Decode An IOCTL Code Into Its Components")
    ioctl_decode.add_argument("code", help="IOCTL Code As Hex (e.g. 0x70000) Or Decimal")
    _output(ioctl_decode)
    ioctl_list = ioctl_commands.add_parser("list", help="List Known IOCTL Constants")
    ioctl_list.add_argument("--device", help="Filter By Device Type Name (e.g. disk, scsi, serial)")
    _output(ioctl_list)
    ioctl_encode = ioctl_commands.add_parser("encode", help="Build An IOCTL Code From Components")
    ioctl_encode.add_argument("device_type", help="Device Type As Hex (e.g. 0x0007)")
    ioctl_encode.add_argument("function", help="Function Code As Hex (e.g. 0x0000)")
    ioctl_encode.add_argument(
        "method", type=int, choices=(0, 1, 2, 3), help="I/O Method (0=Buffered 1=InDirect 2=OutDirect 3=Neither)"
    )
    ioctl_encode.add_argument(
        "access", type=int, choices=(0, 1, 2, 3), help="Access (0=Any 1=Read 2=Write 3=ReadWrite)"
    )
    _output(ioctl_encode)


def build_parser() -> argparse.ArgumentParser:
    """Build the complete command tree.

    Returns:
        A parser that neither opens connections nor reads secrets.
    """
    root = argparse.ArgumentParser(
        prog="winlabkit",
        description="Bounded Windows Connections And Evidence Collection",
        epilog="Remote Host Shortcut: winlabkit HOST [Connection Options] COMMAND",
    )
    root.add_argument("--version", action="version", version=version("winlabkit"))
    root.add_argument("--store", type=Path, help="Explicit Profile Database; Default Is The XDG Data Directory")
    root.add_argument("--profile", help="Saved Profile Name")
    root.add_argument("--debug", action="store_true", help="Enable Debug Logging")
    root.add_argument("--trace", action="store_true", help="Enable Trace Logging")
    root.add_argument("--log-level", choices=LEVELS, help="Explicit Log Level")
    root.add_argument("--jsonl", action="store_true", help="Write Only JSON Lines Records To Standard Output")
    _target_arguments(root)
    _connection_arguments(root)
    aws = root.add_argument_group("AWS", "Credentials come only from the named profile in ~/.aws")
    aws.add_argument("--aws-profile", default="default", help="Profile In ~/.aws; Default Is 'default'")
    aws.add_argument("--region", help="AWS Region; Default Is The Profile's Region")
    commands = root.add_subparsers(dest="action", required=True)
    commands.add_parser("doctor", help="Show This Machine's Platform And Which Interactions It Supports")
    _profile_commands(commands)
    _remote_commands(commands)
    _evidence_commands(commands)
    _debug_commands(commands)
    _vm_commands(commands)
    _ec2_commands(commands)
    _host_commands(commands)
    _tool_commands(commands)
    _mssql_commands(commands)
    _media_commands(commands)
    _ioctl_commands(commands)
    _user_commands(commands)
    _service_commands(commands)
    _applocker_commands(commands)
    _setup_commands(commands)
    _tile_commands(commands)
    return root
