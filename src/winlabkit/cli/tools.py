# winlabkit/cli/tools.py

"""Fetch Sysinternals locally, install it on targets, and capture process dumps."""

from __future__ import annotations

# Built-in imports
import re
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..core.operations.dumps import ProcessDumps
from ..core.operations.tracing import CONSOLE_TOOLS, ProcessMonitor, run_program
from ..core.operations.transfer import FolderTransfer
from ..core.platform import normalize_architecture
from ..core.store import ProfileStore, store_path
from ..core.sysinternals import fetch_suite, suite_directory, tool_binary
from ..core.systeminformer import arch_directory, cached_release, fetch_release
from ..core.utils.powershell import ps_options
from ..core.utils.validation import remote_path
from .targets import open_target

if TYPE_CHECKING:
    import argparse

    from .output import Output
    from .targets import Target

_MICROSOFT = "Microsoft Corporation"
_WINSIDER = "Winsider Seminars & Solutions Inc."
# Every top-level executable must carry a valid signature from the expected publisher;
# anything else removes the pushed folder.
_VERIFY = (
    "$bad=@(Get-ChildItem -LiteralPath $q.path -Filter *.exe -File|Where-Object{"
    "$s=Get-AuthenticodeSignature -LiteralPath $_.FullName;"
    "$s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -ne $q.signer});"
    "if($bad.Count){Remove-Item -LiteralPath $q.path -Recurse -Force;"
    "throw 'operation: Files Without A Valid Publisher Signature Were Removed'};"
    "[pscustomobject]@{computerName=$env:COMPUTERNAME;files=@(Get-ChildItem -LiteralPath $q.path -File).Count}"
    "|ConvertTo-Json -Compress"
)
_PROBE = (
    "[pscustomobject]@{computerName=$env:COMPUTERNAME;"
    "architecture=if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}}"
    "|ConvertTo-Json -Compress"
)


def _probe(args: argparse.Namespace, target: Target) -> tuple[str, str]:
    """Return the target's host name, recorded in the database, and its architecture."""
    probe = target.session.powershell_json(_PROBE)
    architecture = normalize_architecture(str(probe.get("architecture") or ""))
    with ProfileStore(store_path(args.store)) as store:
        name = store.ensure_host(
            str(probe["computerName"]), kind=target.host_kind, address=target.address, vm=target.vm
        )
        if args.profile:
            store.link_profile(args.profile, name)
    return name, architecture


def _cached_suite(args: argparse.Namespace, architecture: str) -> Path:
    """Return the local suite for an architecture, downloading it on first use."""
    directory = suite_directory(architecture)
    if not directory.is_dir():
        fetch_suite(architecture=architecture, timeout=max(args.timeout, 600))
    return directory


def run_tools(args: argparse.Namespace, out: Output) -> int:
    """Download a toolkit into the cache, or push the build matching the target's architecture."""
    timeout = max(args.timeout, 600)
    if args.tools_action == "fetch":
        if args.toolkit == "systeminformer":
            out.result(fetch_release(refresh=args.refresh, timeout=timeout))
        else:
            out.result(fetch_suite(architecture=args.arch, refresh=args.refresh, timeout=timeout))
        return 0
    if args.toolkit == "systeminformer":
        return _push_systeminformer(args, out)
    destination = args.destination or "C:\\Tools\\Sysinternals"
    with open_target(args) as target, tempfile.TemporaryDirectory(prefix="winlabkit-") as scratch:
        name, architecture = _probe(args, target)
        suite = _cached_suite(args, architecture)
        source = suite
        if args.file:
            source = Path(scratch) / "selected"
            source.mkdir()
            for file in args.file:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", file) or not (suite / file).is_file():
                    raise ValueError("Unknown Sysinternals File")
                shutil.copy2(suite / file, source / file)
        pushed = FolderTransfer(target.session).push(source, destination, max_bytes=args.max_bytes)
        verified = target.session.powershell_json(
            ps_options({"path": pushed["destination"], "signer": _MICROSOFT}) + _VERIFY
        )
    with ProfileStore(store_path(args.store)) as store:
        store.record_tool(name, "sysinternals", pushed["destination"], int(verified["files"]))
    out.result(pushed | {"signaturesVerified": True, "host": name, "architecture": architecture})
    return 0


def _push_systeminformer(args: argparse.Namespace, out: Output) -> int:
    """Copy the portable System Informer build for the target architecture; it is never started here.

    Starting System Informer loads its kernel driver, which changes the system
    under test, so winlabkit only installs it for interactive use.
    """
    release = cached_release()
    if release is None:
        fetch_release(timeout=max(args.timeout, 600))
        release = cached_release()
    if release is None:
        raise ValueError("System Informer Is Not Downloaded")
    destination = args.destination or "C:\\Tools\\SystemInformer"
    with open_target(args) as target:
        name, architecture = _probe(args, target)
        pushed = FolderTransfer(target.session).push(
            arch_directory(release, architecture), destination, max_bytes=args.max_bytes
        )
        verified = target.session.powershell_json(
            ps_options({"path": pushed["destination"], "signer": _WINSIDER}) + _VERIFY
        )
    with ProfileStore(store_path(args.store)) as store:
        store.record_tool(name, "systeminformer", pushed["destination"], int(verified["files"]))
    out.result(
        pushed | {"signaturesVerified": True, "host": name, "architecture": architecture, "release": release.name}
    )
    return 0


def run_sysinternals(args: argparse.Namespace, out: Output) -> int:
    """Run one read-only Sysinternals console tool on the target and return its output."""
    if args.tool not in CONSOLE_TOOLS:
        raise ValueError("Only Read-Only Sysinternals Console Tools Can Run Remotely")
    with open_target(args) as target:
        tool = ensure_sysinternals(args, target, args.tool)
        return out.process(run_program(target.session, tool["path"], list(args.tool_args), max_output=args.max_output))


def run_procmon(args: argparse.Namespace, out: Output) -> int:
    """Start a Process Monitor capture, or stop it and retrieve the ``.pml``."""
    with open_target(args) as target:
        tool = ensure_sysinternals(args, target, "procmon")
        monitor = ProcessMonitor(target.session)
        if args.procmon_action == "start":
            out.result(monitor.start(tool["path"], args.name) | {"procmon": tool["path"]})
            return 0
        capture = monitor.stop(tool["path"], args.destination, args.name, max_bytes=args.max_bytes)
    with ProfileStore(store_path(args.store)) as store:
        store.record_capture(tool["host"], "procmon", capture)
    out.result(capture)
    return 0


def ensure_sysinternals(args: argparse.Namespace, target: Target, tool: str) -> dict[str, Any]:
    """Make one Sysinternals tool available on the target, installing it only once.

    The binary matching the target architecture is chosen (for example
    ``procdump64.exe`` on x64). The install directory recorded for the host is
    reused while the binary is still there; otherwise the binary is copied
    from the local cache (downloaded first when missing), its signature is
    verified, and the directory is recorded for next time.

    Args:
        args: Parsed arguments with ``store``, ``profile``, ``tools_dir``, and limits.
        target: Open target.
        tool: Base tool name such as ``procdump``.

    Returns:
        ``host``, ``architecture``, remote ``path``, and whether it was ``installed`` now.
    """
    if not re.fullmatch(r"[a-z0-9]{1,32}", tool):
        raise ValueError("Unknown Sysinternals Tool")
    name, architecture = _probe(args, target)
    binary = tool_binary(tool, architecture)
    if binary is None:
        _cached_suite(args, architecture)
        binary = tool_binary(tool, architecture)
    if binary is None:
        raise ValueError("The Sysinternals Suite Has No Binary For This Tool And Architecture")
    with ProfileStore(store_path(args.store)) as store:
        directory = store.tool_path(name, "sysinternals") or remote_path(args.tools_dir)
    remote = f"{directory.rstrip(chr(92))}\\{binary.name}"
    present = target.session.powershell_json(
        ps_options({"path": remote})
        + "[pscustomobject]@{present=(Test-Path -LiteralPath $q.path -PathType Leaf)}|ConvertTo-Json -Compress"
    )
    result = {"host": name, "architecture": architecture, "path": remote, "installed": False}
    if present.get("present"):
        return result
    target.session.powershell(
        ps_options({"path": directory}) + "New-Item -ItemType Directory -Path $q.path -Force|Out-Null"
    )
    target.session.put(binary, remote, max_bytes=args.max_bytes)
    verified = target.session.powershell_json(ps_options({"path": directory, "signer": _MICROSOFT}) + _VERIFY)
    with ProfileStore(store_path(args.store)) as store:
        store.record_tool(name, "sysinternals", directory, int(verified["files"]))
    return result | {"installed": True}


def run_procdump(args: argparse.Namespace, out: Output) -> int:
    """Dump one process, installing the matching ProcDump on the target the first time only."""
    with open_target(args) as target:
        tool = ensure_sysinternals(args, target, "procdump")
        dump = ProcessDumps(target.session).minidump(
            args.process, args.destination, dump_type=args.type, procdump=tool["path"], max_bytes=args.max_bytes
        )
    with ProfileStore(store_path(args.store)) as store:
        store.record_dump(tool["host"], dump)
    out.result(
        dump | {"procdump": tool["path"], "procdumpInstalled": tool["installed"], "architecture": tool["architecture"]},
        args.output,
    )
    return 0
