# winlabkit/core/operations/hyperv.py

"""Manage Hyper-V virtual machines through an explicitly selected host session."""

from __future__ import annotations

# Built-in imports
import ipaddress
import math
import os
import re
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options
from ..utils.system import system_binary
from ..utils.validation import remote_path, validate_host, validate_vm_name
from .windows import utc_since

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession

DiskMode = Literal["differencing", "copy", "blank"]
# Integration service IDs are stable while display names are localized.
_GUEST_SERVICE_INTERFACE = "6C09BB55-D683-4DA0-8931-C9BF705F6480"
_GIB = 1024**3


@dataclass(frozen=True, slots=True)
class VmSpec:
    r"""Describe one new VM and the disk it boots from.

    Every location is explicit: winlabkit creates ``<root>\<name>`` (which must
    not exist), never creates virtual switches, and never guesses a template.

    Args:
        name: New VM name.
        root: Existing directory on the Hyper-V host that receives ``<name>``.
        switch: Existing virtual switch to connect the network adapter to.
        mode: ``differencing`` on ``parent`` (fast, small), ``copy`` of
            ``parent`` (independent), or ``blank`` disk of ``disk_size`` bytes.
        parent: Template VHD or VHDX for ``differencing`` and ``copy``.
        iso: Optional installer ISO attached as the first boot device.
        unattend_iso: Optional secondary ISO with ``autounattend.xml``,
            attached as a second DVD drive for unattended installation.
        disk_size: Blank disk size in bytes.
        memory: Startup memory in bytes.
        cpus: Virtual processor count.
        generation: Hyper-V generation, 1 or 2.
        protect_parent: Mark a writable differencing parent read-only instead
            of refusing. Writing to a parent corrupts every child disk.
        secure_boot: Keep Secure Boot on for generation 2 VMs.
        tpm: Add a virtual TPM 2.0 with a local key protector (generation 2
            only); Windows 11 Setup refuses to install without one.
        start: Start the VM after creation.
    """

    name: str
    root: str
    switch: str
    mode: DiskMode = "differencing"
    parent: str | None = None
    iso: str | None = None
    unattend_iso: str | None = None
    disk_size: int | None = None
    memory: int = 4 * _GIB
    cpus: int = 2
    generation: int = 2
    protect_parent: bool = False
    secure_boot: bool = True
    tpm: bool = False
    start: bool = False

    def options(self) -> dict[str, Any]:
        """Validate and serialize the exact request understood by the host script.

        Raises:
            ValueError: A name, path, size, or mode combination is invalid.
        """
        validate_vm_name(self.name)
        validate_vm_name(self.switch)
        remote_path(self.root)
        if self.mode not in ("differencing", "copy", "blank"):
            raise ValueError("Invalid Disk Mode")
        if self.mode == "blank":
            if self.parent is not None:
                raise ValueError("Blank Disks Take No Parent")
            if type(self.disk_size) is not int or not _GIB <= self.disk_size <= 64 * 1024 * _GIB:
                raise ValueError("Blank Disk Size Must Be Between 1 GiB And 64 TiB")
        else:
            if self.parent is None:
                raise ValueError("A Parent Disk Is Required")
            remote_path(self.parent)
            if self.disk_size is not None:
                raise ValueError("Disk Size Applies Only To Blank Disks")
        if self.protect_parent and self.mode != "differencing":
            raise ValueError("Parent Protection Applies Only To Differencing Disks")
        if self.iso is not None:
            remote_path(self.iso)
        if self.unattend_iso is not None:
            remote_path(self.unattend_iso)
        if type(self.memory) is not int or not 512 * 1024**2 <= self.memory <= 12 * 1024 * _GIB:
            raise ValueError("Memory Must Be Between 512 MiB And 12 TiB")
        if type(self.cpus) is not int or not 1 <= self.cpus <= 2048:
            raise ValueError("Processor Count Must Be Between 1 And 2048")
        if self.generation not in (1, 2):
            raise ValueError("Generation Must Be 1 Or 2")
        if not self.secure_boot and self.generation != 2:
            raise ValueError("Secure Boot Applies Only To Generation 2")
        if self.tpm and self.generation != 2:
            raise ValueError("A Virtual TPM Requires Generation 2")
        return {
            "name": self.name,
            "root": self.root,
            "switch": self.switch,
            "mode": self.mode,
            "parent": self.parent,
            "iso": self.iso,
            "unattendIso": self.unattend_iso,
            "diskSize": self.disk_size,
            "memory": self.memory,
            "cpus": self.cpus,
            "generation": self.generation,
            "protectParent": self.protect_parent,
            "secureBoot": self.secure_boot,
            "tpm": self.tpm,
            "start": self.start,
        }


def choose_address(report: dict[str, Any], preferred: str | None = None) -> str:
    """Select the guest address to connect to without guessing between candidates.

    Args:
        report: Result of :meth:`HyperVOperations.addresses`.
        preferred: Explicit address, which must be one the VM reports.

    Returns:
        ``preferred`` when reported, otherwise the single routable IPv4 address.

    Raises:
        ValueError: ``preferred`` is not reported, or several candidates exist.
        RuntimeError: The VM reports no routable IPv4 address.
    """
    reported: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for adapter in report.get("adapters") or []:
        for value in adapter.get("addresses") or []:
            try:
                reported.add(ipaddress.ip_address(value))
            except ValueError:
                continue
    if preferred is not None:
        selected = ipaddress.ip_address(preferred)
        if selected not in reported:
            raise ValueError("Selected Address Is Not Reported By The Virtual Machine")
        return str(selected)
    candidates = sorted(
        str(address)
        for address in reported
        if address.version == 4 and not (address.is_link_local or address.is_loopback or address.is_unspecified)
    )
    if not candidates:
        raise RuntimeError("Virtual Machine Reports No Routable IPv4 Address")
    if len(candidates) > 1:
        raise ValueError("Virtual Machine Reports Several IPv4 Addresses; Select One Explicitly")
    return candidates[0]


class HyperVOperations:
    """Run Hyper-V management on the host reached by an explicitly opened session.

    The session may be local or remote over SSH; the caller owns it. Every
    method addresses virtual machines by exact name and requires Administrator
    rights or Hyper-V Administrators membership on that host.

    Args:
        session: Open PowerShell session on the Hyper-V host.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def _run(self, script: str, **options: Any) -> Any:
        return self.session.powershell_json(ps_options(options) + packaged_script("hyperv_guard") + script)

    def _vm(self, name: str, body: str, **options: Any) -> Any:
        return self._run(body, name=validate_vm_name(name), **options)

    def list_vms(self) -> list[dict[str, Any]]:
        """List every VM on the host with its state and resources.

        https://learn.microsoft.com/powershell/module/hyper-v/get-vm
        """
        rows = self._run(
            "$rows=@(Get-VM|Sort-Object Name|ForEach-Object{ConvertTo-WinlabkitVM $_});"
            "ConvertTo-Json -InputObject $rows -Depth 4 -Compress"
        )
        return rows if isinstance(rows, list) else []

    def list_switches(self) -> list[dict[str, str]]:
        """List every virtual switch on the host.

        https://learn.microsoft.com/powershell/module/hyper-v/get-vmswitch
        """
        rows = self._run(
            "$rows=@(Get-VMSwitch|Sort-Object Name|ForEach-Object{"
            "[pscustomobject]@{name=$_.Name;type=$_.SwitchType.ToString()}});"
            "ConvertTo-Json -InputObject $rows -Depth 2 -Compress"
        )
        return rows if isinstance(rows, list) else []

    def addresses(self, name: str, *, wait: float = 0) -> dict[str, Any]:
        """Report each network adapter and the addresses integration services publish.

        Args:
            name: Exact VM name.
            wait: Seconds to wait for a routable IPv4 address. It must stay below
                the session timeout.
        """
        if not math.isfinite(wait) or not 0 <= wait <= 3600:
            raise ValueError("Address Wait Must Be Between 0 And 3600 Seconds")
        return self._vm(name, packaged_script("hyperv_addresses"), wait=wait)

    def address(self, name: str, *, preferred: str | None = None, wait: float = 0) -> str:
        """Return the one address to connect to, as decided by :func:`choose_address`."""
        return choose_address(self.addresses(name, wait=wait), preferred)

    def create(self, spec: VmSpec) -> dict[str, Any]:
        """Create a VM, its owned directory, and its disk.

        A failure before the VM is complete removes only what this call created.
        """
        return self._run(packaged_script("hyperv_create"), **spec.options())

    def start(self, name: str) -> dict[str, Any]:
        """Start a VM.

        https://learn.microsoft.com/powershell/module/hyper-v/start-vm
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;Start-VM -VM $vm -ErrorAction Stop;"
            "ConvertTo-WinlabkitVM (Get-VM -Id $vm.Id)|ConvertTo-Json -Compress",
        )

    def stop(self, name: str, *, turn_off: bool = False) -> dict[str, Any]:
        """Shut a VM down through the guest, or turn it off immediately.

        https://learn.microsoft.com/powershell/module/hyper-v/stop-vm
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;$a=@{VM=$vm;Force=$true;ErrorAction='Stop'};"
            "if($q.turnOff){$a.TurnOff=$true};Stop-VM @a;"
            "ConvertTo-WinlabkitVM (Get-VM -Id $vm.Id)|ConvertTo-Json -Compress",
            turnOff=bool(turn_off),
        )

    def remove(self, name: str, *, delete_files: bool = False) -> dict[str, Any]:
        """Remove a stopped VM, and optionally the directory winlabkit created for it.

        Files are deleted only for VMs created by :meth:`create`, after proving
        ownership of the directory; see ``scripts/hyperv_remove.ps1``.
        """
        return self._vm(name, packaged_script("hyperv_remove"), deleteFiles=bool(delete_files))

    def checkpoints(self, name: str) -> list[dict[str, Any]]:
        """List a VM's checkpoints, oldest first.

        https://learn.microsoft.com/powershell/module/hyper-v/get-vmsnapshot
        """
        rows = self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;$rows=@(Get-VMSnapshot -VM $vm|Sort-Object CreationTime|ForEach-Object{"
            "[pscustomobject]@{name=$_.Name;id=$_.Id.ToString();createdAt=$_.CreationTime.ToUniversalTime()"
            ".ToString('o');parent=$_.ParentSnapshotName;type=$_.SnapshotType.ToString()}});"
            "ConvertTo-Json -InputObject $rows -Compress",
        )
        return rows if isinstance(rows, list) else []

    def checkpoint(self, name: str, checkpoint: str) -> dict[str, Any]:
        """Create a uniquely named checkpoint.

        https://learn.microsoft.com/powershell/module/hyper-v/checkpoint-vm
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;"
            "if(@(Get-VMSnapshot -VM $vm -Name $q.checkpoint -ErrorAction SilentlyContinue).Count)"
            "{throw 'winlabkit: Checkpoint Already Exists'};"
            "Checkpoint-VM -VM $vm -SnapshotName $q.checkpoint -ErrorAction Stop;"
            "[pscustomobject]@{name=$vm.Name;checkpoint=$q.checkpoint}|ConvertTo-Json -Compress",
            checkpoint=validate_vm_name(checkpoint),
        )

    def restore(self, name: str, checkpoint: str) -> dict[str, Any]:
        """Apply a checkpoint, discarding the VM's current state.

        https://learn.microsoft.com/powershell/module/hyper-v/restore-vmsnapshot
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;$c=Get-WinlabkitCheckpoint $vm $q.checkpoint;"
            "Restore-VMSnapshot -VMSnapshot $c -Confirm:$false -ErrorAction Stop;"
            "ConvertTo-WinlabkitVM (Get-VM -Id $vm.Id)|ConvertTo-Json -Compress",
            checkpoint=validate_vm_name(checkpoint),
        )

    def remove_checkpoint(self, name: str, checkpoint: str) -> dict[str, Any]:
        """Delete one checkpoint and merge its disk changes.

        https://learn.microsoft.com/powershell/module/hyper-v/remove-vmsnapshot
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;$c=Get-WinlabkitCheckpoint $vm $q.checkpoint;"
            "Remove-VMSnapshot -VMSnapshot $c -ErrorAction Stop;"
            "[pscustomobject]@{name=$vm.Name;removed=$q.checkpoint}|ConvertTo-Json -Compress",
            checkpoint=validate_vm_name(checkpoint),
        )

    def crash_report(self, name: str, *, since: str = "24h") -> dict[str, Any]:
        """Report a VM's health and the host's record of guest resets and fatal errors.

        Works while the guest is unreachable. A guest stopped in a kernel
        debugger shows a heartbeat without communication. Events come from the
        host's ``Microsoft-Windows-Hyper-V-Worker-Admin`` log and are matched on
        the VM ID; error codes are extracted when the guest reported them.

        Args:
            name: Exact VM name.
            since: ISO 8601 instant or relative duration such as ``24h``.
        """
        return self._vm(
            name,
            "$vm=Get-WinlabkitVM $q.name;$id=$vm.Id.ToString();"
            "$events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Hyper-V-Worker-Admin';"
            "StartTime=[DateTime]::Parse($q.since).ToUniversalTime()} -MaxEvents 2000 -ErrorAction SilentlyContinue|"
            "Where-Object{$_.Message -match [regex]::Escape($id) -and ($_.Level -le 2 -or $_.Id -eq 18514)}|ForEach-Object{"
            "$codes=@([regex]::Matches($_.Message,'0x[0-9a-fA-F]+')|ForEach-Object{$_.Value.ToLowerInvariant()});"
            "[pscustomobject]@{time=$_.TimeCreated.ToUniversalTime().ToString('o');id=$_.Id;level=$_.LevelDisplayName;"
            "reset=($_.Id -eq 18514);errorCodes=$codes}});"
            "[pscustomobject]@{name=$vm.Name;state=$vm.State.ToString();heartbeat=[string]$vm.Heartbeat;"
            "uptimeSeconds=[int64]$vm.Uptime.TotalSeconds;events=@($events|Sort-Object time)}|ConvertTo-Json -Depth 4 -Compress",
            since=utc_since(since),
        )

    def copy_to_guest(self, name: str, source: Path, destination: str, *, force: bool = False) -> dict[str, Any]:
        """Copy a local file into a guest through Hyper-V integration services, without guest credentials.

        ``Copy-VMFile`` only copies from the host into the guest and needs the
        VM's Guest Service Interface enabled. The file is staged on the host
        first and the stage is removed afterwards.
        https://learn.microsoft.com/powershell/module/hyper-v/copy-vmfile

        Args:
            name: Exact VM name.
            source: Local file.
            destination: Full file path inside the guest; missing folders are created.
            force: Replace an existing guest file.
        """
        validate_vm_name(name)
        target = remote_path(destination)
        source = source.expanduser()
        if not source.is_file():
            raise ValueError("Source Is Not A File")
        stage = remote_path(
            self.session.powershell_json(
                "[pscustomobject]@{path=(Join-Path ([IO.Path]::GetTempPath()) "
                "('winlabkit-'+[guid]::NewGuid().ToString('N')))}|ConvertTo-Json -Compress"
            )["path"]
        )
        try:
            self.session.put(source, stage)
            return self._vm(
                name,
                "$vm=Get-WinlabkitVM $q.name;"
                "$gsi=Get-VMIntegrationService -VM $vm|Where-Object{$_.Id -like ('*\\'+$q.service)};"
                "if(-not $gsi -or -not $gsi.Enabled){throw 'winlabkit: Guest Service Interface Is Disabled For This VM'};"
                "$a=@{VM=$vm;SourcePath=$q.stage;DestinationPath=$q.destination;FileSource='Host';"
                "CreateFullPath=$true;ErrorAction='Stop'};if($q.force){$a.Force=$true};Copy-VMFile @a;"
                "[pscustomobject]@{name=$vm.Name;destination=$q.destination;bytes=(Get-Item -LiteralPath $q.stage).Length}"
                "|ConvertTo-Json -Compress",
                stage=stage,
                destination=target,
                force=bool(force),
                service=_GUEST_SERVICE_INTERFACE,
            )
        finally:
            self.session.powershell(
                ps_options({"path": stage}) + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
            )

    def configure_debug_port(
        self, name: str, pipe: str, *, port: int = 1, disable_secure_boot: bool = False
    ) -> dict[str, Any]:
        r"""Connect a VM COM port to a host named pipe for serial kernel debugging.

        Pair it with :meth:`KernelDebugOperations.enable` using
        :class:`KernelDebugSerial` inside the guest, then attach WinDbg to the pipe.

        Args:
            name: Exact VM name.
            pipe: Pipe name without the ``\\.\pipe\`` prefix.
            port: COM port number, 1 or 2.
            disable_secure_boot: Turn Secure Boot off on a stopped generation 2
                VM. Without it, Secure Boot causes a refusal.
        """
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", pipe):
            raise ValueError("Invalid Pipe Name")
        if port not in (1, 2):
            raise ValueError("COM Port Must Be 1 Or 2")
        return self._vm(
            name, packaged_script("hyperv_debug"), pipe=pipe, port=port, disableSecureBoot=bool(disable_secure_boot)
        )


def open_console(server: str, name: str) -> None:
    """Open the Hyper-V Virtual Machine Connection window for one VM.

    ``vmconnect.exe <server> <name>`` authenticates as the current Windows user,
    so a remote ``server`` must trust this account directly; SSH credentials are
    not used. The window is left running.

    Args:
        server: ``localhost`` or the Hyper-V host name.
        name: Exact VM name.

    Raises:
        ValueError: This machine is not Windows or an argument is invalid.
        FileNotFoundError: Virtual Machine Connection is not installed.
    """
    if os.name != "nt":
        raise ValueError("The Virtual Machine Console Requires Windows")
    validate_host(server)
    validate_vm_name(name)
    executable = system_binary("vmconnect.exe")
    if not executable.is_file():
        raise FileNotFoundError("Virtual Machine Connection Is Not Installed")
    subprocess.Popen([str(executable), server, name], close_fds=True)
