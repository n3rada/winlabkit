# winlabkit/core/operations/debugging.py

"""Configure Windows kernel debugging on any target reached by a PowerShell session."""

from __future__ import annotations

# Built-in imports
import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from ..transports.base import PowerShellSession

# Serial rates accepted by the Windows kernel debugger transport.
BAUD_RATES = (9600, 19200, 38400, 57600, 115200)


@dataclass(frozen=True, slots=True)
class KernelDebugNet:
    """Describe KDNET network debugging toward one debugger host.

    Values follow Microsoft's manual KDNET setup: the key is four base-36
    values of up to 13 characters separated by periods, and ports 50000-50039
    are recommended from the allowed 49152-65535 range.
    https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection

    Args:
        host_ip: IPv4 or IPv6 address of the computer running WinDbg.
        port: Debugger port on that host.
        key: Optional explicit key; otherwise reuse the target's current key,
            generating one only when none is configured.
        bus_params: Optional decimal ``bus.device.function`` of the debugging
            NIC. Otherwise use the target's route to the debugger host.
        allow_shared_nic: Explicitly permit a NIC that carries a default route.
        dhcp: Let KDNET obtain its own address using DHCP, with APIPA fallback.
            Independent of the Windows NIC's IPv4 configuration.
    """

    host_ip: str
    port: int = 50000
    key: str = field(default="", repr=False)
    bus_params: str = ""
    allow_shared_nic: bool = False
    dhcp: bool = True

    def options(self) -> dict[str, Any]:
        """Validate and serialize the BCDEdit values.

        Raises:
            ValueError: The address, port, key, or bus parameters are invalid.
        """
        address = ipaddress.ip_address(self.host_ip)
        if type(self.port) is not int or not 49152 <= self.port <= 65535:
            raise ValueError("KDNET Port Must Be Between 49152 And 65535")
        if self.key and not re.fullmatch(r"[0-9a-z]{1,13}(?:\.[0-9a-z]{1,13}){3}", self.key):
            raise ValueError("KDNET Key Must Be Four Base-36 Values Separated By Periods")
        if self.bus_params and not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", self.bus_params):
            raise ValueError("Bus Parameters Must Be bus.device.function")
        if type(self.allow_shared_nic) is not bool:
            raise ValueError("Invalid Shared NIC Option")
        if type(self.dhcp) is not bool:
            raise ValueError("Invalid KDNET DHCP Option")
        return {
            "mode": "net",
            "hostIp": str(address),
            "port": self.port,
            "key": self.key,
            "busParams": self.bus_params,
            "allowSharedNic": self.allow_shared_nic,
            "dhcp": self.dhcp,
        }


@dataclass(frozen=True, slots=True)
class KernelDebugSerial:
    """Describe serial kernel debugging, such as a Hyper-V COM port pipe.

    Args:
        debug_port: COM port number inside the target.
        baud_rate: Serial speed; one of :data:`BAUD_RATES`.
    """

    debug_port: int = 1
    baud_rate: int = 115200

    def options(self) -> dict[str, Any]:
        """Validate and serialize the BCDEdit values."""
        if type(self.debug_port) is not int or not 1 <= self.debug_port <= 255:
            raise ValueError("Debug Port Must Be Between 1 And 255")
        if self.baud_rate not in BAUD_RATES:
            raise ValueError("Unsupported Baud Rate")
        return {"mode": "serial", "debugPort": self.debug_port, "baudRate": self.baud_rate}


class KernelDebugOperations:
    """Read and change boot-time kernel debugging on the session's target.

    Changes take effect after the target restarts; this class never restarts
    it. Enabling refuses while Secure Boot is on or BitLocker protects the
    system volume instead of weakening either feature. Requires an elevated
    account on the target.

    Args:
        session: Open PowerShell session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def _run(self, options: dict[str, Any]) -> dict[str, Any]:
        if options["mode"] not in ("status", "network"):
            options = {**options, "repairScript": packaged_script("network_restore")}
        return self.session.powershell_json(
            ps_options(options)
            + packaged_script("network_helpers")
            + packaged_script("network_inventory")
            + packaged_script("kernel_debug_network")
            + packaged_script("kernel_debug_addressing")
            + packaged_script("kernel_debug_repair")
            + packaged_script("kernel_debug_cleanup")
            + packaged_script("kernel_debug")
        )

    def network(self, host_ip: str, *, bus_params: str = "") -> dict[str, Any]:
        """Read the selected NIC's addresses, routes, DNS, and PCI identity.

        Args:
            host_ip: WinDbg address used for the target's route lookup.
            bus_params: Optional explicit PCI NIC location.

        Returns:
            A network snapshot without changing BCD or network settings.
        """
        return self._run({**KernelDebugNet(host_ip, bus_params=bus_params).options(), "mode": "network"})

    def status(self) -> dict[str, Any]:
        """Return the debug flag, debugger settings without the key, and blockers."""
        return self._run({"mode": "status"})

    def configure_network(self, *, bus_params: str = "") -> dict[str, Any]:
        """Match the configured dedicated NIC to management IPv4 addressing.

        DHCP management selects DHCP. Static management selects the next usable
        address in its subnet after ping, ARP, and duplicate-address checks.
        The Windows NIC receives no default gateway. Leaves KDNET's independent
        BCD address mode unchanged. Saves desktop recovery before changing
        settings and never restarts the target.

        Args:
            bus_params: Optional PCI location; must match the configured KDNET NIC.

        Returns:
            Debug status, the original NIC snapshot, and the applied address plan.

        Raises:
            ValueError: The PCI location is invalid.
        """
        options = KernelDebugNet("127.0.0.1", bus_params=bus_params).options()
        return self._run({**options, "mode": "configure-network"})

    def enable(self, settings: KernelDebugNet | KernelDebugSerial) -> dict[str, Any]:
        """Configure the debugger transport and turn kernel debugging on.

        Returns:
            The new status. For KDNET, ``key`` holds the key WinDbg needs,
            ``network`` holds the original NIC configuration, and
            ``repairScript`` names the manual recovery script on the desktop.

        Raises:
            ValueError: The settings are invalid.
        """
        return self._run(settings.options())

    def disable(self) -> dict[str, Any]:
        """Turn kernel debugging off, leaving the transport settings in place."""
        return self._run({"mode": "off"})

    def listen(self, *, dhcp: bool | None = None) -> dict[str, Any]:
        """Let a debugger initiate KDNET using the existing key and port.

        Requires an existing KDNET configuration. Removes the fixed debugger
        address without changing the NIC or key. The debugger
        must specify ``target=<KDNET address>``. Changes require a restart.

        Args:
            dhcp: Optional KDNET DHCP setting. None preserves the current mode.

        Raises:
            ValueError: The DHCP selection is invalid.
        """
        if dhcp is not None and type(dhcp) is not bool:
            raise ValueError("Invalid KDNET DHCP Option")
        return self._run({"mode": "listen", "dhcp": dhcp})

    def cleanup(self) -> dict[str, Any]:
        """Remove unused KDNET adapters while kernel debugging is off.

        Refuses active or unidentified interfaces. Retains the BCD transport
        configuration and key; never restarts the target.
        """
        return self._run({"mode": "cleanup"})

    def repair_script(self) -> dict[str, Any]:
        """Save current static network settings in a desktop recovery script.

        The script disables kernel debugging for the next boot unless run with
        ``-KeepDebugging``, then restores saved settings to matching adapters.
        Creating it does not alter BCD or network settings.
        """
        return self._run({"mode": "repair"})


def windbg_executable() -> Path:
    """Return the WinDbg app execution alias for the current user.

    Raises:
        FileNotFoundError: WinDbg from the Microsoft Store is not installed.
    """
    local = os.environ.get("LOCALAPPDATA", "")
    base = Path(local) if local and Path(local).is_absolute() else Path.home() / "AppData/Local"
    executable = base / "Microsoft/WindowsApps/WinDbgX.exe"
    if not executable.exists():
        raise FileNotFoundError("WinDbg Is Not Installed")
    return executable


def launch_windbg(
    *, port: int | None = None, key: str | None = None, pipe: str | None = None, target_ip: str | None = None
) -> list[str]:
    r"""Start WinDbg waiting for a KDNET target or attached to a Hyper-V COM pipe.

    Arguments follow ``windbg -k net:port=<n>,key=<key>`` and
    ``-k com:pipe,port=\\.\pipe\<name>,resets=0,reconnect``. The process is
    started without a shell and left running. The KDNET key appears on WinDbg's
    command line, which other local processes can read.

    Returns:
        The argument list without the key, for display.

    Raises:
        ValueError: Neither a complete KDNET pair nor a pipe was given, or a value is invalid.
    """
    if os.name != "nt":
        raise ValueError("WinDbg Requires Windows")
    if pipe is not None:
        if target_ip is not None:
            raise ValueError("A Serial Connection Cannot Select A KDNET Address")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", pipe):
            raise ValueError("Invalid Pipe Name")
        connection = f"com:pipe,port=\\\\.\\pipe\\{pipe},resets=0,reconnect"
        shown = connection
    else:
        KernelDebugNet("127.0.0.1", port or 0, key or "").options()
        if not key:
            raise ValueError("No KDNET Key Is Stored For This Host")
        connection = f"net:port={port},key={key}"
        shown = f"net:port={port},key=<stored>"
        if target_ip is not None:
            address = str(ipaddress.ip_address(target_ip))
            connection += f",target={address}"
            shown += f",target={address}"
    executable = windbg_executable()
    subprocess.Popen([str(executable), "-k", connection], close_fds=True)
    return [str(executable), "-k", shown]


# Driver Verifier option bits, from the verifier.exe /flags table.
SPECIAL_POOL = 0x1
_DRIVER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.sys", re.IGNORECASE)


class DriverVerifierOperations:
    """Read and change Driver Verifier settings on the session's target.

    Settings apply after the next boot; this class never restarts the target.
    Special Pool (:data:`SPECIAL_POOL`) places each verified allocation on its
    own page so a use-after-free faults on the first stale access. Requires an
    elevated account on the target.
    https://learn.microsoft.com/windows-hardware/drivers/devtest/verifier-command-line

    Args:
        session: Open PowerShell session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def _run(self, options: dict[str, Any]) -> dict[str, Any]:
        return self.session.powershell_json(ps_options(options) + packaged_script("driver_verifier"))

    def status(self) -> dict[str, Any]:
        """Return the options and drivers that apply after the next boot."""
        return self._run({"mode": "status"})

    def enable(self, drivers: tuple[str, ...], *, flags: int = SPECIAL_POOL, standard: bool = False) -> dict[str, Any]:
        """Verify exactly the named drivers with the given options from the next boot.

        Args:
            drivers: Driver binary names such as ``srv2.sys``; no wildcards.
            flags: Option bits for ``/flags``; ignored when ``standard`` is set.
            standard: Use Microsoft's standard option set instead of ``flags``.

        Raises:
            ValueError: A driver name or the flags are invalid.
        """
        if not drivers or len(drivers) > 64 or any(not _DRIVER.fullmatch(name) for name in drivers):
            raise ValueError("Drivers Must Be One To 64 Binary Names Such As srv2.sys")
        if not standard and (type(flags) is not int or not 1 <= flags <= 0xFFFFFFFF):
            raise ValueError("Verifier Flags Must Be Between 0x1 And 0xFFFFFFFF")
        return self._run({"mode": "enable", "drivers": list(drivers), "flags": flags, "standard": standard})

    def reset(self) -> dict[str, Any]:
        """Clear all Driver Verifier settings from the next boot."""
        return self._run({"mode": "reset"})
