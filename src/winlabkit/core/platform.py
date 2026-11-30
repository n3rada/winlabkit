# winlabkit/core/platform.py

"""Describe the machine winlabkit runs on and which interactions it supports."""

from __future__ import annotations

# Built-in imports
import os
import platform
from dataclasses import dataclass
from functools import cache
from pathlib import Path

# Local application/library specific imports
from .utils.system import system_binary

_ARCHITECTURES = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64", "x86": "x86", "i386": "x86"}


def normalize_architecture(value: str) -> str:
    """Map OS architecture names such as ``AMD64`` or ``aarch64`` to ``x64``, ``arm64``, or ``x86``."""
    try:
        return _ARCHITECTURES[value.strip().lower()]
    except KeyError:
        raise ValueError("Unsupported Architecture") from None


@dataclass(frozen=True, slots=True)
class LocalPlatform:
    """Capabilities of the local machine, detected from files only, without starting processes.

    Args:
        system: ``Windows``, ``Linux``, or ``Darwin``.
        release: Operating system release.
        architecture: ``x64``, ``arm64``, or ``x86``.
        hyperv: The Hyper-V management service is installed (Windows only).
        vmconnect: Virtual Machine Connection is installed.
        windbg: WinDbg from the Microsoft Store is installed.
        aws_files: A ``~/.aws`` credentials or config file exists.
        sudo: Windows native ``sudo.exe`` is installed (Windows 11 build 26045+).
        sudo_mode: Configured sudo mode: 0 = disabled, 1 = new window,
            2 = input disabled, 3 = inline. ``None`` if sudo is not installed
            or the registry key is unreadable.
    """

    system: str
    release: str
    architecture: str
    hyperv: bool
    vmconnect: bool
    windbg: bool
    aws_files: bool
    sudo: bool = False
    sudo_mode: int | None = None

    @property
    def windows(self) -> bool:
        """Return whether this machine runs Windows."""
        return self.system == "Windows"

    @property
    def sudo_inline(self) -> bool:
        """Return whether ``sudo`` is configured for inline elevation."""
        return self.sudo and self.sudo_mode == 3

    def capabilities(self) -> dict[str, bool]:
        """Return which winlabkit interactions this machine supports."""
        return {
            "ssh": True,
            "smb": True,
            "ldap": True,
            "ec2": self.aws_files,
            "local": self.windows,
            "hypervLocal": self.windows and self.hyperv,
            "powershellDirect": self.windows and self.hyperv,
            "copyVmFile": self.windows and self.hyperv,
            "vmConsole": self.windows and self.vmconnect,
            "windbgAttach": self.windows and self.windbg,
            "sudo": self.sudo_inline,
        }


def _detect_sudo() -> tuple[bool, int | None]:
    r"""Check whether Windows native ``sudo`` is installed and its configured mode.

    The ``Enabled`` DWORD under ``HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo``
    controls the mode: 0 = disabled, 1 = new window, 2 = input disabled, 3 = inline.

    Returns:
        A tuple of ``(installed, mode)`` where ``mode`` is ``None`` when sudo is
        absent or the registry key cannot be read.

    References:
        https://learn.microsoft.com/windows/sudo/
    """
    if not system_binary("sudo.exe").is_file():
        return False, None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo") as key:
            value, kind = winreg.QueryValueEx(key, "Enabled")
            if kind == winreg.REG_DWORD:
                return True, int(value)
    except (OSError, ValueError):
        pass
    return True, None


@cache
def detect() -> LocalPlatform:
    """Detect the local platform once per process."""
    windows = platform.system() == "Windows"
    local = os.environ.get("LOCALAPPDATA", "")
    apps = (
        Path(local) if local and Path(local).is_absolute() else Path.home() / "AppData/Local"
    ) / "Microsoft/WindowsApps"
    try:
        architecture = normalize_architecture(platform.machine())
    except ValueError:
        architecture = platform.machine().lower()
    sudo_installed, sudo_mode = _detect_sudo() if windows else (False, None)
    return LocalPlatform(
        system=platform.system(),
        release=platform.release(),
        architecture=architecture,
        hyperv=windows and system_binary("vmms.exe").is_file(),
        vmconnect=windows and system_binary("vmconnect.exe").is_file(),
        windbg=windows and (apps / "WinDbgX.exe").exists(),
        aws_files=(Path.home() / ".aws/credentials").is_file() or (Path.home() / ".aws/config").is_file(),
        sudo=sudo_installed,
        sudo_mode=sudo_mode,
    )


def require(capability: str) -> None:
    """Raise ``ValueError`` when this machine does not support ``capability``.

    Args:
        capability: A key of :meth:`LocalPlatform.capabilities`.
    """
    local = detect()
    if not local.capabilities().get(capability, False):
        raise ValueError(f"This {local.system} {local.architecture} Machine Does Not Support {capability}")
