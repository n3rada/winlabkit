# winlabkit/core/operations/ssh_setup.py

"""Bootstrap OpenSSH Server, winget, and sudo on a Windows target."""

from __future__ import annotations

# Built-in imports
import os
from typing import TYPE_CHECKING, Any

# External library imports
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Local application/library specific imports
from ..config import app_directory
from ..utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession


def generate_host_key(hostname: str) -> tuple[Path, str]:
    """Generate an Ed25519 key pair for passwordless SSH to a target host.

    The private key is stored under ``<XDG data>/winlabkit/keys/`` with
    owner-only permissions. If a key already exists for the hostname it is
    reused, not overwritten.

    Args:
        hostname: Target host name or profile name used to derive the file name.

    Returns:
        A tuple of ``(private_key_path, public_key_line)`` where the public
        key line is in ``ssh-ed25519 <base64> winlabkit@<hostname>`` format.
    """
    keys_dir = app_directory("data") / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_path = keys_dir / f"{hostname}_ed25519"
    if key_path.exists():
        private_key = serialization.load_ssh_private_key(
            key_path.read_bytes(), password=None
        )
    else:
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, private_bytes)
        finally:
            os.close(descriptor)
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return key_path, f"{public_bytes.decode()} winlabkit@{hostname}"


class SshSetupOperations:
    """Install and configure OpenSSH Server on the target.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def init(self, *, port: int = 22, public_key: str | None = None) -> dict[str, Any]:
        """Install OpenSSH Server, start sshd, and deploy an authorized key.

        Prefers ``winget`` when available on the target; falls back to
        ``Add-WindowsCapability``.

        Args:
            port: TCP port for sshd to listen on. When not 22, the script
                updates ``sshd_config`` and restarts the service.
            public_key: SSH public key line to deploy to the target's
                ``authorized_keys`` file. When ``None``, no key is deployed.

        Returns:
            Dict with installed, alreadyInstalled, installMethod,
            serviceStatus, startupType, firewallRuleExists, sshdPort,
            and keyDeployed.
        """
        options: dict[str, Any] = {"port": port}
        if public_key:
            options["publicKey"] = public_key
        return self.session.powershell_json(ps_options(options) + packaged_script("ssh_init"))


class WingetSetupOperations:
    """Install the Windows Package Manager (winget) on the target.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def init(self) -> dict[str, Any]:
        """Install winget via the PowerShell module or GitHub release.

        Tries ``Repair-WinGetPackageManager`` from the
        ``Microsoft.WinGet.Client`` module first, installing the module
        from PSGallery when missing. Falls back to downloading the latest
        MSIX bundle from the ``microsoft/winget-cli`` GitHub releases.

        Returns:
            Dict with installed, alreadyInstalled, installMethod,
            version, and path.
        """
        return self.session.powershell_json(packaged_script("winget_init"))


class SudoSetupOperations:
    """Enable Windows native sudo on the target.

    Requires elevation and Windows 11 build 26045+ (version 24H2).

    Args:
        session: Open session on the target; owned by the caller.

    References:
        https://learn.microsoft.com/windows/sudo/
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def init(self, *, mode: str = "inline") -> dict[str, Any]:
        """Enable sudo and set the requested mode via the registry.

        Args:
            mode: One of ``forceNewWindow``, ``disableInput``, or ``inline``.
                Defaults to ``inline``, which keeps stdout/stderr piped to the
                caller and is the only mode that supports output capture.

        Returns:
            Dict with enabled, mode, modeValue, alreadyConfigured, and sudoPath.
        """
        return self.session.powershell_json(ps_options({"mode": mode}) + packaged_script("sudo_init"))


class WinRmSetupOperations:
    """Enable WinRM with NTLM authentication on the target.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def init(self) -> dict[str, Any]:
        """Enable WinRM, configure NTLM auth, and open the firewall.

        Returns:
            Dict with enabled, alreadyEnabled, serviceStatus, startupType,
            httpListener, firewallRule, and ntlmAuth.
        """
        return self.session.powershell_json(packaged_script("winrm_init"))
