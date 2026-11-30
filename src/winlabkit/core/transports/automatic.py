"""Select a working Windows transport before executing the requested operation."""

from __future__ import annotations

# Built-in imports
import time
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING

# External library imports
import paramiko
from requests import RequestException
from requests.exceptions import SSLError
from winrm.exceptions import WinRMError

# Local application/library specific imports
from .discovery import probe_services
from .ssh import SshConfig, UnknownHostKeyError, WindowsSession
from .winrm import WinRmConfig, WinRmSession
from .wmi import WmiConfig, WmiSession

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .base import PowerShellSession


@contextmanager
def automatic_session(
    *,
    host: str,
    timeout: float,
    ssh: SshConfig | None = None,
    winrm: WinRmConfig | None = None,
    wmi: WmiConfig | None = None,
) -> Iterator[tuple[str, PowerShellSession]]:
    """Open the first working SSH, WinRM, or WMI session to exactly one host.

    Authentication and a harmless PowerShell check happen before yielding.
    The caller's operation is never retried on another transport. Unknown or
    changed SSH host keys stop selection. All opened resources are closed.
    """
    configs = [config for config in (ssh, winrm, wmi) if config is not None]
    if not configs or any(config.host != host for config in configs):
        raise ValueError("Automatic Transports Must Use The Selected Host")
    deadline = time.monotonic() + timeout
    candidates = []
    if ssh:
        candidates.append(("ssh", WindowsSession, ssh, (("ssh", ssh.port),)))
    if winrm:
        candidates.extend(
            (
                ("winrm", WinRmSession, replace(winrm, port=5986, use_ssl=True), (("winrm-https", 5986),)),
                ("winrm", WinRmSession, replace(winrm, port=5985, use_ssl=False), (("winrm", 5985),)),
            )
        )
    if wmi:
        candidates.append(("wmi", WmiSession, wmi, (("rpc", 135), ("smb", wmi.smb_port))))
    for kind, factory, config, ports in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Automatic Connection Timed Out")
        if not all(status.reachable for status in probe_services(host, timeout=min(5, remaining), services=ports)):
            continue
        with ExitStack() as stack:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Automatic Connection Timed Out")
                session = stack.enter_context(factory(replace(config, timeout=remaining)))
                if session.powershell_json("'ready' | ConvertTo-Json -Compress") != "ready":
                    raise RuntimeError("Invalid Connection Check Response")
            except (paramiko.BadHostKeyException, UnknownHostKeyError, SSLError):
                raise
            except (OSError, RuntimeError, paramiko.SSHException, RequestException, WinRMError):
                continue
            yield kind, session
            return
    raise RuntimeError("No Usable Windows Transport On The Selected Host")
