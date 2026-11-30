# winlabkit/__init__.py

"""Expose reusable, explicitly configured Windows lab APIs.

Transports open a session to one target; operations take that session by
constructor injection. EC2 lives in ``winlabkit.core.transports.aws`` so that
importing the package does not load boto3.
"""

# Local application/library specific imports
from .core.operations.debugging import (
    DriverVerifierOperations,
    KernelDebugNet,
    KernelDebugOperations,
    KernelDebugSerial,
)
from .core.operations.dumps import ProcessDumps
from .core.operations.hyperv import HyperVOperations, VmSpec
from .core.operations.schtasks import ScheduledTaskOperations
from .core.operations.screenshot import ScreenCapture
from .core.operations.shares import ShareOperations, ShareSpec
from .core.operations.tracing import ProcessMonitor
from .core.operations.transfer import FolderTransfer
from .core.operations.windows import EventQuery, WindowsOperations
from .core.store import ProfileStore, store_path
from .core.transports.base import CommandResult, PowerShellSession
from .core.transports.direct import DirectConfig, PowerShellDirectSession
from .core.transports.discovery import ServiceStatus, probe_services
from .core.transports.local import LocalConfig, LocalPowerShellSession
from .core.transports.ssh import SshConfig, WindowsSession
from .core.transports.wmi import WmiConfig, WmiSession

__all__ = [
    "CommandResult",
    "DirectConfig",
    "DriverVerifierOperations",
    "EventQuery",
    "FolderTransfer",
    "HyperVOperations",
    "KernelDebugNet",
    "KernelDebugOperations",
    "KernelDebugSerial",
    "LocalConfig",
    "LocalPowerShellSession",
    "PowerShellDirectSession",
    "PowerShellSession",
    "ProcessDumps",
    "ProcessMonitor",
    "ProfileStore",
    "ScheduledTaskOperations",
    "ScreenCapture",
    "ServiceStatus",
    "ShareOperations",
    "ShareSpec",
    "SshConfig",
    "VmSpec",
    "WindowsOperations",
    "WindowsSession",
    "WmiConfig",
    "WmiSession",
    "probe_services",
    "store_path",
]
