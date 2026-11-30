# winlabkit/cli/__init__.py

"""Run one explicitly selected operation and map failures to exit statuses."""

from __future__ import annotations

# Built-in imports
import json
import sys
from typing import TYPE_CHECKING

# External library imports
import paramiko
from loguru import logger
from winrm.exceptions import WinRMError

# Local application/library specific imports
from ..core.platform import detect
from ..core.store import store_path
from ..core.sysinternals import suite_directory
from ..core.utils.logbook import cli_logging
from ..core.utils.powershell import RemoteError
from .arguments import parse_arguments
from .connections import run_connect
from .hosts import run_attach, run_host
from .hyperv import run_vm
from .output import Output
from .profiles import run_profile
from .remote import run_remote
from .shares import run_share
from .tools import run_procdump, run_procmon, run_sysinternals, run_tools

if TYPE_CHECKING:
    import argparse

__all__ = ["main"]

# Remediation for expected remote failures, keyed by the packaged script's exact message.
REMEDIATIONS = {
    "Hyper-V Requires Administrator Rights Or Hyper-V Administrators Membership": (
        "Add Your Account To Hyper-V Administrators From An Elevated PowerShell: "
        'Add-LocalGroupMember -SID S-1-5-32-578 -Member "$env:USERDOMAIN\\$env:USERNAME", '
        "Then Sign Out And Back In; Or Run winlabkit From An Elevated Terminal"
    ),
    "Hyper-V PowerShell Module Is Not Installed": (
        "Enable The Hyper-V Management Tools: "
        "Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-Management-PowerShell"
    ),
    "Secure Boot Must Be Disabled To Enable Kernel Debugging": (
        "For A Hyper-V Guest, Stop It And Run: winlabkit --local vm debug <name> --pipe <pipe> --disable-secure-boot"
    ),
    "Secure Boot Must Be Disabled For Kernel Debugging": "Stop The VM And Repeat With --disable-secure-boot",
    "Guest Service Interface Is Disabled For This VM": (
        "Enable It On The Hyper-V Host: Enable-VMIntegrationService -VMName <name> -Name 'Guest Service Interface'"
    ),
    "BitLocker Protection Must Be Suspended To Enable Kernel Debugging": (
        "Suspend BitLocker On The Target First: Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 0"
    ),
}


def _run(arguments: argparse.Namespace, out: Output) -> int:
    """Run one parsed operation with sanitized CLI diagnostics."""
    try:
        if arguments.action == "doctor":
            local = detect()
            out.result(
                {
                    "platform": {
                        "system": local.system,
                        "release": local.release,
                        "architecture": local.architecture,
                        "sudo": local.sudo,
                        "sudoMode": {0: "disabled", 1: "forceNewWindow", 2: "disableInput", 3: "inline"}.get(
                            local.sudo_mode or 0
                        )
                        if local.sudo
                        else None,
                    },
                    "capabilities": local.capabilities(),
                    "store": str(store_path(arguments.store)),
                    "sysinternalsCached": suite_directory(
                        local.architecture if local.architecture != "x86" else "x64"
                    ).is_dir(),
                }
            )
            return 0
        if arguments.action == "profile":
            return run_profile(arguments, out)
        if arguments.action == "connect":
            return run_connect(arguments, out)
        if arguments.action == "vm":
            return run_vm(arguments, out)
        if arguments.action == "host":
            return run_host(arguments, out)
        if arguments.action == "tools":
            return run_tools(arguments, out)
        if arguments.action == "procdump":
            return run_procdump(arguments, out)
        if arguments.action == "sysinternals":
            return run_sysinternals(arguments, out)
        if arguments.action == "procmon":
            return run_procmon(arguments, out)
        if arguments.action == "share":
            return run_share(arguments, out)
        if arguments.action == "kernel-debug" and arguments.debug_action == "attach":
            return run_attach(arguments, out)
        if arguments.action == "ec2":
            # Imported on demand so other commands do not pay boto3's import cost.
            from .aws import run_ec2

            return run_ec2(arguments, out)
        if arguments.action == "mssql":
            from .mssql import run_mssql

            return run_mssql(arguments, out)
        if arguments.action == "media":
            from .media import run_media

            return run_media(arguments, out)
        if arguments.action == "keys":
            from .media import run_keys

            return run_keys(arguments, out)
        if arguments.action == "ioctl":
            from .ioctl import run_ioctl

            return run_ioctl(arguments, out)
        return run_remote(arguments, out)
    except KeyboardInterrupt:
        return 130
    except TimeoutError:
        logger.error("Operation Timed Out")
        return 124
    except json.JSONDecodeError:
        logger.error("Invalid JSON Input Or Response")
        return 1
    except ValueError as error:
        logger.error("{}", str(error))
        return 2
    except RemoteError as error:
        # Messages come only from packaged scripts' "operation:" errors.
        logger.error("Remote Operation Failed: {}", str(error))
        if remediation := REMEDIATIONS.get(str(error)):
            logger.warning("{}", remediation)
        elif str(error).startswith("BCDEdit Failed"):
            logger.warning("BCDEdit Requires An Elevated Account On The Target; Run From An Elevated Terminal")
        return 1
    except (OSError, RuntimeError, paramiko.SSHException, WinRMError) as error:
        logger.error("Operation Failed: {}", type(error).__name__)
        return 1


def main(argv: list[str] | None = None) -> int:
    """Run one explicitly selected operation and return a meaningful exit code.

    Args:
        argv: Arguments without the program name, or None for ``sys.argv``.

    Returns:
        0 on success, 1 on operational failure, 2 on invalid input, 124 on
        timeout, 130 on interruption, or the remote command's own status.
    """
    raw = sys.argv[1:] if argv is None else argv
    try:
        arguments = parse_arguments(argv)
        out = Output(jsonl=arguments.jsonl, max_bytes=arguments.max_bytes)
        level = arguments.log_level or ("TRACE" if arguments.trace else "DEBUG" if arguments.debug else "INFO")
        with cli_logging(level, jsonl=arguments.jsonl or getattr(arguments, "all_history", False)):
            logger.debug("Starting {} Operation", arguments.action)
            status = _run(arguments, out)
            logger.debug("Operation Finished With Status {}", status)
            out.exit(status)
            return status
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as error:
        message = f"Configuration Failed: {type(error).__name__}"
        if "--jsonl" in raw:
            print(json.dumps({"type": "log", "level": "ERROR", "message": message}))
            print(json.dumps({"type": "exit", "status": 2}))
        else:
            print(message)
        return 2
