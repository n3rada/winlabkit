# winlabkit/core/operations/provision.py

"""Orchestrate post-install provisioning of a lab VM through its Hyper-V host."""

from __future__ import annotations

# Built-in imports
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

# External library imports
from loguru import logger

# Local application/library specific imports
from ..store import ProfileStore
from ..store import store_path as default_store_path
from ..transports.direct import DirectConfig, PowerShellDirectSession
from ..utils.powershell import ps_options
from .activation import activate
from .hyperv import HyperVOperations
from .ssh_setup import SshSetupOperations, generate_host_key
from .users import UserOperations

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession


@dataclass(frozen=True, slots=True)
class ProvisionPlan:
    """Describe what to provision after Windows finishes installing.

    Args:
        vm_name: Exact Hyper-V virtual machine name on the host.
        admin_username: Guest administrator account for PowerShell Direct.
        admin_password: Guest administrator password.
        lowpriv_username: Low-privilege account to create in the guest.
        lowpriv_password: Password for the low-privilege account.
        ssh_port: TCP port for sshd to listen on.
        activate: Run activation after provisioning.
        activate_method: MAS method (HWID, KMS38, Ohook, TSforge).
        profile_name: Profile name in the lab database; defaults to vm_name.
        store_path: Explicit lab database path; uses the default when None.
        timeout: Maximum seconds for the entire provisioning pipeline.
        poll_interval: Seconds between readiness polls.
    """

    vm_name: str
    admin_username: str
    admin_password: str = field(repr=False)
    lowpriv_username: str
    lowpriv_password: str = field(repr=False)
    ssh_port: int = 22
    activate: bool = False
    activate_method: str = "HWID"
    profile_name: str = ""
    store_path: Path | None = None
    timeout: float = 2400
    poll_interval: float = 15


class ProvisionOperations:
    """Drive post-install provisioning of a lab VM through its Hyper-V host.

    The host session may be local or remote. The provisioner waits for
    Windows to finish installing, then connects via PowerShell Direct
    to install SSH, create users, and optionally activate.

    Args:
        host: Open session on the Hyper-V host that runs the VM.
    """

    def __init__(self, host: PowerShellSession) -> None:
        self.host = host

    def provision(self, plan: ProvisionPlan) -> dict[str, Any]:
        """Run the full provisioning pipeline and return a summary.

        Stages:
            1. Wait for the VM heartbeat on the host.
            2. Wait for PowerShell Direct to become reachable.
            3. Verify OOBE completion inside the guest.
            4. Install SSH, create a user, optionally activate, resolve the
               guest address, and save a connection profile.

        Args:
            plan: Provisioning parameters.

        Returns:
            Dict summarizing each stage: ssh, user, activation, address,
            profile name, and elapsed seconds.

        Raises:
            TimeoutError: The heartbeat or PowerShell Direct did not become
                available within the plan timeout.
        """
        start = time.monotonic()
        deadline = start + plan.timeout
        profile_name = plan.profile_name or plan.vm_name

        self._wait_heartbeat(plan.vm_name, start, deadline, plan.poll_interval)
        with self._wait_direct_and_oobe(plan, start, deadline) as session:
            return self._provision_guest(session, plan, profile_name, start)

    # ------------------------------------------------------------------
    # Stage 1: Heartbeat
    # ------------------------------------------------------------------

    def _wait_heartbeat(self, name: str, start: float, deadline: float, interval: float) -> None:
        """Poll Get-VM until the heartbeat indicates the guest is healthy.

        Raises:
            TimeoutError: The heartbeat did not arrive before the deadline.
        """
        ok_states = {"OkApplicationsHealthy", "OkApplicationsUnknown"}
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"VM {name!r} Heartbeat Did Not Arrive Within "
                    f"{round(time.monotonic() - start)}s; "
                    "Use 'vm console' To Check The Installation"
                )
            try:
                result = self.host.powershell_json(
                    ps_options({"name": name}) + "$vm = Get-VM -Name $q.name -ErrorAction Stop;"
                    "[pscustomobject]@{state=$vm.State.ToString();"
                    "heartbeat=[string]$vm.Heartbeat}"
                    "| ConvertTo-Json -Compress"
                )
                heartbeat = result.get("heartbeat", "")
                if heartbeat in ok_states:
                    logger.info("Heartbeat Healthy For {}", name)
                    return
            except Exception as exc:
                logger.debug("Heartbeat Poll Error: {}", exc)
            elapsed = round(time.monotonic() - start)
            logger.info("Waiting For Heartbeat ({}s)", elapsed)
            time.sleep(min(interval, max(deadline - time.monotonic(), 0)))

    # ------------------------------------------------------------------
    # Stages 2 and 3: PowerShell Direct + OOBE
    # ------------------------------------------------------------------

    def _wait_direct_and_oobe(self, plan: ProvisionPlan, start: float, deadline: float) -> PowerShellDirectSession:
        """Connect via PowerShell Direct and wait for OOBE completion.

        The guest may accept a Direct connection before OOBE finishes. When
        OOBE is still pending the session is closed and a new attempt starts
        after the poll interval.

        Returns:
            An entered PowerShellDirectSession ready for provisioning.

        Raises:
            TimeoutError: Direct or OOBE did not succeed before the deadline.
        """
        config = DirectConfig(plan.vm_name, plan.admin_username, plan.admin_password)
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"PowerShell Direct To VM {plan.vm_name!r} Did Not Connect "
                    f"Within {round(time.monotonic() - start)}s; "
                    "PSRemoting May Not Be Enabled In The Guest"
                )
            session: PowerShellDirectSession | None = None
            try:
                session = PowerShellDirectSession(self.host, config)
                session.__enter__()
                probe = session.powershell("$env:COMPUTERNAME")
                if probe.exit_code != 0:
                    session.__exit__(None, None, None)
                    session = None
                    raise RuntimeError("Probe Failed")
                logger.info("PowerShell Direct Connected To {}", plan.vm_name)
                # Stage 3: Check OOBE completion
                oobe = session.powershell(
                    "$s = Get-ItemProperty "
                    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
                    "\\Setup\\State' -ErrorAction SilentlyContinue;"
                    "if ($s -and $s.ImageState -eq 'IMAGE_STATE_COMPLETE') "
                    "{ 'ready' } else { 'pending' }"
                )
                output = oobe.stdout.decode("utf-8", errors="replace").strip()
                if output == "ready":
                    logger.info("OOBE Complete On {}", plan.vm_name)
                    return session
                logger.info(
                    "OOBE Pending On {} ({}s)",
                    plan.vm_name,
                    round(time.monotonic() - start),
                )
                session.__exit__(None, None, None)
                session = None
            except TimeoutError:
                raise
            except Exception as exc:
                logger.debug("PowerShell Direct Poll Error: {}", exc)
                if session is not None:
                    session.__exit__(None, None, None)
                    session = None
            elapsed = round(time.monotonic() - start)
            logger.info("Waiting For PowerShell Direct ({}s)", elapsed)
            time.sleep(min(plan.poll_interval, max(deadline - time.monotonic(), 0)))

    # ------------------------------------------------------------------
    # Stage 4: Provision the guest
    # ------------------------------------------------------------------

    def _provision_guest(
        self,
        session: PowerShellDirectSession,
        plan: ProvisionPlan,
        profile_name: str,
        start: float,
    ) -> dict[str, Any]:
        """Install SSH, create a user, activate, resolve the address, and save a profile."""
        # 4a: Install SSH and deploy key
        key_path, public_key = generate_host_key(profile_name)
        SshSetupOperations(session).init(port=plan.ssh_port, public_key=public_key)
        logger.info("SSH Installed On {}", plan.vm_name)

        # 4b: Create low-privilege user
        user_created = True
        try:
            UserOperations(session).add(plan.lowpriv_username, plan.lowpriv_password)
            logger.info("User {} Created On {}", plan.lowpriv_username, plan.vm_name)
        except Exception as error:
            logger.warning("User Creation Failed: {}", error)
            user_created = False

        # 4c: Activate (optional)
        activation_summary: dict[str, Any] | None = None
        if plan.activate:
            try:
                activate_result = activate(session, plan.activate_method, max_output=10 * 1024 * 1024)
                activation_summary = {
                    "method": plan.activate_method,
                    "exitCode": activate_result["exitCode"],
                }
            except Exception as error:
                logger.warning("Activation Failed: {}", error)
                activation_summary = {
                    "method": plan.activate_method,
                    "error": str(error),
                }

        # 4d: Wait for IP address
        address: str | None = None
        try:
            address = HyperVOperations(self.host).address(plan.vm_name, wait=120)
            logger.info("Guest Address: {}", address)
        except Exception as error:
            logger.warning("Could Not Resolve Guest Address: {}", error)

        # 4e: Save profile
        profile_values: dict[str, Any] = {
            "username": plan.admin_username,
            "password": plan.admin_password,
            "identity": str(key_path),
            "port": plan.ssh_port,
        }
        if address is not None:
            profile_values["host"] = address
        try:
            store = default_store_path(plan.store_path)
            with ProfileStore(store) as ps:
                ps.save(profile_name, profile_values)
            logger.info("Profile {} Saved", profile_name)
        except Exception as error:
            logger.warning("Profile Save Failed: {}", error)

        return {
            "vm": plan.vm_name,
            "ssh": {
                "installed": True,
                "port": plan.ssh_port,
                "identityFile": str(key_path),
            },
            "user": {
                "username": plan.lowpriv_username,
                "created": user_created,
            },
            "activation": activation_summary,
            "address": address,
            "profile": profile_name,
            "elapsed": round(time.monotonic() - start, 1),
        }
