# winlabkit/cli/hyperv.py

"""Run Hyper-V management commands on the --host or --local Hyper-V host."""

from __future__ import annotations

# Built-in imports
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

# External library imports
from loguru import logger

# Local application/library specific imports
from ..core.config import app_directory
from ..core.credentials import secret_environment
from ..core.media import acquire_iso
from ..core.operations.hyperv import HyperVOperations, VmSpec, open_console
from ..core.platform import require
from ..core.store import ProfileStore, store_path
from ..core.utils.powershell import ps_options
from .targets import open_target, selected_target

if TYPE_CHECKING:
    import argparse

    from .output import Output


def _record_host_crashes(args: argparse.Namespace, report: dict[str, Any]) -> None:
    """Record host-observed guest fatal errors against the guest's lab database entry, when known."""
    fatal = [event for event in report.get("events") or [] if not event.get("reset")]
    if not fatal:
        return
    with ProfileStore(store_path(args.store)) as store:
        host = store.host_for_vm(args.name)
        if host:
            store.record_crashes(
                host,
                [
                    {
                        "time": event["time"],
                        "source": f"Hyper-V-Worker/{event['id']}",
                        "bugcheck": (event.get("errorCodes") or [None])[0],
                        "parameters": (event.get("errorCodes") or [])[1:],
                    }
                    for event in fatal
                ],
            )


def _env_password(variable: str) -> str:
    """Read a password from a named environment variable; errors name only the variable.

    Raises:
        ValueError: The variable is invalid, unset, or empty.
    """
    try:
        value = secret_environment(variable)
    except ValueError:
        raise ValueError(f"Environment Variable {variable} Is Not Set") from None
    if not value:
        raise ValueError(f"Environment Variable {variable} Is Empty")
    return value


def _resolve_defaults(args: argparse.Namespace) -> tuple[dict[str, str], dict[str, str]]:
    """Resolve administrator and low-privilege credentials from CLI args or defaults."""
    from ..core.operations.unattend import load_defaults

    admin = load_defaults("administrator")
    lowpriv = load_defaults("lowpriv")
    if args.admin_password_env:
        admin["password"] = _env_password(args.admin_password_env)
    if args.lowpriv_username:
        lowpriv["username"] = args.lowpriv_username
    if args.lowpriv_password_env:
        lowpriv["password"] = _env_password(args.lowpriv_password_env)
    return admin, lowpriv


def _run_lab(args: argparse.Namespace, out: Output) -> int:
    """Create a lab VM, optionally with unattended install and provisioning."""
    provision = not args.no_provision
    # Credentials are resolved first, so a missing variable fails before any download or VM change.
    admin, lowpriv = _resolve_defaults(args) if provision else ({}, {})
    if args.iso:
        iso_path = Path(args.iso).expanduser().resolve()
        if not iso_path.is_file():
            raise FileNotFoundError(f"ISO Not Found: {iso_path}")
        iso = str(iso_path)
    else:
        iso = str(acquire_iso(args.edition, language=args.language, cache_dir=args.cache_dir))

    if not args.name or not args.edition:
        from ..core.wim import read_images

        images = read_images(iso)
        if not args.name:
            from ..core.operations.unattend import generate_vm_name

            args.name = generate_vm_name(iso, images=images)
            logger.info("Auto-Generated VM Name: {}", args.name)
        if not args.edition and images:
            image = images[0]
            edition_id = image.edition_id.lower()
            server = image.installation_type.lower().startswith("server")
            if server:
                args.edition = "windows-server"
            elif "enterprise" in edition_id:
                args.edition = f"windows-{'10' if image.build < 22000 else '11'}-enterprise"
            else:
                args.edition = f"windows-{'10' if image.build < 22000 else '11'}"
            logger.info("Auto-Detected Edition: {}", args.edition)

    if not args.switch:
        with open_target(args) as target:
            switches = HyperVOperations(target.session).list_switches()
        default = [s["name"] for s in switches if s["name"] == "Default Switch"]
        external = [s["name"] for s in switches if s["type"] == "External"]
        if default:
            args.switch = default[0]
        elif external:
            args.switch = external[0]
        elif switches:
            args.switch = switches[0]["name"]
        else:
            raise ValueError("No Virtual Switches Found; Create One In Hyper-V Manager")
        logger.info(
            "Auto-Selected Switch: {} ({})",
            args.switch,
            next((s["type"] for s in switches if s["name"] == args.switch), ""),
        )

    root = args.root or str(app_directory("data") / "vms")
    Path(root).mkdir(parents=True, exist_ok=True)

    unattend_iso_path: str | None = None
    temp_dir: str | None = None

    if provision:
        from ..core.operations.unattend import UnattendConfig, derive_computer_name, generate_unattend_iso

        config = UnattendConfig(
            admin_password=admin["password"],
            computer_name=args.computer_name or derive_computer_name(args.name),
            timezone=args.timezone,
            locale=args.locale,
            edition=args.edition or "",
            disable_defender=not args.keep_defender,
            disable_vbs=not args.keep_vbs,
        )
        iso_bytes = generate_unattend_iso(config)
        temp_dir = tempfile.mkdtemp(prefix="winlabkit-unattend-")
        unattend_path = Path(temp_dir) / "autounattend.iso"
        unattend_path.write_bytes(iso_bytes)
        unattend_iso_path = str(unattend_path)
        logger.info("Generated Unattend ISO: {}", unattend_iso_path)

    try:
        with open_target(args) as target:
            remote_unattend: str | None = None
            if unattend_iso_path and not args.local:
                remote_dir = root + "\\" + args.name + "-unattend"
                # The path travels as data, never as PowerShell source.
                target.session.powershell_json(
                    ps_options({"path": remote_dir}) + "[IO.Directory]::CreateDirectory($q.path)|Out-Null;'{}'"
                )
                remote_unattend = remote_dir + "\\autounattend.iso"
                target.session.put(Path(unattend_iso_path), remote_unattend)
                logger.info("Uploaded Unattend ISO To Host: {}", remote_unattend)

            spec = VmSpec(
                name=args.name,
                root=root,
                switch=args.switch,
                mode="blank",
                iso=iso,
                unattend_iso=remote_unattend or unattend_iso_path,
                disk_size=args.disk_size,
                memory=args.memory,
                cpus=args.cpus,
                generation=2,
                tpm=True,
                start=True if provision else getattr(args, "start", False),
            )
            create_result = HyperVOperations(target.session).create(spec)
            logger.info("VM Created: {}", args.name)

            if not provision:
                out.result(create_result, args.output)
                return 0

            from ..core.operations.provision import ProvisionOperations, ProvisionPlan

            plan = ProvisionPlan(
                vm_name=args.name,
                admin_username=admin["username"],
                admin_password=admin["password"],
                lowpriv_username=lowpriv["username"],
                lowpriv_password=lowpriv["password"],
                activate=args.activate,
                activate_method=args.activate_method,
                profile_name=args.name,
                store_path=store_path(args.store),
                timeout=args.provision_timeout,
            )
            result = ProvisionOperations(target.session).provision(plan)
            out.result(result, args.output)
            return 0
    finally:
        if temp_dir:
            import shutil

            shutil.rmtree(temp_dir, ignore_errors=True)


def _run_provision(args: argparse.Namespace, out: Output) -> int:
    """Provision an existing running VM via PowerShell Direct."""
    from ..core.operations.provision import ProvisionOperations, ProvisionPlan

    admin, lowpriv = _resolve_defaults(args)
    plan = ProvisionPlan(
        vm_name=args.name,
        admin_username=admin["username"],
        admin_password=admin["password"],
        lowpriv_username=lowpriv["username"],
        lowpriv_password=lowpriv["password"],
        activate=args.activate,
        activate_method=args.activate_method,
        profile_name=args.name,
        store_path=store_path(args.store),
        timeout=args.provision_timeout,
    )
    with open_target(args) as target:
        result = ProvisionOperations(target.session).provision(plan)
    out.result(result, args.output)
    return 0


def _run_defaults(args: argparse.Namespace, out: Output) -> int:
    """Manage lab credential defaults."""
    from ..core.operations.unattend import save_defaults, show_defaults

    action = args.defaults_action
    destination = getattr(args, "output", None)
    if action == "show":
        out.result(show_defaults(), destination)
    elif action == "init":
        admin_pw = _env_password(args.admin_password_env)
        lowpriv_pw = _env_password(args.lowpriv_password_env)
        save_defaults("administrator", args.admin_username, admin_pw)
        save_defaults("lowpriv", args.lowpriv_username, lowpriv_pw)
        out.result(show_defaults(), destination)
    elif action == "reset":
        from ..core.operations.unattend import defaults_directory

        directory = defaults_directory()
        for name in ("administrator.json", "lowpriv.json"):
            (directory / name).unlink(missing_ok=True)
        out.result({"reset": True, "defaults": show_defaults()}, destination)
    return 0


def run_vm(args: argparse.Namespace, out: Output) -> int:
    """Run one ``vm`` subcommand and emit its result."""
    if args.vm_action == "defaults":
        return _run_defaults(args, out)
    if selected_target(args) == "vm":
        raise ValueError("vm Commands Target The Hyper-V Host; Use --host Or --local")
    if args.local:
        require("hypervLocal")
    if args.vm_action == "console":
        require("vmConsole")
        server = "localhost" if args.local else args.host
        open_console(server, args.name)
        out.result({"name": args.name, "server": server, "console": "opened"}, args.output)
        return 0
    if args.vm_action == "lab":
        return _run_lab(args, out)
    if args.vm_action == "provision":
        return _run_provision(args, out)
    with open_target(args) as target:
        operations = HyperVOperations(target.session)
        action = args.vm_action
        if action == "list":
            value = {
                "vms": operations.list_vms(),
                "switches": operations.list_switches(),
            }
        elif action == "ip":
            if args.wait >= args.timeout:
                raise ValueError("--wait Must Be Shorter Than --timeout")
            value = operations.addresses(args.name, wait=args.wait)
        elif action == "create":
            value = operations.create(
                VmSpec(
                    name=args.name,
                    root=args.root,
                    switch=args.switch,
                    mode=args.disk,
                    parent=args.parent,
                    iso=args.iso,
                    disk_size=args.disk_size,
                    memory=args.memory,
                    cpus=args.cpus,
                    generation=args.generation,
                    protect_parent=args.protect_parent,
                    secure_boot=not args.no_secure_boot,
                    start=args.start,
                )
            )
        elif action == "start":
            value = operations.start(args.name)
        elif action == "stop":
            value = operations.stop(args.name, turn_off=args.turn_off)
        elif action == "remove":
            value = operations.remove(args.name, delete_files=args.delete_files)
        elif action == "checkpoints":
            value = operations.checkpoints(args.name)
        elif action == "checkpoint":
            value = operations.checkpoint(args.name, args.checkpoint)
        elif action == "restore":
            value = operations.restore(args.name, args.checkpoint)
        elif action == "checkpoint-remove":
            value = operations.remove_checkpoint(args.name, args.checkpoint)
        elif action == "copy":
            value = operations.copy_to_guest(args.name, args.source, args.destination, force=args.force)
        elif action == "crashes":
            value = operations.crash_report(args.name, since=args.since)
            _record_host_crashes(args, value)
        else:
            value = operations.configure_debug_port(
                args.name, args.pipe, port=args.com_port, disable_secure_boot=args.disable_secure_boot
            )
    out.result(value, args.output)
    return 0
