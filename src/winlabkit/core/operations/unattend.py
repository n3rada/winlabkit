# winlabkit/core/operations/unattend.py

"""Generate unattended Windows installation media and manage lab defaults."""

from __future__ import annotations

# Built-in imports
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import TYPE_CHECKING

# External library imports
from loguru import logger

# Local application/library specific imports
from ..config import app_directory
from ..utils.iso9660 import single_file_iso

if TYPE_CHECKING:
    from pathlib import Path  # Used in return annotations only.

# Generic Volume License Keys from Microsoft documentation.
# https://learn.microsoft.com/windows-server/get-started/kms-client-activation-keys
GVLKS: dict[str, str] = {
    "windows-11-pro": "W269N-WFGWX-YVC9B-4J6C9-T83GX",
    "windows-11-enterprise": "NPPR9-FWDCX-D2C8J-H872K-2YT43",
    "windows-10-pro": "W269N-WFGWX-YVC9B-4J6C9-T83GX",
    "windows-10-enterprise": "NPPR9-FWDCX-D2C8J-H872K-2YT43",
    "windows-server-2022-standard": "VDYBN-27WPP-V4HQT-9VMD4-VMK7H",
    "windows-server-2022-datacenter": "WX4NM-KYWYW-QJJR4-XV3QB-6VM33",
    "windows-server-2025-standard": "TVRH6-WHNXV-R9WG3-9XRFY-MY832",
    "windows-server-2025-datacenter": "D764K-2NDRG-47T6Q-P8T8W-YP6DF",
}

_NS = "urn:schemas-microsoft-com:unattend"
_PROC_ARCH = "amd64"


@dataclass(frozen=True, slots=True)
class UnattendConfig:
    """Parameters for unattended Windows installation.

    Args:
        admin_password: Password for the built-in Administrator account.
        computer_name: NetBIOS computer name. Empty uses Windows default.
        timezone: Windows timezone identifier.
        locale: BCP 47 locale tag for all regional settings.
        product_key: Windows product key. Auto-detected from edition if empty.
        edition: Windows edition slug for GVLK lookup (e.g. ``windows-11``).
        disable_defender: Disable Windows Defender real-time monitoring and
            tamper protection via registry and group policy.
        disable_vbs: Disable Virtualization-Based Security and enable test
            signing for unsigned driver loading.
    """

    admin_password: str
    computer_name: str = ""
    timezone: str = "UTC"
    locale: str = "en-US"
    product_key: str = ""
    edition: str = "windows-11"
    disable_defender: bool = True
    disable_vbs: bool = True


def _resolve_product_key(config: UnattendConfig) -> str:
    """Return the product key from the config or look it up from GVLKs.

    Args:
        config: Unattend configuration with edition and optional product key.

    Returns:
        A Windows product key string.

    Raises:
        ValueError: The edition is not in the GVLK table and no key was given.
    """
    if config.product_key:
        return config.product_key

    edition = config.edition.lower()

    # Consumer ISOs: default to Pro.
    if edition in ("windows-11", "windows-10"):
        return GVLKS[f"{edition}-pro"]

    # Server: default to Standard for the latest version.
    if edition == "windows-server":
        return GVLKS["windows-server-2025-standard"]

    if edition in GVLKS:
        return GVLKS[edition]

    raise ValueError(
        f"Unknown Edition {config.edition!r}; provide a product_key or use one of: {', '.join(sorted(GVLKS))}"
    )


def _sub(parent: ET.Element, tag: str, text: str = "") -> ET.Element:
    """Append a child element, optionally setting its text."""
    child = ET.SubElement(parent, tag)
    if text:
        child.text = text
    return child


def _component(
    parent: ET.Element,
    name: str,
) -> ET.Element:
    """Add an unattend component element with standard attributes."""
    return ET.SubElement(
        parent,
        "component",
        {
            "name": name,
            "processorArchitecture": _PROC_ARCH,
            "publicKeyToken": "31bf3856ad364e35",
            "language": "neutral",
            "versionScope": "nonSxS",
        },
    )


def _add_settings_pass(root: ET.Element, pass_name: str) -> ET.Element:
    """Add a settings pass element to the unattend root."""
    return ET.SubElement(root, "settings", {"pass": pass_name})


def _build_windows_pe_pass(root: ET.Element, config: UnattendConfig) -> None:
    """Build the windowsPE configuration pass."""
    settings = _add_settings_pass(root, "windowsPE")

    # International settings.
    intl = _component(settings, "Microsoft-Windows-International-Core-WinPE")
    _sub(intl, "InputLocale", config.locale)
    _sub(intl, "SystemLocale", config.locale)
    _sub(intl, "UILanguage", config.locale)
    _sub(intl, "UserLocale", config.locale)
    setup_intl = _sub(intl, "SetupUILanguage")
    _sub(setup_intl, "UILanguage", config.locale)

    # Disk configuration and image install.
    setup = _component(settings, "Microsoft-Windows-Setup")

    # Disk configuration: wipe disk 0, create EFI + MSR + Windows partitions.
    disk_config = _sub(setup, "DiskConfiguration")
    disk = _sub(disk_config, "Disk")
    _sub(disk, "DiskID", "0")
    _sub(disk, "WillWipeDisk", "true")
    create_parts = _sub(disk, "CreatePartitions")

    # Partition 1: EFI System Partition (260 MB).
    p1 = _sub(create_parts, "CreatePartition")
    _sub(p1, "Order", "1")
    _sub(p1, "Size", "260")
    _sub(p1, "Type", "EFI")

    # Partition 2: Microsoft Reserved (16 MB).
    p2 = _sub(create_parts, "CreatePartition")
    _sub(p2, "Order", "2")
    _sub(p2, "Size", "16")
    _sub(p2, "Type", "MSR")

    # Partition 3: Windows (extend to fill disk).
    p3 = _sub(create_parts, "CreatePartition")
    _sub(p3, "Order", "3")
    _sub(p3, "Extend", "true")
    _sub(p3, "Type", "Primary")

    # Format partitions.
    modify_parts = _sub(disk, "ModifyPartitions")

    mp1 = _sub(modify_parts, "ModifyPartition")
    _sub(mp1, "Order", "1")
    _sub(mp1, "PartitionID", "1")
    _sub(mp1, "Format", "FAT32")
    _sub(mp1, "Label", "System")

    mp2 = _sub(modify_parts, "ModifyPartition")
    _sub(mp2, "Order", "2")
    _sub(mp2, "PartitionID", "2")

    mp3 = _sub(modify_parts, "ModifyPartition")
    _sub(mp3, "Order", "3")
    _sub(mp3, "PartitionID", "3")
    _sub(mp3, "Format", "NTFS")
    _sub(mp3, "Label", "Windows")

    # Image install to disk 0, partition 3.
    image_install = _sub(setup, "ImageInstall")
    os_image = _sub(image_install, "OSImage")
    install_to = _sub(os_image, "InstallTo")
    _sub(install_to, "DiskID", "0")
    _sub(install_to, "PartitionID", "3")

    # User data.
    user_data = _sub(setup, "UserData")
    _sub(user_data, "AcceptEula", "true")
    product_key_elem = _sub(user_data, "ProductKey")
    _sub(product_key_elem, "Key", _resolve_product_key(config))


def _build_specialize_pass(root: ET.Element, config: UnattendConfig) -> None:
    """Build the specialize configuration pass."""
    settings = _add_settings_pass(root, "specialize")

    shell = _component(settings, "Microsoft-Windows-Shell-Setup")
    if config.computer_name:
        _sub(shell, "ComputerName", config.computer_name)
    _sub(shell, "TimeZone", config.timezone)

    # LabConfig: bypass TPM and Secure Boot checks (safety net for lab VMs).
    deployment = _component(settings, "Microsoft-Windows-Deployment")
    run_sync = _sub(deployment, "RunSynchronous")

    commands = [
        ("Bypass TPM Check", "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f"),
        (
            "Bypass Secure Boot Check",
            "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f",
        ),
    ]
    for order, (desc, path) in enumerate(commands, 1):
        cmd = _sub(run_sync, "RunSynchronousCommand")
        _sub(cmd, "Order", str(order))
        _sub(cmd, "Path", f'cmd.exe /c "{path}"')
        _sub(cmd, "Description", desc)


def _build_oobe_pass(root: ET.Element, config: UnattendConfig) -> None:
    """Build the oobeSystem configuration pass."""
    settings = _add_settings_pass(root, "oobeSystem")

    shell = _component(settings, "Microsoft-Windows-Shell-Setup")

    # OOBE settings.
    oobe = _sub(shell, "OOBE")
    _sub(oobe, "HideEULAPage", "true")
    _sub(oobe, "HideOnlineAccountScreens", "true")
    _sub(oobe, "HideWirelessSetupInOOBE", "true")
    _sub(oobe, "ProtectYourPC", "3")
    _sub(oobe, "SkipMachineOOBE", "true")
    _sub(oobe, "SkipUserOOBE", "true")

    # Administrator password.
    admin_pw = _sub(shell, "UserAccounts")
    admin_pw_section = _sub(admin_pw, "AdministratorPassword")
    _sub(admin_pw_section, "Value", config.admin_password)
    _sub(admin_pw_section, "PlainText", "true")

    # Auto-logon.
    autologon = _sub(shell, "AutoLogon")
    _sub(autologon, "Enabled", "true")
    _sub(autologon, "Username", "Administrator")
    _sub(autologon, "LogonCount", "1")
    autologon_pw = _sub(autologon, "Password")
    _sub(autologon_pw, "Value", config.admin_password)
    _sub(autologon_pw, "PlainText", "true")

    # First logon commands.
    first_logon = _sub(shell, "FirstLogonCommands")
    logon_commands: list[tuple[str, str]] = [
        (
            "Bypass NRO",
            "cmd.exe /c reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
            "\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f",
        ),
        ("Activate Administrator", "cmd.exe /c net user Administrator /active:yes"),
        (
            "Enable RDP",
            'cmd.exe /c reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control'
            '\\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f',
        ),
        ("Enable PS Remoting", "powershell.exe -Command Enable-PSRemoting -Force -SkipNetworkProfileCheck"),
    ]
    if config.disable_defender:
        logon_commands.extend(
            [
                (
                    "Disable Defender Real-Time Monitoring",
                    "powershell.exe -Command Set-MpPreference -DisableRealtimeMonitoring $true",
                ),
                (
                    "Disable Defender Tamper Protection",
                    'cmd.exe /c reg add "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Features"'
                    " /v TamperProtection /t REG_DWORD /d 0 /f",
                ),
                (
                    "Disable Defender via Group Policy",
                    'cmd.exe /c reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"'
                    " /v DisableAntiSpyware /t REG_DWORD /d 1 /f",
                ),
            ]
        )
    if config.disable_vbs:
        logon_commands.extend(
            [
                (
                    "Disable Device Guard",
                    "cmd.exe /c reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
                    " /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f",
                ),
                (
                    "Disable Credential Guard",
                    "cmd.exe /c reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard"
                    " /v RequirePlatformSecurityFeatures /t REG_DWORD /d 0 /f",
                ),
                (
                    "Disable HVCI",
                    'cmd.exe /c reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control'
                    '\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity"'
                    " /v Enabled /t REG_DWORD /d 0 /f",
                ),
                ("Enable Test Signing", "cmd.exe /c bcdedit /set testsigning on"),
            ]
        )
    for order, (desc, path) in enumerate(logon_commands, 1):
        cmd = _sub(first_logon, "SynchronousCommand")
        _sub(cmd, "Order", str(order))
        _sub(cmd, "CommandLine", path)
        _sub(cmd, "Description", desc)

    # International settings.
    intl = _component(settings, "Microsoft-Windows-International-Core")
    _sub(intl, "InputLocale", config.locale)
    _sub(intl, "SystemLocale", config.locale)
    _sub(intl, "UILanguage", config.locale)
    _sub(intl, "UserLocale", config.locale)


def generate_unattend_xml(config: UnattendConfig) -> str:
    """Build a complete ``autounattend.xml`` for unattended Windows installation.

    The XML configures disk partitioning (GPT with EFI, MSR, and Windows
    partitions), OOBE bypass, Administrator account activation, RDP, and
    PowerShell remoting.

    Args:
        config: Installation parameters including credentials and locale.

    Returns:
        The XML document as a string.

    Raises:
        ValueError: The edition is unknown and no product key was provided.
    """
    root = ET.Element("unattend", {"xmlns": _NS})

    _build_windows_pe_pass(root, config)
    _build_specialize_pass(root, config)
    _build_oobe_pass(root, config)

    ET.indent(root, space="    ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(
        root,
        encoding="unicode",
    )


def generate_unattend_iso(config: UnattendConfig) -> bytes:
    """Generate an ISO 9660 image containing ``autounattend.xml``.

    The ISO uses the ``OEMDRV`` volume label, which Windows Setup
    automatically searches for answer files on removable media.

    Args:
        config: Installation parameters including credentials and locale.

    Returns:
        Complete ISO 9660 image bytes, ready to attach as a virtual DVD.
    """
    xml_text = generate_unattend_xml(config)
    xml_bytes = b"\xef\xbb\xbf" + xml_text.encode("utf-8")
    return single_file_iso("AUTOUNATTEND.XML", xml_bytes)


# ---------------------------------------------------------------------------
# Defaults management
# ---------------------------------------------------------------------------

_ADMIN_DEFAULT = {"username": "Administrator", "password": "Adm1n1strat0r!"}
_LOWPRIV_DEFAULT = {"username": "lowpriv", "password": "l0Wpr1v!"}
_ROLES = {"administrator": _ADMIN_DEFAULT, "lowpriv": _LOWPRIV_DEFAULT}


def defaults_directory() -> Path:
    """Return the defaults directory, creating it if needed.

    Returns:
        Path to ``<XDG data>/winlabkit/data/defaults/``.
    """
    path = app_directory("data") / "defaults"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _defaults_file(role: str) -> Path:
    """Return the JSON file path for a credential role."""
    if role not in _ROLES:
        raise ValueError(f"Unknown Role {role!r}; expected 'administrator' or 'lowpriv'")
    return defaults_directory() / f"{role}.json"


def load_defaults(role: str) -> dict[str, str]:
    """Load credentials for a lab role.

    Resolution order: saved defaults file, then built-in fallback.

    Args:
        role: One of ``administrator`` or ``lowpriv``.

    Returns:
        Dict with ``username`` and ``password`` keys.

    Raises:
        ValueError: The role is unknown.
    """
    path = _defaults_file(role)
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "username" in data and "password" in data:
            return {"username": str(data["username"]), "password": str(data["password"])}
    return dict(_ROLES[role])


def save_defaults(role: str, username: str, password: str) -> Path:
    """Write credentials to the defaults file.

    Args:
        role: One of ``administrator`` or ``lowpriv``.
        username: Account name.
        password: Account password.

    Returns:
        Path to the written file.

    Raises:
        ValueError: The role is unknown.
    """
    path = _defaults_file(role)
    path.write_text(
        json.dumps({"username": username, "password": password}, indent=2) + "\n",
        encoding="utf-8",
    )
    return path


def show_defaults() -> dict[str, dict[str, str]]:
    """Return both roles with passwords masked.

    Returns:
        Dict keyed by role name, each with ``username`` and ``password``
        (masked as ``********``).
    """
    result: dict[str, dict[str, str]] = {}
    for role in _ROLES:
        creds = load_defaults(role)
        result[role] = {"username": creds["username"], "password": "********"}
    return result


def generate_vm_name(iso_path: str, *, images: list | None = None) -> str:
    """Generate a short, unique VM name from the ISO's WIM metadata.

    Format: ``<family>-<build>-<4hex>`` such as ``w11-26100-a3f1`` or
    ``srv-26100-07be``, where the family comes from the image's installation
    type and build. Falls back to ``lab-<8hex>`` when the ISO holds no
    readable WIM.

    Args:
        iso_path: Path to a Windows installation ISO.
        images: Pre-read image metadata; read from *iso_path* when ``None``.

    Returns:
        A unique VM name that is also a valid NetBIOS computer name (at most 15 characters).
    """
    import secrets

    if images is None:
        from ..wim import read_images

        try:
            images = read_images(iso_path)
        except OSError as exc:
            logger.debug("Could Not Read ISO Metadata: {}", exc)
            images = []
    if not images or not images[0].build:
        return f"lab-{secrets.token_hex(4)}"
    image = images[0]
    server = image.installation_type.lower().startswith("server")
    family = "srv" if server else "w11" if image.build >= 22000 else "w10"
    return f"{family}-{image.build}-{secrets.token_hex(2)}"


def derive_computer_name(vm_name: str) -> str:
    """Derive a NetBIOS computer name from a VM name.

    Uppercases the name, replaces non-alphanumeric characters with hyphens,
    collapses consecutive hyphens, strips leading and trailing hyphens, and
    truncates to 15 characters (the NetBIOS limit).

    Args:
        vm_name: Hyper-V virtual machine name.

    Returns:
        A valid NetBIOS computer name, or empty string if the input
        produces no alphanumeric characters.
    """
    name = vm_name.upper()
    name = re.sub(r"[^A-Z0-9]", "-", name)
    name = re.sub(r"-{2,}", "-", name)
    name = name.strip("-")
    return name[:15]
