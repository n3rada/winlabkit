# winlabkit/core/ioctl.py

"""Decode and look up Windows I/O Control (IOCTL) codes."""

from __future__ import annotations

# Built-in imports
from dataclasses import dataclass

METHOD_NAMES: dict[int, str] = {
    0: "METHOD_BUFFERED",
    1: "METHOD_IN_DIRECT",
    2: "METHOD_OUT_DIRECT",
    3: "METHOD_NEITHER",
}

ACCESS_NAMES: dict[int, str] = {
    0: "FILE_ANY_ACCESS",
    1: "FILE_READ_ACCESS",
    2: "FILE_WRITE_ACCESS",
    3: "FILE_READ_WRITE_ACCESS",
}

DEVICE_TYPES: dict[int, str] = {
    0x0001: "FILE_DEVICE_BEEP",
    0x0002: "FILE_DEVICE_CD_ROM",
    0x0003: "FILE_DEVICE_CD_ROM_FILE_SYSTEM",
    0x0004: "FILE_DEVICE_CONTROLLER",
    0x0005: "FILE_DEVICE_DATALINK",
    0x0006: "FILE_DEVICE_DFS",
    0x0007: "FILE_DEVICE_DISK",
    0x0008: "FILE_DEVICE_DISK_FILE_SYSTEM",
    0x0009: "FILE_DEVICE_FILE_SYSTEM",
    0x000A: "FILE_DEVICE_INPORT_PORT",
    0x000B: "FILE_DEVICE_KEYBOARD",
    0x000C: "FILE_DEVICE_MAILSLOT",
    0x000D: "FILE_DEVICE_MIDI_IN",
    0x000E: "FILE_DEVICE_MIDI_OUT",
    0x000F: "FILE_DEVICE_MOUSE",
    0x0010: "FILE_DEVICE_MULTI_UNC_PROVIDER",
    0x0011: "FILE_DEVICE_NAMED_PIPE",
    0x0012: "FILE_DEVICE_NETWORK",
    0x0013: "FILE_DEVICE_NETWORK_BROWSER",
    0x0014: "FILE_DEVICE_NETWORK_FILE_SYSTEM",
    0x0015: "FILE_DEVICE_NULL",
    0x0016: "FILE_DEVICE_PARALLEL_PORT",
    0x0017: "FILE_DEVICE_PHYSICAL_NETCARD",
    0x0018: "FILE_DEVICE_PRINTER",
    0x0019: "FILE_DEVICE_SCANNER",
    0x001A: "FILE_DEVICE_SERIAL_MOUSE_PORT",
    0x001B: "FILE_DEVICE_SERIAL_PORT",
    0x001C: "FILE_DEVICE_SCREEN",
    0x001D: "FILE_DEVICE_SOUND",
    0x001E: "FILE_DEVICE_STREAMS",
    0x001F: "FILE_DEVICE_TAPE",
    0x0020: "FILE_DEVICE_TAPE_FILE_SYSTEM",
    0x0021: "FILE_DEVICE_TRANSPORT",
    0x0022: "FILE_DEVICE_UNKNOWN",
    0x0023: "FILE_DEVICE_VIDEO",
    0x0024: "FILE_DEVICE_VIRTUAL_DISK",
    0x0025: "FILE_DEVICE_WAVE_IN",
    0x0026: "FILE_DEVICE_WAVE_OUT",
    0x0027: "FILE_DEVICE_8042_PORT",
    0x0028: "FILE_DEVICE_NETWORK_REDIRECTOR",
    0x0029: "FILE_DEVICE_BATTERY",
    0x002A: "FILE_DEVICE_BUS_EXTENDER",
    0x002B: "FILE_DEVICE_MODEM",
    0x002C: "FILE_DEVICE_VDM",
    0x002D: "FILE_DEVICE_MASS_STORAGE",
    0x002E: "FILE_DEVICE_SMB",
    0x002F: "FILE_DEVICE_KS",
    0x0030: "FILE_DEVICE_CHANGER",
    0x0031: "FILE_DEVICE_SMARTCARD",
    0x0032: "FILE_DEVICE_ACPI",
    0x0033: "FILE_DEVICE_DVD",
    0x0034: "FILE_DEVICE_FULLSCREEN_VIDEO",
    0x0035: "FILE_DEVICE_DFS_FILE_SYSTEM",
    0x0036: "FILE_DEVICE_DFS_VOLUME",
    0x0037: "FILE_DEVICE_SERENUM",
    0x0038: "FILE_DEVICE_TERMSRV",
    0x0039: "FILE_DEVICE_KSEC",
    0x003A: "FILE_DEVICE_FIPS",
    0x003B: "FILE_DEVICE_INFINIBAND",
    0x003E: "FILE_DEVICE_VMBUS",
    0x003F: "FILE_DEVICE_CRYPT_PROVIDER",
    0x0040: "FILE_DEVICE_WPD",
    0x0041: "FILE_DEVICE_BLUETOOTH",
    0x0042: "FILE_DEVICE_MT_COMPOSITE",
    0x0043: "FILE_DEVICE_MT_TRANSPORT",
    0x0044: "FILE_DEVICE_BIOMETRIC",
    0x0045: "FILE_DEVICE_PMI",
    0x0046: "FILE_DEVICE_EHSTOR",
    0x0047: "FILE_DEVICE_DEVAPI",
    0x0048: "FILE_DEVICE_GPIO",
    0x0049: "FILE_DEVICE_USBEX",
    0x0050: "FILE_DEVICE_CONSOLE",
    0x0051: "FILE_DEVICE_NFP",
    0x0052: "FILE_DEVICE_SYSENV",
    0x0053: "FILE_DEVICE_VIRTUAL_BLOCK",
    0x0054: "FILE_DEVICE_POINT_OF_SERVICE",
    0x0055: "FILE_DEVICE_STORAGE_REPLICATION",
    0x0056: "FILE_DEVICE_TRUST_ENV",
    0x0057: "FILE_DEVICE_UCM",
    0x0058: "FILE_DEVICE_UCMTCPCI",
    0x0059: "FILE_DEVICE_PERSISTENT_MEMORY",
    0x005A: "FILE_DEVICE_NVDIMM",
    0x005B: "FILE_DEVICE_HOLOGRAPHIC",
    0x005C: "FILE_DEVICE_SDFXHCI",
    0x005D: "FILE_DEVICE_UCMUCSI",
    0x005E: "FILE_DEVICE_PRM",
    0x005F: "FILE_DEVICE_EVENT_COLLECTOR",
    0x0060: "FILE_DEVICE_USB_CONNECTOR_MANAGER",
    0x0061: "FILE_DEVICE_SOUNDWIRE",
}


def _ctl_code(device_type: int, function: int, method: int, access: int) -> int:
    return (device_type << 16) | (access << 14) | (function << 2) | method


@dataclass(frozen=True, slots=True)
class DecodedIoctl:
    """Decoded components of a Windows IOCTL code."""

    code: int
    device_type: int
    function: int
    method: int
    access: int
    name: str | None = None

    @property
    def device_type_name(self) -> str:
        """Human-readable device type or hex fallback."""
        return DEVICE_TYPES.get(self.device_type, f"0x{self.device_type:04X}")

    @property
    def method_name(self) -> str:
        """Human-readable I/O method."""
        return METHOD_NAMES.get(self.method, f"0x{self.method:X}")

    @property
    def access_name(self) -> str:
        """Human-readable access requirement."""
        return ACCESS_NAMES.get(self.access, f"0x{self.access:X}")

    @property
    def is_vendor(self) -> bool:
        """True when the device type is in the vendor-defined range."""
        return self.device_type >= 0x8000

    def to_dict(self) -> dict:
        """Serialize to a JSON-friendly dictionary."""
        result: dict = {
            "code": f"0x{self.code:08X}",
            "deviceType": self.device_type_name,
            "deviceTypeId": f"0x{self.device_type:04X}",
            "function": f"0x{self.function:03X}",
            "method": self.method_name,
            "access": self.access_name,
        }
        if self.name:
            result["name"] = self.name
        if self.is_vendor:
            result["vendor"] = True
        return result


def decode(code: int) -> DecodedIoctl:
    """Decode a 32-bit IOCTL code into its CTL_CODE components.

    Args:
        code: The IOCTL value.

    Returns:
        Decoded components with an optional symbolic name.
    """
    device_type = (code >> 16) & 0xFFFF
    access = (code >> 14) & 0x3
    function = (code >> 2) & 0xFFF
    method = code & 0x3
    name = KNOWN_IOCTLS.get(code)
    return DecodedIoctl(
        code=code,
        device_type=device_type,
        function=function,
        method=method,
        access=access,
        name=name,
    )


def encode(device_type: int, function: int, method: int, access: int) -> int:
    """Build an IOCTL code from CTL_CODE components.

    Args:
        device_type: Device type (16 bits).
        function: Function code (12 bits).
        method: I/O method (2 bits).
        access: Required access (2 bits).
    """
    return _ctl_code(device_type, function, method, access)


def list_ioctls(*, device: str | None = None) -> list[DecodedIoctl]:
    """Return known IOCTL codes, optionally filtered by keyword.

    Args:
        device: Case-insensitive substring matched against the device type
            name and the IOCTL name (e.g. ``"scsi"``, ``"disk"``, ``"serial"``).
    """
    results: list[DecodedIoctl] = []
    for code in sorted(KNOWN_IOCTLS):
        entry = decode(code)
        if device:
            needle = device.lower()
            haystack = f"{entry.device_type_name} {entry.name or ''}".lower()
            if needle not in haystack:
                continue
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# Well-known IOCTL constants from the Windows SDK headers.
# Source: devioctl.h, ntdddisk.h, ntddscsi.h, ntddser.h, ntddvol.h,
#         winioctl.h, mountmgr.h, ndisguid.h (Windows SDK 10.0.26100).
# ---------------------------------------------------------------------------

KNOWN_IOCTLS: dict[int, str] = {
    # Disk (FILE_DEVICE_DISK = 0x0007)
    _ctl_code(0x0007, 0x0000, 0, 0): "IOCTL_DISK_GET_DRIVE_GEOMETRY",
    _ctl_code(0x0007, 0x0001, 0, 0): "IOCTL_DISK_GET_PARTITION_INFO",
    _ctl_code(0x0007, 0x0002, 0, 3): "IOCTL_DISK_SET_PARTITION_INFO",
    _ctl_code(0x0007, 0x0003, 0, 0): "IOCTL_DISK_GET_DRIVE_LAYOUT",
    _ctl_code(0x0007, 0x0004, 0, 3): "IOCTL_DISK_SET_DRIVE_LAYOUT",
    _ctl_code(0x0007, 0x0005, 0, 3): "IOCTL_DISK_VERIFY",
    _ctl_code(0x0007, 0x0006, 0, 3): "IOCTL_DISK_FORMAT_TRACKS",
    _ctl_code(0x0007, 0x0008, 0, 0): "IOCTL_DISK_PERFORMANCE",
    _ctl_code(0x0007, 0x0009, 0, 0): "IOCTL_DISK_IS_WRITABLE",
    _ctl_code(0x0007, 0x000B, 0, 3): "IOCTL_DISK_FORMAT_TRACKS_EX",
    _ctl_code(0x0007, 0x0010, 0, 0): "IOCTL_DISK_CHECK_VERIFY",
    _ctl_code(0x0007, 0x0011, 0, 1): "IOCTL_DISK_MEDIA_REMOVAL",
    _ctl_code(0x0007, 0x0012, 0, 1): "IOCTL_DISK_EJECT_MEDIA",
    _ctl_code(0x0007, 0x0013, 0, 1): "IOCTL_DISK_LOAD_MEDIA",
    _ctl_code(0x0007, 0x0014, 0, 1): "IOCTL_DISK_RESERVE",
    _ctl_code(0x0007, 0x0015, 0, 1): "IOCTL_DISK_RELEASE",
    _ctl_code(0x0007, 0x0016, 0, 0): "IOCTL_DISK_FIND_NEW_DEVICES",
    _ctl_code(0x0007, 0x0100, 0, 0): "IOCTL_DISK_GET_PARTITION_INFO_EX",
    _ctl_code(0x0007, 0x0101, 0, 3): "IOCTL_DISK_SET_PARTITION_INFO_EX",
    _ctl_code(0x0007, 0x0102, 0, 0): "IOCTL_DISK_GET_DRIVE_LAYOUT_EX",
    _ctl_code(0x0007, 0x0103, 0, 3): "IOCTL_DISK_SET_DRIVE_LAYOUT_EX",
    _ctl_code(0x0007, 0x0104, 0, 0): "IOCTL_DISK_CREATE_DISK",
    _ctl_code(0x0007, 0x0105, 0, 0): "IOCTL_DISK_GET_LENGTH_INFO",
    _ctl_code(0x0007, 0x0106, 0, 0): "IOCTL_DISK_GET_DRIVE_GEOMETRY_EX",
    _ctl_code(0x0007, 0x0119, 0, 0): "IOCTL_DISK_GET_DISK_ATTRIBUTES",
    _ctl_code(0x0007, 0x011A, 0, 3): "IOCTL_DISK_SET_DISK_ATTRIBUTES",
    _ctl_code(0x0007, 0x0160, 0, 3): "IOCTL_DISK_DELETE_DRIVE_LAYOUT",
    _ctl_code(0x0007, 0x0190, 0, 3): "IOCTL_DISK_UPDATE_DRIVE_SIZE",
    _ctl_code(0x0007, 0x0191, 0, 3): "IOCTL_DISK_GROW_PARTITION",
    _ctl_code(0x0007, 0x020D, 0, 0): "IOCTL_DISK_GET_CACHE_INFORMATION",
    _ctl_code(0x0007, 0x020E, 0, 3): "IOCTL_DISK_SET_CACHE_INFORMATION",
    _ctl_code(0x0007, 0x0300, 0, 3): "IOCTL_DISK_PERFORMANCE_OFF",
    # Storage (FILE_DEVICE_MASS_STORAGE = 0x002D)
    _ctl_code(0x002D, 0x0500, 0, 0): "IOCTL_STORAGE_CHECK_VERIFY",
    _ctl_code(0x002D, 0x0501, 0, 1): "IOCTL_STORAGE_MEDIA_REMOVAL",
    _ctl_code(0x002D, 0x0502, 0, 1): "IOCTL_STORAGE_EJECT_MEDIA",
    _ctl_code(0x002D, 0x0503, 0, 1): "IOCTL_STORAGE_LOAD_MEDIA",
    _ctl_code(0x002D, 0x0504, 0, 1): "IOCTL_STORAGE_RESERVE",
    _ctl_code(0x002D, 0x0505, 0, 1): "IOCTL_STORAGE_RELEASE",
    _ctl_code(0x002D, 0x0506, 0, 0): "IOCTL_STORAGE_FIND_NEW_DEVICES",
    _ctl_code(0x002D, 0x0507, 0, 3): "IOCTL_STORAGE_EJECTION_CONTROL",
    _ctl_code(0x002D, 0x0508, 0, 3): "IOCTL_STORAGE_MCN_CONTROL",
    _ctl_code(0x002D, 0x0509, 0, 0): "IOCTL_STORAGE_GET_MEDIA_TYPES",
    _ctl_code(0x002D, 0x050A, 0, 0): "IOCTL_STORAGE_GET_MEDIA_TYPES_EX",
    _ctl_code(0x002D, 0x050B, 0, 0): "IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER",
    _ctl_code(0x002D, 0x050C, 0, 0): "IOCTL_STORAGE_GET_HOTPLUG_INFO",
    _ctl_code(0x002D, 0x050D, 0, 3): "IOCTL_STORAGE_SET_HOTPLUG_INFO",
    _ctl_code(0x002D, 0x0510, 0, 3): "IOCTL_STORAGE_RESET_BUS",
    _ctl_code(0x002D, 0x0511, 0, 3): "IOCTL_STORAGE_RESET_DEVICE",
    _ctl_code(0x002D, 0x0520, 0, 0): "IOCTL_STORAGE_GET_DEVICE_NUMBER",
    _ctl_code(0x002D, 0x0521, 0, 0): "IOCTL_STORAGE_PREDICT_FAILURE",
    _ctl_code(0x002D, 0x0560, 0, 0): "IOCTL_STORAGE_READ_CAPACITY",
    _ctl_code(0x002D, 0x0500, 0, 0): "IOCTL_STORAGE_CHECK_VERIFY2",
    _ctl_code(0x002D, 0x0E00, 0, 0): "IOCTL_STORAGE_QUERY_PROPERTY",
    _ctl_code(0x002D, 0x0E04, 0, 0): "IOCTL_STORAGE_GET_BC_PROPERTIES",
    _ctl_code(0x002D, 0x0E0D, 0, 0): "IOCTL_STORAGE_CHECK_PRIORITY_HINT_SUPPORT",
    # Volume (FILE_DEVICE_NETWORK_FILE_SYSTEM = 0x0014 is wrong; volumes use 'V')
    # Actually volumes use a mix — these come from winioctl.h
    _ctl_code(0x0056, 0x0000, 0, 0): "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS",
    _ctl_code(0x0056, 0x0003, 0, 0): "IOCTL_VOLUME_IS_CLUSTERED",
    _ctl_code(0x0056, 0x000B, 0, 0): "IOCTL_VOLUME_ONLINE",
    _ctl_code(0x0056, 0x000C, 0, 0): "IOCTL_VOLUME_OFFLINE",
    # File system (FILE_DEVICE_FILE_SYSTEM = 0x0009)
    _ctl_code(0x0009, 0x0001, 0, 0): "FSCTL_REQUEST_OPLOCK_LEVEL_1",
    _ctl_code(0x0009, 0x0002, 0, 0): "FSCTL_REQUEST_OPLOCK_LEVEL_2",
    _ctl_code(0x0009, 0x0003, 0, 0): "FSCTL_REQUEST_BATCH_OPLOCK",
    _ctl_code(0x0009, 0x0004, 0, 0): "FSCTL_OPLOCK_BREAK_ACKNOWLEDGE",
    _ctl_code(0x0009, 0x0005, 0, 0): "FSCTL_OPBATCH_ACK_CLOSE_PENDING",
    _ctl_code(0x0009, 0x0006, 0, 0): "FSCTL_OPLOCK_BREAK_NOTIFY",
    _ctl_code(0x0009, 0x0007, 0, 0): "FSCTL_LOCK_VOLUME",
    _ctl_code(0x0009, 0x0008, 0, 0): "FSCTL_UNLOCK_VOLUME",
    _ctl_code(0x0009, 0x0009, 0, 0): "FSCTL_DISMOUNT_VOLUME",
    _ctl_code(0x0009, 0x000C, 0, 0): "FSCTL_IS_VOLUME_MOUNTED",
    _ctl_code(0x0009, 0x000D, 0, 0): "FSCTL_IS_PATHNAME_VALID",
    _ctl_code(0x0009, 0x000E, 0, 0): "FSCTL_MARK_VOLUME_DIRTY",
    _ctl_code(0x0009, 0x0011, 0, 0): "FSCTL_QUERY_RETRIEVAL_POINTERS",
    _ctl_code(0x0009, 0x0012, 0, 0): "FSCTL_GET_COMPRESSION",
    _ctl_code(0x0009, 0x0013, 0, 3): "FSCTL_SET_COMPRESSION",
    _ctl_code(0x0009, 0x0019, 0, 0): "FSCTL_SET_REPARSE_POINT",
    _ctl_code(0x0009, 0x001A, 0, 0): "FSCTL_GET_REPARSE_POINT",
    _ctl_code(0x0009, 0x001B, 0, 0): "FSCTL_DELETE_REPARSE_POINT",
    _ctl_code(0x0009, 0x001C, 3, 0): "FSCTL_ENUM_USN_DATA",
    _ctl_code(0x0009, 0x001D, 0, 0): "FSCTL_SECURITY_ID_CHECK",
    _ctl_code(0x0009, 0x001E, 3, 0): "FSCTL_READ_USN_JOURNAL",
    _ctl_code(0x0009, 0x001F, 0, 0): "FSCTL_SET_OBJECT_ID_EXTENDED",
    _ctl_code(0x0009, 0x0020, 0, 0): "FSCTL_CREATE_OR_GET_OBJECT_ID",
    _ctl_code(0x0009, 0x0021, 0, 0): "FSCTL_SET_SPARSE",
    _ctl_code(0x0009, 0x0022, 0, 0): "FSCTL_SET_ZERO_DATA",
    _ctl_code(0x0009, 0x0023, 3, 0): "FSCTL_QUERY_ALLOCATED_RANGES",
    _ctl_code(0x0009, 0x0024, 0, 0): "FSCTL_ENABLE_UPGRADE",
    _ctl_code(0x0009, 0x0025, 0, 0): "FSCTL_SET_ENCRYPTION",
    _ctl_code(0x0009, 0x0027, 0, 0): "FSCTL_ENCRYPTION_FSCTL_IO",
    _ctl_code(0x0009, 0x0028, 0, 0): "FSCTL_WRITE_RAW_ENCRYPTED",
    _ctl_code(0x0009, 0x0029, 0, 0): "FSCTL_READ_RAW_ENCRYPTED",
    _ctl_code(0x0009, 0x002A, 3, 0): "FSCTL_CREATE_USN_JOURNAL",
    _ctl_code(0x0009, 0x002B, 0, 0): "FSCTL_READ_FILE_USN_DATA",
    _ctl_code(0x0009, 0x002C, 0, 0): "FSCTL_WRITE_USN_CLOSE_RECORD",
    _ctl_code(0x0009, 0x002D, 0, 0): "FSCTL_EXTEND_VOLUME",
    _ctl_code(0x0009, 0x002E, 0, 0): "FSCTL_QUERY_USN_JOURNAL",
    _ctl_code(0x0009, 0x002F, 3, 0): "FSCTL_DELETE_USN_JOURNAL",
    _ctl_code(0x0009, 0x0030, 0, 0): "FSCTL_MARK_HANDLE",
    _ctl_code(0x0009, 0x0031, 0, 0): "FSCTL_SIS_COPYFILE",
    _ctl_code(0x0009, 0x0033, 0, 0): "FSCTL_RECALL_FILE",
    _ctl_code(0x0009, 0x003B, 3, 0): "FSCTL_READ_FROM_PLEX",
    _ctl_code(0x0009, 0x003C, 0, 0): "FSCTL_FILE_PREFETCH",
    _ctl_code(0x0009, 0x003D, 0, 0): "FSCTL_MAKE_MEDIA_COMPATIBLE",
    _ctl_code(0x0009, 0x003E, 0, 0): "FSCTL_SET_DEFECT_MANAGEMENT",
    _ctl_code(0x0009, 0x003F, 0, 0): "FSCTL_QUERY_SPARING_INFO",
    _ctl_code(0x0009, 0x0040, 0, 0): "FSCTL_QUERY_ON_DISK_VOLUME_INFO",
    _ctl_code(0x0009, 0x0041, 0, 0): "FSCTL_SET_VOLUME_COMPRESSION_STATE",
    _ctl_code(0x0009, 0x0049, 0, 0): "FSCTL_TXFS_MODIFY_RM",
    _ctl_code(0x0009, 0x004A, 0, 0): "FSCTL_TXFS_QUERY_RM_INFORMATION",
    _ctl_code(0x0009, 0x004E, 0, 0): "FSCTL_TXFS_GET_METADATA_INFO",
    _ctl_code(0x0009, 0x004F, 0, 0): "FSCTL_TXFS_GET_TRANSACTED_VERSION",
    _ctl_code(0x0009, 0x0053, 0, 0): "FSCTL_TXFS_CREATE_MINIVERSION",
    _ctl_code(0x0009, 0x0058, 0, 0): "FSCTL_TXFS_TRANSACTION_ACTIVE",
    _ctl_code(0x0009, 0x005C, 0, 0): "FSCTL_SET_ZERO_ON_DEALLOCATION",
    _ctl_code(0x0009, 0x005D, 0, 0): "FSCTL_SET_REPAIR",
    _ctl_code(0x0009, 0x005E, 0, 0): "FSCTL_GET_REPAIR",
    _ctl_code(0x0009, 0x005F, 0, 0): "FSCTL_WAIT_FOR_REPAIR",
    _ctl_code(0x0009, 0x0060, 0, 0): "FSCTL_INITIATE_REPAIR",
    _ctl_code(0x0009, 0x0061, 0, 0): "FSCTL_CSC_INTERNAL",
    _ctl_code(0x0009, 0x0062, 0, 0): "FSCTL_SHRINK_VOLUME",
    _ctl_code(0x0009, 0x0063, 0, 0): "FSCTL_SET_SHORT_NAME_BEHAVIOR",
    _ctl_code(0x0009, 0x0064, 0, 0): "FSCTL_DFSR_SET_GHOST_HANDLE_STATE",
    _ctl_code(0x0009, 0x0068, 0, 0): "FSCTL_TXFS_LIST_TRANSACTION_LOCKED_FILES",
    _ctl_code(0x0009, 0x0069, 0, 0): "FSCTL_TXFS_LIST_TRANSACTIONS",
    _ctl_code(0x0009, 0x006E, 0, 0): "FSCTL_QUERY_PAGEFILE_ENCRYPTION",
    _ctl_code(0x0009, 0x0071, 0, 0): "FSCTL_RESET_VOLUME_ALLOCATION_HINTS",
    _ctl_code(0x0009, 0x0073, 0, 0): "FSCTL_QUERY_DEPENDENT_VOLUME",
    _ctl_code(0x0009, 0x0074, 0, 0): "FSCTL_SD_GLOBAL_CHANGE",
    _ctl_code(0x0009, 0x0078, 0, 0): "FSCTL_TXFS_READ_BACKUP_INFORMATION2",
    _ctl_code(0x0009, 0x007B, 0, 0): "FSCTL_LOOKUP_STREAM_FROM_CLUSTER",
    _ctl_code(0x0009, 0x007C, 0, 0): "FSCTL_TXFS_WRITE_BACKUP_INFORMATION2",
    _ctl_code(0x0009, 0x007D, 0, 0): "FSCTL_FILE_TYPE_NOTIFICATION",
    _ctl_code(0x0009, 0x0082, 0, 0): "FSCTL_GET_BOOT_AREA_INFO",
    _ctl_code(0x0009, 0x0083, 0, 0): "FSCTL_GET_RETRIEVAL_POINTER_BASE",
    _ctl_code(0x0009, 0x0087, 0, 0): "FSCTL_SET_PERSISTENT_VOLUME_STATE",
    _ctl_code(0x0009, 0x0088, 0, 0): "FSCTL_QUERY_PERSISTENT_VOLUME_STATE",
    _ctl_code(0x0009, 0x0089, 0, 0): "FSCTL_REQUEST_OPLOCK",
    _ctl_code(0x0009, 0x0090, 0, 0): "FSCTL_CSV_TUNNEL_REQUEST",
    _ctl_code(0x0009, 0x0091, 0, 0): "FSCTL_IS_CSV_FILE",
    _ctl_code(0x0009, 0x0092, 0, 0): "FSCTL_QUERY_FILE_SYSTEM_RECOGNITION",
    _ctl_code(0x0009, 0x0093, 0, 0): "FSCTL_CSV_GET_VOLUME_PATH_NAME",
    _ctl_code(0x0009, 0x0094, 0, 0): "FSCTL_CSV_GET_VOLUME_NAME_FOR_VOLUME_MOUNT_POINT",
    _ctl_code(0x0009, 0x0095, 0, 0): "FSCTL_CSV_GET_VOLUME_PATH_NAMES_FOR_VOLUME_NAME",
    _ctl_code(0x0009, 0x0096, 0, 0): "FSCTL_IS_FILE_ON_CSV_VOLUME",
    _ctl_code(0x0009, 0x0098, 0, 0): "FSCTL_CORRUPTION_HANDLING",
    _ctl_code(0x0009, 0x009C, 0, 0): "FSCTL_OFFLOAD_READ",
    _ctl_code(0x0009, 0x009D, 0, 0): "FSCTL_OFFLOAD_WRITE",
    _ctl_code(0x0009, 0x00A2, 0, 0): "FSCTL_SET_PURGE_FAILURE_MODE",
    _ctl_code(0x0009, 0x00A7, 0, 0): "FSCTL_QUERY_FILE_REGIONS",
    _ctl_code(0x0009, 0x00AA, 0, 0): "FSCTL_DEDUP_FILE",
    _ctl_code(0x0009, 0x00AB, 0, 0): "FSCTL_DEDUP_QUERY_FILE_HASHES",
    _ctl_code(0x0009, 0x00B4, 0, 0): "FSCTL_INITIATE_FILE_METADATA_OPTIMIZATION",
    _ctl_code(0x0009, 0x00C4, 0, 0): "FSCTL_GET_INTEGRITY_INFORMATION",
    _ctl_code(0x0009, 0x00C5, 0, 3): "FSCTL_SET_INTEGRITY_INFORMATION",
    _ctl_code(0x0009, 0x00C6, 0, 0): "FSCTL_QUERY_FILE_LAYOUT",
    # SCSI (FILE_DEVICE_CONTROLLER = 0x0004)
    _ctl_code(0x0004, 0x0500, 0, 0): "IOCTL_SCSI_PASS_THROUGH",
    _ctl_code(0x0004, 0x0501, 0, 3): "IOCTL_SCSI_MINIPORT",
    _ctl_code(0x0004, 0x0502, 0, 0): "IOCTL_SCSI_GET_INQUIRY_DATA",
    _ctl_code(0x0004, 0x0503, 0, 0): "IOCTL_SCSI_GET_CAPABILITIES",
    _ctl_code(0x0004, 0x0504, 0, 0): "IOCTL_SCSI_PASS_THROUGH_DIRECT",
    _ctl_code(0x0004, 0x0505, 0, 0): "IOCTL_SCSI_GET_ADDRESS",
    _ctl_code(0x0004, 0x0506, 0, 3): "IOCTL_SCSI_RESCAN_BUS",
    _ctl_code(0x0004, 0x0507, 0, 0): "IOCTL_SCSI_GET_DUMP_POINTERS",
    _ctl_code(0x0004, 0x0508, 0, 0): "IOCTL_SCSI_FREE_DUMP_POINTERS",
    _ctl_code(0x0004, 0x040B, 0, 0): "IOCTL_SCSI_PASS_THROUGH_EX",
    _ctl_code(0x0004, 0x040C, 0, 0): "IOCTL_SCSI_PASS_THROUGH_DIRECT_EX",
    # Serial port (FILE_DEVICE_SERIAL_PORT = 0x001B)
    _ctl_code(0x001B, 0x0001, 0, 0): "IOCTL_SERIAL_SET_BAUD_RATE",
    _ctl_code(0x001B, 0x0004, 0, 0): "IOCTL_SERIAL_SET_LINE_CONTROL",
    _ctl_code(0x001B, 0x0006, 0, 0): "IOCTL_SERIAL_SET_TIMEOUTS",
    _ctl_code(0x001B, 0x000A, 0, 0): "IOCTL_SERIAL_GET_BAUD_RATE",
    _ctl_code(0x001B, 0x000B, 0, 0): "IOCTL_SERIAL_GET_LINE_CONTROL",
    _ctl_code(0x001B, 0x000C, 0, 0): "IOCTL_SERIAL_GET_TIMEOUTS",
    _ctl_code(0x001B, 0x000D, 0, 0): "IOCTL_SERIAL_GET_CHARS",
    _ctl_code(0x001B, 0x000E, 0, 0): "IOCTL_SERIAL_SET_CHARS",
    _ctl_code(0x001B, 0x0013, 0, 0): "IOCTL_SERIAL_GET_HANDFLOW",
    _ctl_code(0x001B, 0x0014, 0, 0): "IOCTL_SERIAL_SET_HANDFLOW",
    _ctl_code(0x001B, 0x0018, 0, 0): "IOCTL_SERIAL_GET_WAIT_MASK",
    _ctl_code(0x001B, 0x0019, 0, 0): "IOCTL_SERIAL_SET_WAIT_MASK",
    _ctl_code(0x001B, 0x001A, 0, 0): "IOCTL_SERIAL_WAIT_ON_MASK",
    _ctl_code(0x001B, 0x001B, 0, 0): "IOCTL_SERIAL_PURGE",
    _ctl_code(0x001B, 0x001D, 0, 0): "IOCTL_SERIAL_GET_COMMSTATUS",
    _ctl_code(0x001B, 0x001E, 0, 0): "IOCTL_SERIAL_GET_PROPERTIES",
    # Mount manager (FILE_DEVICE_NETWORK reused at 0x006D — actually 'm')
    # mountmgr.h uses MOUNTMGRCONTROLTYPE = 0x006D = 109 = 'm'
    _ctl_code(0x006D, 0x0000, 0, 0): "IOCTL_MOUNTMGR_CREATE_POINT",
    _ctl_code(0x006D, 0x0001, 0, 0): "IOCTL_MOUNTMGR_DELETE_POINTS",
    _ctl_code(0x006D, 0x0002, 0, 0): "IOCTL_MOUNTMGR_QUERY_POINTS",
    _ctl_code(0x006D, 0x0003, 0, 0): "IOCTL_MOUNTMGR_DELETE_POINTS_DBONLY",
    _ctl_code(0x006D, 0x0004, 0, 0): "IOCTL_MOUNTMGR_NEXT_DRIVE_LETTER",
    _ctl_code(0x006D, 0x0005, 0, 0): "IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS",
    _ctl_code(0x006D, 0x0006, 0, 0): "IOCTL_MOUNTMGR_VOLUME_MOUNT_POINT_CREATED",
    _ctl_code(0x006D, 0x0007, 0, 0): "IOCTL_MOUNTMGR_VOLUME_MOUNT_POINT_DELETED",
    _ctl_code(0x006D, 0x0008, 0, 0): "IOCTL_MOUNTMGR_CHANGE_NOTIFY",
    _ctl_code(0x006D, 0x0009, 0, 0): "IOCTL_MOUNTMGR_KEEP_LINKS_WHEN_OFFLINE",
    _ctl_code(0x006D, 0x000A, 0, 0): "IOCTL_MOUNTMGR_CHECK_UNPROCESSED_VOLUMES",
    _ctl_code(0x006D, 0x000B, 0, 0): "IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION",
    _ctl_code(0x006D, 0x000D, 0, 0): "IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH",
    _ctl_code(0x006D, 0x000E, 0, 0): "IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS",
    _ctl_code(0x006D, 0x000F, 0, 0): "IOCTL_MOUNTMGR_SCRUB_REGISTRY",
    _ctl_code(0x006D, 0x0010, 0, 0): "IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT",
    _ctl_code(0x006D, 0x0011, 0, 0): "IOCTL_MOUNTMGR_SET_AUTO_MOUNT",
    # Keyboard (FILE_DEVICE_KEYBOARD = 0x000B)
    _ctl_code(0x000B, 0x0000, 0, 0): "IOCTL_KEYBOARD_QUERY_ATTRIBUTES",
    _ctl_code(0x000B, 0x0001, 0, 0): "IOCTL_KEYBOARD_SET_TYPEMATIC",
    _ctl_code(0x000B, 0x0002, 0, 0): "IOCTL_KEYBOARD_QUERY_INDICATOR_TRANSLATION",
    _ctl_code(0x000B, 0x0010, 0, 0): "IOCTL_KEYBOARD_QUERY_INDICATORS",
    _ctl_code(0x000B, 0x0011, 0, 0): "IOCTL_KEYBOARD_SET_INDICATORS",
    _ctl_code(0x000B, 0x0020, 0, 0): "IOCTL_KEYBOARD_QUERY_TYPEMATIC",
    # Mouse (FILE_DEVICE_MOUSE = 0x000F)
    _ctl_code(0x000F, 0x0000, 0, 0): "IOCTL_MOUSE_QUERY_ATTRIBUTES",
}
