# winlabkit/core/utils/iso9660.py

"""Minimal ISO 9660 writer for packaging a single file onto a virtual DVD."""

from __future__ import annotations

# Built-in imports
import re
import struct
from datetime import UTC, datetime

SECTOR_SIZE = 2048
# Level 2 allows up to 31 characters total (name + dot + extension + ";1").
# Level 1 restricts to 8.3 but AUTOUNATTEND.XML requires 12.3.
_FILENAME_RE = re.compile(r"^[A-Z0-9_]{1,27}(?:\.[A-Z0-9_]{1,3})?$")


def _both16(value: int) -> bytes:
    """Encode a 16-bit integer in both-endian format (little then big)."""
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both32(value: int) -> bytes:
    """Encode a 32-bit integer in both-endian format (little then big)."""
    return struct.pack("<I", value) + struct.pack(">I", value)


def _pad(data: bytes, size: int) -> bytes:
    """Pad data with zeros to exactly the given size."""
    return data + b"\x00" * (size - len(data))


def _pad_sector(data: bytes) -> bytes:
    """Pad data to a sector boundary."""
    remainder = len(data) % SECTOR_SIZE
    if remainder:
        data += b"\x00" * (SECTOR_SIZE - remainder)
    return data


def _dir_datetime(dt: datetime) -> bytes:
    """Encode a datetime as a 7-byte directory record timestamp."""
    return bytes(
        [
            dt.year - 1900,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second,
            0,  # GMT offset in 15-minute intervals
        ]
    )


def _pvd_datetime(dt: datetime) -> bytes:
    """Encode a datetime as a 17-byte PVD ASCII timestamp."""
    text = dt.strftime("%Y%m%d%H%M%S") + "00"
    return text.encode("ascii") + b"\x00"


def _directory_record(
    identifier: bytes,
    extent_lba: int,
    data_length: int,
    is_directory: bool,
    recording_dt: datetime,
) -> bytes:
    r"""Build one ISO 9660 directory record.

    Args:
        identifier: File identifier bytes (``b"\\x00"`` for dot,
            ``b"\\x01"`` for dotdot, or the filename with version).
        extent_lba: Starting LBA of the extent.
        data_length: Size of the data in bytes.
        is_directory: Whether this entry is a directory.
        recording_dt: Timestamp for the recording date field.

    Returns:
        The variable-length directory record, padded to an even length.
    """
    record_length = 33 + len(identifier)
    if record_length % 2:
        record_length += 1  # Pad to even

    flags = 0x02 if is_directory else 0x00

    record = bytes([record_length, 0])  # Length, extended attribute length
    record += _both32(extent_lba)
    record += _both32(data_length)
    record += _dir_datetime(recording_dt)
    record += bytes([flags])  # File flags
    record += bytes([0])  # File unit size
    record += bytes([0])  # Interleave gap size
    record += _both16(1)  # Volume sequence number
    record += bytes([len(identifier)])  # File identifier length
    record += identifier

    return _pad(record, record_length)


def single_file_iso(
    filename: str,
    content: bytes,
    *,
    volume_id: str = "OEMDRV",
) -> bytes:
    """Build an ISO 9660 image containing one file at the root.

    Args:
        filename: Uppercase ASCII name up to 31 characters including the
            version suffix (e.g. ``AUTOUNATTEND.XML``). Validated against
            ISO 9660 Level 2 rules.
        content: File content, padded to a sector boundary internally.
        volume_id: Volume identifier, up to 32 characters of uppercase ASCII.

    Returns:
        Complete ISO 9660 image as bytes.

    Raises:
        ValueError: The filename or volume_id is invalid.
    """
    if not _FILENAME_RE.fullmatch(filename):
        raise ValueError(
            f"Invalid ISO 9660 Filename: {filename!r} "
            "(must be uppercase alphanumeric, up to 31 characters with version)"
        )
    if not volume_id or len(volume_id) > 32 or not volume_id.isascii():
        raise ValueError(f"Invalid Volume ID: {volume_id!r}")

    now = datetime.now(UTC)

    # ISO 9660 identifier includes ";1" version suffix.
    file_id = (filename + ";1").encode("ascii")
    file_data = _pad_sector(content)
    file_sectors = len(file_data) // SECTOR_SIZE

    # Layout: LBA 0-15 system area, 16 PVD, 17 terminator,
    # 18 LE path table, 19 BE path table, 20 root dir, 21+ file data.
    root_dir_lba = 20
    file_lba = 21
    total_sectors = file_lba + file_sectors

    # -- Root directory extent --
    dot_record = _directory_record(b"\x00", root_dir_lba, SECTOR_SIZE, True, now)
    dotdot_record = _directory_record(b"\x01", root_dir_lba, SECTOR_SIZE, True, now)
    file_record = _directory_record(
        file_id,
        file_lba,
        len(content),
        False,
        now,
    )
    root_dir = dot_record + dotdot_record + file_record
    root_dir = _pad_sector(root_dir)

    # -- Path table (root directory only) --
    # Format: dir_id_len(1), ext_attr_len(1), extent(4), parent(2), dir_id(1), pad(1)
    path_table_le = struct.pack("<BBIH", 1, 0, root_dir_lba, 1) + b"\x00\x00"
    path_table_be = struct.pack(">BBIH", 1, 0, root_dir_lba, 1) + b"\x00\x00"
    path_table_size = len(path_table_le)

    # -- Embedded root directory record for PVD (34 bytes, identifier \x00) --
    pvd_root_record = _directory_record(b"\x00", root_dir_lba, SECTOR_SIZE, True, now)
    pvd_root_record = _pad(pvd_root_record, 34)

    # -- Primary Volume Descriptor (LBA 16) --
    pvd = bytearray(SECTOR_SIZE)
    pvd[0] = 0x01  # Type: Primary
    pvd[1:6] = b"CD001"  # Standard identifier
    pvd[6] = 0x01  # Version
    # pvd[7] = 0x00  # Unused
    # System identifier (bytes 8-39): 32 spaces
    pvd[8:40] = b" " * 32
    # Volume identifier (bytes 40-71): 32 chars padded with spaces
    vid = volume_id.upper().encode("ascii")
    pvd[40:72] = _pad(vid, 32).replace(b"\x00", b" ")
    # Unused (bytes 72-79)
    # Volume space size (bytes 80-87): both-endian 32-bit
    pvd[80:88] = _both32(total_sectors)
    # Unused (bytes 88-119)
    # Volume set size (bytes 120-123): both-endian 16-bit = 1
    pvd[120:124] = _both16(1)
    # Volume sequence number (bytes 124-127): both-endian 16-bit = 1
    pvd[124:128] = _both16(1)
    # Logical block size (bytes 128-131): both-endian 16-bit = 2048
    pvd[128:132] = _both16(SECTOR_SIZE)
    # Path table size (bytes 132-139): both-endian 32-bit
    pvd[132:140] = _both32(path_table_size)
    # Location of LE path table (bytes 140-143): little-endian 32-bit
    pvd[140:144] = struct.pack("<I", 18)
    # Location of optional LE path table (bytes 144-147): 0
    # Location of BE path table (bytes 148-151): big-endian 32-bit
    pvd[148:152] = struct.pack(">I", 19)
    # Location of optional BE path table (bytes 152-155): 0
    # Root directory record (bytes 156-189): 34 bytes
    pvd[156:190] = pvd_root_record
    # Volume set identifier (bytes 190-317): 128 spaces
    pvd[190:318] = b" " * 128
    # Publisher identifier (bytes 318-445): 128 spaces
    pvd[318:446] = b" " * 128
    # Data preparer identifier (bytes 446-573): 128 spaces
    pvd[446:574] = b" " * 128
    # Application identifier (bytes 574-700): 128 bytes
    app_id = b"WINLABKIT"
    pvd[574:702] = _pad(app_id, 128).replace(b"\x00", b" ")
    # Copyright, abstract, bibliographic file identifiers: 37 spaces each
    pvd[702:739] = b" " * 37
    pvd[739:776] = b" " * 37
    pvd[776:813] = b" " * 37
    # Volume creation date (bytes 813-829): 17-byte ASCII
    pvd[813:830] = _pvd_datetime(now)
    # Volume modification date (bytes 830-846)
    pvd[830:847] = _pvd_datetime(now)
    # Volume expiration date (bytes 847-863): zeros (not specified)
    pvd[847:864] = b"0" * 16 + b"\x00"
    # Volume effective date (bytes 864-880): zeros (not specified)
    pvd[864:881] = b"0" * 16 + b"\x00"
    # File structure version
    pvd[881] = 0x01
    # Reserved (882): 0

    # -- Volume Descriptor Set Terminator (LBA 17) --
    terminator = bytearray(SECTOR_SIZE)
    terminator[0] = 0xFF  # Type: Terminator
    terminator[1:6] = b"CD001"
    terminator[6] = 0x01

    # -- Assemble the image --
    image = bytearray()
    # System area: 16 sectors of zeros
    image += b"\x00" * (16 * SECTOR_SIZE)
    # LBA 16: PVD
    image += pvd
    # LBA 17: Terminator
    image += terminator
    # LBA 18: LE path table (padded to sector)
    image += _pad_sector(path_table_le)
    # LBA 19: BE path table (padded to sector)
    image += _pad_sector(path_table_be)
    # LBA 20: Root directory
    image += root_dir
    # LBA 21+: File data
    image += file_data

    return bytes(image)
