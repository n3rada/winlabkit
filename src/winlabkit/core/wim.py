# winlabkit/core/wim.py

"""Read Windows image metadata from ISO installation media.

Locates ``sources/install.wim`` (or ``install.esd``) through the UDF file
system that Microsoft media uses (ECMA-167, UDF 1.02), falling back to plain
ISO 9660, then reads the XML resource that the WIM header points to.
Everything is read-only and bounded; nothing is extracted to disk.
"""

from __future__ import annotations

# Built-in imports
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO

# External library imports
from loguru import logger

if TYPE_CHECKING:
    from pathlib import Path

_SECTOR = 2048
_WIM_MAGIC = b"MSWIM\x00\x00\x00"
_MAX_DIRECTORY = 4 * 1024 * 1024
_MAX_XML = 16 * 1024 * 1024
_ARCH_MAP: dict[str, str] = {"0": "x86", "5": "arm", "9": "x64", "12": "arm64"}

Extents = list[tuple[int, int]]


@dataclass(frozen=True, slots=True)
class ImageInfo:
    """Metadata for one Windows image index inside a WIM."""

    index: int
    name: str
    edition_id: str
    installation_type: str
    build: int
    arch: str


def _read(fh: BinaryIO, offset: int, size: int) -> bytes:
    fh.seek(offset)
    return fh.read(size)


def _read_extents(fh: BinaryIO, extents: Extents, offset: int, size: int) -> bytes:
    """Read *size* bytes at logical *offset* of a file stored as absolute ``(offset, length)`` extents."""
    out = bytearray()
    position = 0
    for start, length in extents:
        if offset < position + length and len(out) < size:
            skip = max(0, offset - position)
            take = min(length - skip, size - len(out))
            out += _read(fh, start + skip, take)
        position += length
    return bytes(out)


def _udf_tag(data: bytes) -> int:
    return struct.unpack_from("<H", data, 0)[0] if len(data) >= 2 else -1


class _Udf:
    """Minimal UDF reader: one type-1 partition, File Entries, and File Identifier Descriptors."""

    def __init__(self, fh: BinaryIO) -> None:
        self.fh = fh
        anchor = _read(fh, 256 * _SECTOR, _SECTOR)
        if _udf_tag(anchor) != 2:
            raise ValueError("No UDF Anchor")
        vds_length, vds_location = struct.unpack_from("<II", anchor, 16)
        self.partition_start: int | None = None
        fsd: tuple[int, int] | None = None
        for sector in range(vds_location, vds_location + vds_length // _SECTOR):
            block = _read(fh, sector * _SECTOR, _SECTOR)
            tag = _udf_tag(block)
            if tag == 5:
                self.partition_start = struct.unpack_from("<I", block, 188)[0]
            elif tag == 6:
                if struct.unpack_from("<I", block, 212)[0] != _SECTOR or block[440] != 1:
                    raise ValueError("Unsupported UDF Logical Volume")
                fsd = struct.unpack_from("<II", block, 248)
            elif tag == 8:
                break
        if self.partition_start is None or fsd is None:
            raise ValueError("Incomplete UDF Volume Descriptors")
        fsd_block = _read(fh, self._absolute(fsd[1]), _SECTOR)
        if _udf_tag(fsd_block) != 256:
            raise ValueError("No UDF File Set Descriptor")
        self.root = struct.unpack_from("<I", fsd_block, 404)[0]

    def _absolute(self, lbn: int) -> int:
        return (self.partition_start + lbn) * _SECTOR  # type: ignore[operator]

    def _entry(self, lbn: int) -> tuple[Extents, int, bytes | None]:
        """Return a file's extents, its length, and its data when embedded in the entry."""
        block = _read(self.fh, self._absolute(lbn), _SECTOR)
        tag = _udf_tag(block)
        if tag == 261:
            ea_length, ad_length = struct.unpack_from("<II", block, 168)
            ad_start = 176 + ea_length
        elif tag == 266:
            ea_length, ad_length = struct.unpack_from("<II", block, 208)
            ad_start = 216 + ea_length
        else:
            raise ValueError("Not A UDF File Entry")
        length = struct.unpack_from("<Q", block, 56)[0]
        kind = struct.unpack_from("<H", block, 34)[0] & 7
        descriptors = block[ad_start : ad_start + ad_length]
        if kind == 3:
            return [], length, descriptors[:length]
        step = {0: 8, 1: 16}.get(kind)
        if step is None:
            raise ValueError("Unsupported UDF Allocation Descriptor")
        extents: Extents = []
        for pos in range(0, len(descriptors) - step + 1, step):
            raw_length, location = struct.unpack_from("<II", descriptors, pos)
            if raw_length >> 30 == 3 or raw_length & 0x3FFFFFFF == 0:
                break
            extents.append((self._absolute(location), raw_length & 0x3FFFFFFF))
        return extents, length, None

    def _children(self, lbn: int) -> dict[str, int]:
        extents, length, embedded = self._entry(lbn)
        data = embedded if embedded is not None else _read_extents(self.fh, extents, 0, min(length, _MAX_DIRECTORY))
        children: dict[str, int] = {}
        pos = 0
        while pos + 38 <= len(data) and _udf_tag(data[pos:]) == 257:
            characteristics, name_length = data[pos + 18], data[pos + 19]
            child = struct.unpack_from("<I", data, pos + 24)[0]
            use_length = struct.unpack_from("<H", data, pos + 36)[0]
            raw = data[pos + 38 + use_length : pos + 38 + use_length + name_length]
            if not characteristics & 0x08 and raw:
                name = raw[1:].decode("utf-16-be" if raw[0] == 16 else "latin-1", errors="replace")
                children[name.upper()] = child
            pos += (38 + use_length + name_length + 3) & ~3
        return children

    def locate(self, parts: list[str]) -> Extents | None:
        lbn = self.root
        for part in parts:
            child = self._children(lbn).get(part)
            if child is None:
                return None
            lbn = child
        extents, _length, embedded = self._entry(lbn)
        return None if embedded is not None else extents


def _iso9660_locate(fh: BinaryIO, parts: list[str]) -> Extents | None:
    pvd = _read(fh, 16 * _SECTOR, _SECTOR)
    if len(pvd) < 190 or pvd[0] != 1 or pvd[1:6] != b"CD001":
        return None
    lba, size = struct.unpack_from("<I", pvd, 158)[0], struct.unpack_from("<I", pvd, 166)[0]
    for part in parts:
        data = _read(fh, lba * _SECTOR, min(size, _MAX_DIRECTORY))
        pos, found = 0, False
        while pos < len(data):
            record = data[pos]
            if record == 0:
                pos = (pos // _SECTOR + 1) * _SECTOR
                continue
            name_length = data[pos + 32]
            name = data[pos + 33 : pos + 33 + name_length].decode("ascii", errors="replace").split(";")[0]
            if name.upper() == part:
                lba, size = struct.unpack_from("<I", data, pos + 2)[0], struct.unpack_from("<I", data, pos + 10)[0]
                found = True
                break
            pos += record
        if not found:
            return None
    return [(lba * _SECTOR, size)]


def _locate(fh: BinaryIO, parts: list[str]) -> Extents | None:
    try:
        return _Udf(fh).locate(parts)
    except (ValueError, struct.error, IndexError) as exc:
        logger.debug("UDF Lookup Failed, Trying ISO 9660: {}", exc)
    return _iso9660_locate(fh, parts)


def _wim_xml(fh: BinaryIO, extents: Extents) -> str | None:
    """Read the UTF-16LE XML resource whose descriptor sits at WIM header offset 0x48."""
    header = _read_extents(fh, extents, 0, 0x60)
    if len(header) < 0x60 or header[:8] != _WIM_MAGIC:
        return None
    size_flags, offset, original = struct.unpack_from("<QQQ", header, 0x48)
    if (size_flags >> 56) & 0x04 or not 0 < original <= _MAX_XML:
        return None
    raw = _read_extents(fh, extents, offset, original)
    return raw.decode("utf-16-le", errors="replace").lstrip("﻿").rstrip("\x00")


def read_images(iso_path: Path | str) -> list[ImageInfo]:
    """Read Windows image metadata from an ISO's ``install.wim`` or ``install.esd``.

    Args:
        iso_path: Path to a Windows installation ISO.

    Returns:
        One :class:`ImageInfo` per image index, or an empty list when the
        ISO holds no readable WIM.

    Raises:
        OSError: The ISO cannot be opened.
    """
    with open(iso_path, "rb") as fh:
        xml_text = None
        for wim_name in ("INSTALL.WIM", "INSTALL.ESD"):
            extents = _locate(fh, ["SOURCES", wim_name])
            if extents:
                xml_text = _wim_xml(fh, extents)
                break
    if not xml_text:
        logger.debug("No Readable install.wim Or install.esd In ISO")
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.debug("WIM XML Parse Error: {}", exc)
        return []
    images: list[ImageInfo] = []
    for image in root.findall("IMAGE"):
        windows = image.find("WINDOWS")
        if windows is None:
            continue
        images.append(
            ImageInfo(
                index=int(image.get("INDEX", "0")),
                name=(image.findtext("NAME") or "").strip(),
                edition_id=(windows.findtext("EDITIONID") or "").strip(),
                installation_type=(windows.findtext("INSTALLATIONTYPE") or "").strip(),
                build=int(windows.findtext("VERSION/BUILD") or "0"),
                arch=_ARCH_MAP.get((windows.findtext("ARCH") or "").strip(), ""),
            )
        )
    return images
