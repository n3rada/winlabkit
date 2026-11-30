# winlabkit/core/utils/secrets.py

"""Protect stored secrets with the operating system user's credentials."""

from __future__ import annotations

# Built-in imports
import ctypes
import os
import stat
from ctypes import wintypes
from typing import TYPE_CHECKING, Protocol

# External library imports
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if TYPE_CHECKING:
    from pathlib import Path

_NONCE_BYTES = 12
_KEY_BYTES = 32
# dpapi.h: CRYPTPROTECT_UI_FORBIDDEN fails instead of showing any prompt.
_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class SecretBox(Protocol):
    """Seal and open secrets bound to a context naming their profile and field."""

    @property
    def scheme(self) -> str:
        """Return the stored scheme name."""
        ...

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        """Encrypt ``plaintext`` so it opens only with the same ``context``."""
        ...

    def open(self, sealed: bytes, context: bytes) -> bytes:
        """Decrypt a sealed value, raising ``ValueError`` when it cannot be opened."""
        ...


class _Blob(ctypes.Structure):
    _fields_ = (("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char)))


class DpapiBox:
    """Encrypt with Windows DPAPI for the current user and computer.

    Only a logon with the same credentials, normally on the same computer,
    can decrypt the data, and DPAPI adds a MAC against tampering. The context
    is passed as optional entropy, so a value only opens for its own row.
    https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
    """

    scheme = "dpapi"

    def __init__(self) -> None:
        if os.name != "nt":
            raise ValueError("DPAPI Requires Windows")
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
        self._kernel32.LocalFree.restype = ctypes.c_void_p

    @staticmethod
    def _blob(data: bytes) -> tuple[_Blob, ctypes.Array[ctypes.c_char]]:
        buffer = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    def _call(self, function: str, data: bytes, context: bytes) -> bytes:
        source, source_buffer = self._blob(data)
        entropy, entropy_buffer = self._blob(context)
        output = _Blob()
        ok = getattr(self._crypt32, function)(
            ctypes.byref(source),
            None,
            ctypes.byref(entropy),
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(output),
        )
        del source_buffer, entropy_buffer
        if not ok:
            raise ValueError("Stored Secret Cannot Be Protected Or Opened By This Windows Account")
        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            self._kernel32.LocalFree(output.pbData)

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        """Encrypt for the current Windows user."""
        return self._call("CryptProtectData", plaintext, context)

    def open(self, sealed: bytes, context: bytes) -> bytes:
        """Decrypt data sealed by the current Windows user with the same context."""
        return self._call("CryptUnprotectData", sealed, context)


class AesGcmBox:
    """Encrypt with AES-256-GCM using a separate owner-only key file.

    The key file is created once with mode 0600 and refused if other users can
    read it. A copied database without the key file reveals nothing. The
    context is authenticated data, so values cannot be moved between rows.

    Args:
        key_path: Key file location, normally beside the database.
    """

    scheme = "aesgcm"

    def __init__(self, key_path: Path) -> None:
        self._key = AESGCM(self._load_key(key_path))

    @staticmethod
    def _load_key(path: Path) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, "wb") as output:
                output.write(AESGCM.generate_key(bit_length=_KEY_BYTES * 8))
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Invalid Secret Key File")
            if os.name != "nt" and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
                raise ValueError("Secret Key File Must Be Owner-Only")
            key = source.read(_KEY_BYTES + 1)
        if len(key) != _KEY_BYTES:
            raise ValueError("Invalid Secret Key File")
        return key

    def seal(self, plaintext: bytes, context: bytes) -> bytes:
        """Encrypt with a fresh random nonce stored before the ciphertext."""
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._key.encrypt(nonce, plaintext, context)

    def open(self, sealed: bytes, context: bytes) -> bytes:
        """Decrypt and authenticate a value sealed with the same key and context."""
        try:
            return self._key.decrypt(sealed[:_NONCE_BYTES], sealed[_NONCE_BYTES:], context)
        except InvalidTag:
            raise ValueError("Stored Secret Cannot Be Opened With This Key") from None


def default_box(directory: Path) -> SecretBox:
    """Return DPAPI on Windows, otherwise AES-GCM with ``directory/secret.key``."""
    return DpapiBox() if os.name == "nt" else AesGcmBox(directory / "secret.key")
