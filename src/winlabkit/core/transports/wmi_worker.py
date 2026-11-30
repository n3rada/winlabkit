"""Isolate Impacket's DCOM state and blocking calls for one WMI operation."""

from __future__ import annotations

# Built-in imports
import base64
import io
import json
import logging
import ntpath
import os
import re
import socket
import sys
import time
import uuid
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

# External library imports
from impacket import nt_errors
from impacket.dcerpc.v5.dcom import wmi
from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dtypes import NULL
from impacket.smbconnection import SessionError, SMBConnection
from loguru import logger

# Local application/library specific imports
from ..credentials import Credentials
from ..utils.powershell import POWERSHELL_ARGUMENTS
from ..utils.validation import new_private_file
from .wmi import WmiConfig

_MISSING = {
    nt_errors.STATUS_OBJECT_NAME_NOT_FOUND,
    nt_errors.STATUS_OBJECT_PATH_NOT_FOUND,
    nt_errors.STATUS_NO_SUCH_FILE,
}
_WAIT = _MISSING | {nt_errors.STATUS_SHARING_VIOLATION}


def _scope_network(config: WmiConfig) -> None:
    """Constrain DCOM referrals to the selected host and explicit Kerberos KDC."""
    addresses = {entry[4][0] for entry in socket.getaddrinfo(config.host, None, type=socket.SOCK_STREAM)}
    addresses.add(config.host)
    kdc = config.credentials.kdc_host
    kdc_addresses = {entry[4][0] for entry in socket.getaddrinfo(kdc, None, type=socket.SOCK_STREAM)} if kdc else set()
    if kdc:
        kdc_addresses.add(kdc)

    def audit(event: str, arguments: tuple[Any, ...]) -> None:
        if event != "socket.connect" or not isinstance(arguments[1], tuple):
            return
        address, port = arguments[1][:2]
        if address not in addresses and not (address in kdc_addresses and port == 88):
            raise PermissionError("Protocol Referral Left The Selected Host")

    sys.addaudithook(audit)


def _drive_path(value: str) -> tuple[str, str]:
    """Map a literal local Windows path to a share on the selected host."""
    if not re.match(r"^[A-Za-z]:[\\/]", value) or any(c in value for c in ("\0", "\r", "\n")):
        raise ValueError("WMI Transfers Require An Absolute Drive Path")
    normalized = ntpath.normpath(value)
    return normalized[0].upper() + "$", normalized[3:]


def _encoded(source: str) -> str:
    return "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + base64.b64encode(
        source.encode("utf-16le")
    ).decode("ascii")


class _Backend:
    def __init__(self, config: WmiConfig, stack: ExitStack) -> None:
        self.config = config
        self.deadline = time.monotonic() + config.timeout
        credentials = config.credentials
        if credentials.ccache:
            cache = Path(credentials.ccache).expanduser().resolve(strict=True)
            os.environ["KRB5CCNAME"] = str(cache)
        else:
            os.environ.pop("KRB5CCNAME", None)
        name = config.server_name or config.host
        self.smb = SMBConnection(name, config.host, sess_port=config.smb_port, timeout=config.timeout)
        stack.callback(self.smb.close)
        if credentials.kerberos:
            self.smb.kerberosLogin(
                credentials.username,
                credentials.password,
                credentials.domain,
                credentials.lm_hash,
                credentials.nt_hash,
                credentials.aes_key,
                kdcHost=credentials.kdc_host,
                useCache=bool(credentials.ccache),
            )
        else:
            self.smb.login(
                credentials.username, credentials.password, credentials.domain, credentials.lm_hash, credentials.nt_hash
            )
        self.dcom = DCOMConnection(
            name if credentials.kerberos else config.host,
            credentials.username,
            credentials.password,
            credentials.domain,
            credentials.lm_hash,
            credentials.nt_hash,
            credentials.aes_key,
            oxidResolver=False,
            doKerberos=credentials.kerberos,
            kdcHost=credentials.kdc_host,
            remoteHost=config.host,
        )
        stack.callback(self.dcom.disconnect)
        interface = self.dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
        login = wmi.IWbemLevel1Login(interface)
        try:
            self.services = login.NTLMLogin("//./root/cimv2", NULL, NULL)
        finally:
            login.RemRelease()
        self.process, _ = self.services.GetObject("Win32_Process")

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("WMI Operation Timed Out")
        self.smb.setTimeout(remaining)
        return remaining

    def check(self) -> dict[str, Any]:
        self._remaining()
        self.smb.connectTree("ADMIN$")
        return {"authenticated": True}

    def _start(self, command: str) -> int:
        self._remaining()
        result = self.process.Create(command, None, None)
        if int(result.getProperties()["ReturnValue"]["value"]) != 0:
            raise RuntimeError("WMI Process Creation Failed")
        return int(result.getProperties()["ProcessId"]["value"])

    def _read(self, share: str, path: str, limit: int) -> bytes:
        self._remaining()
        data = bytearray()

        def receive(chunk: bytes) -> None:
            self._remaining()
            if len(data) + len(chunk) > limit:
                raise ValueError("Remote Output Limit Exceeded")
            data.extend(chunk)

        self.smb.getFile(share, path, receive)
        return bytes(data)

    def _wait_completion(self, folder: str, limit: int) -> int:
        while True:
            self._remaining()
            files = self.smb.listPath("ADMIN$", folder + "\\*")
            size = sum(item.get_filesize() for item in files if item.get_longname() in {"out", "err"})
            if size > limit:
                raise ValueError("Remote Output Limit Exceeded")
            try:
                status = self._read("ADMIN$", folder + "\\status", 64).strip()
                if re.fullmatch(rb"-?\d+", status):
                    return int(status)
            except SessionError as error:
                if error.getErrorCode() not in _WAIT:
                    raise
            time.sleep(min(0.1, self._remaining()))

    def powershell(self, payload: str, max_output: int) -> dict[str, Any]:
        if type(max_output) is not int or max_output < 1:
            raise ValueError("Invalid Output Limit")
        folder = "Temp\\" + uuid.uuid4().hex
        windows = "%SystemRoot%\\" + folder
        # DirectorySecurity is supplied during creation, before sensitive input
        # is written. Only SYSTEM and the authenticated account inherit access.
        setup = (
            "$ErrorActionPreference='Stop';$p=Join-Path $env:SystemRoot '" + folder + "';"
            "$a=[Security.AccessControl.DirectorySecurity]::new();$a.SetAccessRuleProtection($true,$false);"
            "$ids=@([Security.Principal.WindowsIdentity]::GetCurrent().User,"
            "[Security.Principal.SecurityIdentifier]::new('S-1-5-18'));"
            "foreach($id in $ids){$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new("
            "$id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))};"
            "[IO.Directory]::CreateDirectory($p,$a)|Out-Null"
        )
        self._start(_encoded(setup))
        created = False
        process_id = None
        completed = False
        try:
            while not created:
                self._remaining()
                try:
                    self.smb.listPath("ADMIN$", folder + "\\*")
                    created = True
                except SessionError as error:
                    if error.getErrorCode() not in _MISSING:
                        raise
                    time.sleep(min(0.1, self._remaining()))
            data = io.BytesIO(base64.b64decode(payload, validate=True))
            self.smb.putFile("ADMIN$", folder + "\\input", data.read)
            command = (
                'cmd.exe /D /Q /V:ON /C "powershell.exe '
                + " ".join(POWERSHELL_ARGUMENTS)
                + f' < "{windows}\\input" > "{windows}\\out" 2> "{windows}\\err"'
                + f' & > "{windows}\\status" echo !errorlevel!"'
            )
            process_id = self._start(command)
            status = self._wait_completion(folder, max_output)
            completed = True
            stdout = self._read("ADMIN$", folder + "\\out", max_output)
            stderr = self._read("ADMIN$", folder + "\\err", max_output - len(stdout))
            return {
                "exitCode": status,
                "stdout": base64.b64encode(stdout).decode("ascii"),
                "stderr": base64.b64encode(stderr).decode("ascii"),
            }
        finally:
            if process_id is not None and not completed:
                self.process.Create(f"cmd.exe /D /Q /C taskkill.exe /PID {process_id} /T /F", None, None)
            if created:
                for name in ("input", "out", "err", "status"):
                    try:
                        self.smb.deleteFile("ADMIN$", folder + "\\" + name)
                    except SessionError as error:
                        if error.getErrorCode() not in _MISSING:
                            raise
                self.smb.deleteDirectory("ADMIN$", folder)

    def get(self, source: str, destination: str, max_bytes: int) -> dict[str, Any]:
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("Invalid Download Limit")
        share, path = _drive_path(source)
        target = Path(destination)
        received = 0
        with new_private_file(target) as output:

            def receive(chunk: bytes) -> None:
                nonlocal received
                self._remaining()
                received += len(chunk)
                if received > max_bytes:
                    raise ValueError("Remote File Limit Exceeded")
                output.write(chunk)

            try:
                self._remaining()
                self.smb.getFile(share, path, receive)
            except BaseException:
                output.close()
                target.unlink()
                raise
        return {"bytes": received}

    def put(self, source: str, destination: str, max_bytes: int) -> dict[str, Any]:
        file = Path(source)
        if type(max_bytes) is not int or max_bytes < 1 or not file.is_file() or file.stat().st_size > max_bytes:
            raise ValueError("Invalid Upload Size Or Source")
        share, path = _drive_path(destination)
        sent = 0
        with file.open("rb") as stream:

            def send(size: int) -> bytes:
                nonlocal sent
                self._remaining()
                chunk = stream.read(min(size, max_bytes - sent + 1))
                sent += len(chunk)
                if sent > max_bytes:
                    raise ValueError("Local File Limit Exceeded")
                return chunk

            self.smb.putFile(share, path, send)
        return {"bytes": sent}


def main() -> None:
    """Handle one trusted parent request and emit only a structured result."""
    request = json.load(sys.stdin)
    values = request["config"]
    values["credentials"] = Credentials(**values["credentials"])
    config = WmiConfig(**values)
    method = request["method"]
    if method not in {"check", "powershell", "get", "put"}:
        raise ValueError("Invalid Worker Method")
    logger.remove()
    logging.disable(logging.CRITICAL)
    with open(os.devnull, "w", encoding="utf-8") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
        try:
            _scope_network(config)
            with ExitStack() as stack:
                backend = _Backend(config, stack)
                result = getattr(backend, method)(**request["arguments"])
        except Exception as error:
            # The parent never receives upstream messages or command output in errors.
            result = {"error": type(error).__name__}
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    main()
