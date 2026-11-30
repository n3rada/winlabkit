"""Run PowerShell through Impacket DCOM/WMI and transfer files over SMB."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Self

# Local application/library specific imports
from ..utils.powershell import check_status, decode_json, program
from ..utils.validation import remote_path, validate_endpoint, validate_host
from .base import CommandResult

if TYPE_CHECKING:
    from pathlib import Path

    from ..credentials import Credentials


@dataclass(frozen=True, slots=True)
class WmiConfig:
    """Configure WMI and SMB on one selected Windows host.

    Args:
        host: Network destination; DCOM uses TCP 135 and negotiated RPC ports.
        credentials: Explicit Windows authentication material.
        server_name: Optional service name for Kerberos authentication.
        smb_port: SMB endpoint used for input, output, and file transfers.
        timeout: Maximum duration of each operation, including authentication.
        max_output: Maximum combined stdout and stderr bytes.
    """

    host: str
    credentials: Credentials
    server_name: str | None = None
    smb_port: int = 445
    timeout: float = 60
    max_output: int = 128 * 1024**2

    def __post_init__(self) -> None:
        validate_endpoint(self.host, self.smb_port, self.timeout)
        if self.server_name:
            validate_host(self.server_name)
        if self.credentials.kdc_host:
            validate_host(self.credentials.kdc_host)
        if type(self.max_output) is not int or self.max_output < 1:
            raise ValueError("Invalid Output Limit")


class WmiSession:
    """Provide the PowerShell session interface using WMI and administrative SMB.

    Each operation owns an isolated worker process because the pinned Impacket
    DCOM implementation has process-global connection state and fixed internal
    timeouts. Credentials and programs travel over stdin, never process arguments.
    The worker is killed on timeout or cancellation. Remote temporary files are
    removed on ordinary completion; a lost connection can prevent cleanup.

    Args:
        config: The only host and credentials this session may use.
    """

    def __init__(self, config: WmiConfig) -> None:
        self.config = config
        self._open = False

    def _request(self, method: str, **arguments: Any) -> dict[str, Any]:
        request = {"config": asdict(self.config), "method": method, "arguments": arguments}
        try:
            result = subprocess.run(
                [sys.executable, "-m", "winlabkit.core.transports.wmi_worker"],
                input=json.dumps(request).encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=self.config.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError("WMI Operation Timed Out") from None
        if result.returncode:
            raise RuntimeError("WMI Worker Failed")
        value = json.loads(result.stdout)
        if value.get("error") == "TimeoutError":
            raise TimeoutError("WMI Operation Timed Out")
        if value.get("error"):
            raise RuntimeError("WMI Operation Failed: " + value["error"])
        return value

    def __enter__(self) -> Self:
        """Authenticate to WMI and verify access to the administrative share."""
        self._request("check")
        self._open = True
        return self

    def __exit__(self, *_: object) -> None:
        self._open = False

    def _require_open(self) -> None:
        if not self._open:
            raise RuntimeError("WMI Session Is Not Connected")

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run a bounded program using a private remote staging directory."""
        self._require_open()
        limit = self.config.max_output if max_output is None else max_output
        if type(limit) is not int or limit < 1:
            raise ValueError("Invalid Output Limit")
        payload = base64.b64encode(program(script, secret)).decode("ascii")
        value = self._request("powershell", payload=payload, max_output=limit)
        return CommandResult(value["exitCode"], base64.b64decode(value["stdout"]), base64.b64decode(value["stderr"]))

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Decode one successful JSON response."""
        result = self.powershell(script, secret=secret)
        check_status(result.exit_code, result.stderr)
        return decode_json(result.stdout)

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Retrieve a drive-qualified file through its administrative SMB share."""
        self._require_open()
        self._request("get", source=remote_path(source), destination=str(destination.absolute()), max_bytes=max_bytes)

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Upload a file to a drive-qualified path on the selected host."""
        self._require_open()
        self._request("put", source=str(source.absolute()), destination=remote_path(destination), max_bytes=max_bytes)
