"""Check a fixed set of service ports on one explicitly selected host."""

from __future__ import annotations

# Built-in imports
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

# Local application/library specific imports
from ..utils.validation import validate_endpoint

SERVICE_PORTS = (("ssh", 22), ("winrm", 5985), ("winrm-https", 5986), ("smb", 445), ("rpc", 135), ("mssql", 1433))


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    """Report TCP reachability without claiming authentication succeeded."""

    service: str
    port: int
    reachable: bool
    error: str | None = None


def probe_services(
    host: str, *, timeout: float = 5, services: tuple[tuple[str, int], ...] = SERVICE_PORTS
) -> list[ServiceStatus]:
    """Check only the supplied ports on the supplied host.

    Args:
        host: Explicit destination; no subnet or neighbor discovery occurs.
        timeout: Timeout for each concurrent TCP connection.
        services: Service labels and ports to check.

    Returns:
        One result per requested service, in request order.
    """
    if not services or len(services) > 16:
        raise ValueError("Select One To 16 Services")
    for _, port in services:
        validate_endpoint(host, port, timeout)

    def probe(item: tuple[str, int]) -> ServiceStatus:
        name, port = item
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return ServiceStatus(name, port, True)
        except OSError as error:
            return ServiceStatus(name, port, False, type(error).__name__)

    with ThreadPoolExecutor(max_workers=len(services)) as executor:
        return list(executor.map(probe, services))
