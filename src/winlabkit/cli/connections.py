"""Present connection availability for the selected remote host."""

from __future__ import annotations

# Built-in imports
from dataclasses import asdict
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.operations.windows import WindowsOperations
from ..core.transports.discovery import SERVICE_PORTS, probe_services
from .targets import open_target, selected_target

if TYPE_CHECKING:
    import argparse

    from .output import Output


def run_connect(args: argparse.Namespace, out: Output) -> int:
    """Check only the selected host, optionally verifying Windows authentication."""
    if selected_target(args) != "host":
        raise ValueError("connect Requires --host")
    services = SERVICE_PORTS
    if args.port and getattr(args, "port_explicit", False):
        if args.transport in ("wmi", "auto"):
            raise ValueError("Select SSH Or WinRM For A Custom Connection-Check Port")
        services = ((args.transport, args.port),)
    statuses = probe_services(args.host, timeout=min(args.timeout, 5), services=services)
    result = {"host": args.host, "services": [asdict(status) for status in statuses]}
    if args.authenticate:
        with open_target(args) as target:
            identity = WindowsOperations(target.session).identity()
            result["authentication"] = {
                "transport": target.kind,
                "username": identity.username,
                "domain": identity.domain,
                "integrityLevel": identity.integrity_level,
            }
    out.result(result, args.output)
    return 0 if any(status.reachable for status in statuses) else 1
