# winlabkit/cli/ioctl.py

"""Decode and look up Windows IOCTL codes."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.ioctl import decode, encode, list_ioctls

if TYPE_CHECKING:
    import argparse

    from .output import Output


def _parse_int(value: str) -> int:
    """Parse a hex or decimal integer from user input."""
    value = value.strip()
    if value.lower().startswith("0x"):
        return int(value, 16)
    return int(value)


def run_ioctl(arguments: argparse.Namespace, out: Output) -> int:
    """Dispatch IOCTL subcommands."""
    destination = arguments.output
    if arguments.ioctl_action == "decode":
        code = _parse_int(arguments.code)
        out.result(decode(code).to_dict(), destination)
        return 0
    if arguments.ioctl_action == "encode":
        device_type = _parse_int(arguments.device_type)
        function = _parse_int(arguments.function)
        code = encode(device_type, function, arguments.method, arguments.access)
        out.result(decode(code).to_dict(), destination)
        return 0
    for entry in list_ioctls(device=arguments.device):
        out.result(entry.to_dict(), destination)
    return 0
