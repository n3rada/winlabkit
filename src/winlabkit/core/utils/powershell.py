# winlabkit/core/utils/powershell.py

"""Encode PowerShell programs and data without interpolating untrusted text."""

from __future__ import annotations

# Built-in imports
import base64
import json
import re
from importlib.resources import files
from typing import Any

# The launcher is passed as -EncodedCommand (UTF-16LE Base64), documented in
# https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_powershell_exe
# It reads the real program from standard input so the program never appears in argv.
# An optional secret follows the program after one NUL character and is exposed only as
# $winlabkitSecret. Script Block Logging records script text, so secrets must never be
# part of the program itself.
_LAUNCHER = (
    "[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);"
    "$winlabkitInput=[Console]::In.ReadToEnd();$winlabkitSecret=$null;"
    "$winlabkitSplit=$winlabkitInput.IndexOf([char]0);"
    "if($winlabkitSplit -ge 0){$winlabkitSecret=$winlabkitInput.Substring($winlabkitSplit+1);"
    "$winlabkitInput=$winlabkitInput.Substring(0,$winlabkitSplit)};"
    "& ([scriptblock]::Create($winlabkitInput))"
)
SECRET_VARIABLE = "$winlabkitSecret"
POWERSHELL_ARGUMENTS = (
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-OutputFormat",
    "Text",
    "-EncodedCommand",
    base64.b64encode(_LAUNCHER.encode("utf-16le")).decode("ascii"),
)


def ps_options(options: dict[str, Any]) -> str:
    """Encode query values as JSON data, never as executable PowerShell text.

    Args:
        options: JSON-serializable values exposed to the program as ``$q``.

    Returns:
        A PowerShell prefix that decodes the values into ``$q``.
    """
    encoded = base64.b64encode(json.dumps(options, ensure_ascii=True).encode("utf-8")).decode("ascii")
    return f"$q=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))|ConvertFrom-Json;"


def packaged_script(name: str) -> str:
    """Read one packaged, reviewable PowerShell program by its base name.

    Args:
        name: File name without the ``.ps1`` suffix under ``core/operations/scripts``.

    Returns:
        The UTF-8 program text.
    """
    return files("winlabkit.core.operations").joinpath("scripts", name + ".ps1").read_text(encoding="utf-8")


def program(script: str, secret: str | None = None) -> bytes:
    """Wrap a script so it emits UTF-8, stops on errors, and maps failures to exit 1.

    Args:
        script: PowerShell source to run inside the wrapper.
        secret: Optional value exposed to the script as ``$winlabkitSecret``.
            It travels after the program on standard input and is never part
            of the program text.

    Returns:
        UTF-8 bytes to write to the launcher's standard input.

    Raises:
        ValueError: The script is empty, or the script or secret contains NUL.
    """
    if not script or "\0" in script:
        raise ValueError("Invalid PowerShell Program")
    if secret is not None and "\0" in secret:
        raise ValueError("Invalid PowerShell Secret")
    source = (
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
        "$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';"
        f"try{{& {{{script}}}}}"
        "catch{[Console]::Error.WriteLine($_.Exception.Message);exit 1}"
    )
    payload = source.encode("utf-8")
    return payload if secret is None else payload + b"\0" + secret.encode("utf-8")


def decode_json(stdout: bytes) -> Any:
    """Decode one JSON document written by a successful PowerShell program."""
    return json.loads(stdout.decode("utf-8-sig").strip())


# Packaged scripts report expected failures as "winlabkit: <Message>". Only that exact,
# narrow form is surfaced; all other remote text stays out of exception messages.
_KNOWN_ERROR = re.compile(r"^winlabkit: ([A-Za-z0-9][A-Za-z0-9 .,;:'()/_-]{0,159})\r?$", re.MULTILINE)


class RemoteError(RuntimeError):
    """Report a failed remote program, with a message only from packaged scripts."""


def check_status(exit_code: int, stderr: bytes) -> None:
    """Raise :class:`RemoteError` for a nonzero PowerShell exit status.

    Args:
        exit_code: Remote process status.
        stderr: Remote error stream, searched only for packaged-script messages.

    Raises:
        RemoteError: The program failed.
    """
    if not exit_code:
        return
    known = _KNOWN_ERROR.search(stderr.decode("utf-8", errors="replace"))
    raise RemoteError(known[1] if known else f"PowerShell Exited With Status {exit_code}")
