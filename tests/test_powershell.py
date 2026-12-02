"""Regression tests for target-side script naming and error handling."""

from __future__ import annotations

# Built-in imports
import base64
from importlib.resources import files

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.core.utils.powershell import POWERSHELL_ARGUMENTS, SECRET_VARIABLE, RemoteError, check_status, program


def test_packaged_scripts_do_not_contain_product_name() -> None:
    for script in files("winlabkit.core.operations").joinpath("scripts").iterdir():
        if script.name.endswith(".ps1"):
            assert "winlabkit" not in script.read_text(encoding="utf-8").lower(), script.name


def test_launcher_uses_neutral_secret_variable() -> None:
    launcher = base64.b64decode(POWERSHELL_ARGUMENTS[-1]).decode("utf-16le")
    assert "winlabkit" not in launcher.lower()
    assert SECRET_VARIABLE in launcher
    assert program("Write-Output 1", "secret").endswith(b"\0secret")


def test_neutral_error_marker_preserves_safe_remote_errors() -> None:
    with pytest.raises(RemoteError, match=r"^Share Not Found$"):
        check_status(1, b"operation: Share Not Found\r\n")
    with pytest.raises(RemoteError, match=r"^PowerShell Exited With Status 1$"):
        check_status(1, b"Sensitive unexpected remote output")
