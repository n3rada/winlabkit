"""Shared test tools."""

from __future__ import annotations

# Built-in imports
import os
import shutil
import socket
from typing import TYPE_CHECKING

# External library imports
import pytest

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def isolated_application_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for kind in ("CONFIG", "STATE", "DATA", "CACHE"):
        monkeypatch.setenv(f"XDG_{kind}_HOME", str(tmp_path / kind.lower()))


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def reject_connection(*args: object, **kwargs: object) -> None:
        pytest.fail("Tests Must Mock Outbound Network Connections")

    monkeypatch.setattr(socket.socket, "connect", reject_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", reject_connection)


@pytest.fixture(scope="session")
def pwsh() -> str:
    executable = os.environ.get("TEST_PWSH") or shutil.which("pwsh")
    if not executable:
        pytest.skip("PowerShell Is Not Installed")
    return executable
