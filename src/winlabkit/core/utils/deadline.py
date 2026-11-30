# winlabkit/core/utils/deadline.py

"""Interrupt blocking protocol I/O at a whole-operation deadline."""

from __future__ import annotations

# Built-in imports
import socket
import threading
from contextlib import contextmanager, suppress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


def close_socket(connection: socket.socket) -> None:
    """Interrupt readers and writers before closing a protocol-owned socket."""
    with suppress(OSError):
        connection.shutdown(socket.SHUT_RDWR)
    connection.close()


@contextmanager
def deadline(timeout: float, interrupt: Callable[[], None]) -> Iterator[None]:
    """Interrupt one operation after a finite deadline and report a stable error."""
    expired = threading.Event()

    def expire() -> None:
        expired.set()
        interrupt()

    timer = threading.Timer(timeout, expire)
    timer.daemon = True
    timer.start()
    try:
        yield
        if expired.is_set():
            raise TimeoutError("Protocol Operation Timed Out")
    except Exception:
        if expired.is_set():
            raise TimeoutError("Protocol Operation Timed Out") from None
        raise
    finally:
        timer.cancel()
