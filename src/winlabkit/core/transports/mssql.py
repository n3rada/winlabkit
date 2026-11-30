# winlabkit/core/transports/mssql.py

"""MSSQL transport backed by mssqlclient-ng's library facade."""

from __future__ import annotations

# Built-in imports
from dataclasses import dataclass, field
from typing import Any

# External library imports
from mssqlclient_ng import ActionFactory, ActionResult, MssqlClient, MssqlConfig


@dataclass(frozen=True, slots=True)
class MssqlTransportConfig:
    """Connection parameters for a SQL Server reached through mssqlclient-ng.

    Args:
        host: Hostname or IP address.
        port: TCP port. Defaults to 1433.
        username: SQL or Windows login name.
        password: Login password.
        domain: Windows domain for NTLM or Kerberos authentication.
        database: Initial database context.
        windows_auth: Use Windows authentication.
        hashes: NTLM hashes in ``LMHASH:NTHASH`` format.
        aes_key: AES key for Kerberos authentication.
        kerberos: Use Kerberos authentication.
        kdc_host: Explicit KDC hostname.
        impersonation_chain: Logins to cascade ``EXECUTE AS`` after connecting.
    """

    host: str
    port: int = 1433
    username: str = ""
    password: str = field(default="", repr=False)
    domain: str = ""
    database: str | None = None
    windows_auth: bool = False
    hashes: str | None = field(default=None, repr=False)
    aes_key: str | None = field(default=None, repr=False)
    kerberos: bool = False
    kdc_host: str | None = None
    impersonation_chain: tuple[str, ...] = ()


class MssqlTransport:
    """Read-only SQL Server transport with full action support.

    Wraps ``MssqlClient`` for queries and the mssqlclient-ng action registry
    for built-in reconnaissance, impersonation, and lateral-movement actions.

    Args:
        config: Connection parameters.
    """

    def __init__(self, config: MssqlTransportConfig) -> None:
        self._config = config
        self._client = MssqlClient(
            MssqlConfig(
                host=config.host,
                port=config.port,
                username=config.username,
                password=config.password,
                domain=config.domain,
                database=config.database,
                windows_auth=config.windows_auth,
                hashes=config.hashes,
                aes_key=config.aes_key,
                kerberos=config.kerberos,
                kdc_host=config.kdc_host,
                impersonation_chain=config.impersonation_chain,
            )
        )

    def connect(self) -> None:
        """Authenticate and build the database context.

        Raises:
            MssqlError: On connection or authentication failure.
        """
        self._client.connect()

    def query(self, sql: str) -> list[dict[str, Any]]:
        """Execute a SQL query and return rows as dictionaries.

        Raises:
            MssqlError: On query failure or when disconnected.
        """
        return self._client.query(sql)

    def scalar(self, sql: str) -> Any:
        """Return the first column of the first row.

        Raises:
            MssqlError: On query failure or when disconnected.
        """
        return self._client.scalar(sql)

    def action(self, name: str, arguments: str = "") -> ActionResult:
        """Run a registered mssqlclient-ng action by name.

        Args:
            name: Action name or alias (e.g. ``"whoami"``, ``"databases"``).
            arguments: Whitespace-separated argument string.

        Returns:
            Tabular rows, multiple tables, or ``None`` for side-effect actions.

        Raises:
            MssqlError: On failure or unknown action.
        """
        return self._client.action(name, arguments)

    def server_info(self) -> dict[str, Any]:
        """Return connection metadata from the database context."""
        ctx = self._client.context
        return {
            "hostname": ctx.query_service.execution_server,
            "database": ctx.query_service.execution_database,
            "version": ctx.server.version,
            "mappedUser": ctx.server.mapped_user,
            "systemUser": ctx.server.system_user,
            "isAzureSql": ctx.query_service.is_azure_sql,
        }

    @staticmethod
    def available_actions() -> list[tuple[str, str]]:
        """List registered actions as ``(name, description)`` pairs."""
        return [(name, desc) for name, desc, _ in ActionFactory.get_available_actions()]

    def close(self) -> None:
        """Disconnect and release resources."""
        self._client.close()

    def __enter__(self) -> MssqlTransport:
        self.connect()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
