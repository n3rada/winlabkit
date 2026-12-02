# winlabkit/cli/mssql.py

"""CLI entry points for MSSQL operations."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING

# External library imports
from loguru import logger
from mssqlclient_ng import MssqlError

# Local application/library specific imports
from ..core.transports.mssql import MssqlTransport, MssqlTransportConfig
from .arguments import resolve_credentials

if TYPE_CHECKING:
    import argparse

    from .output import Output


def _build_config(arguments: argparse.Namespace) -> MssqlTransportConfig:
    """Build an MSSQL transport config from parsed CLI arguments."""
    credentials = resolve_credentials(arguments, protocol=True)
    hashes = f"{credentials.lm_hash}:{credentials.nt_hash}" if credentials.nt_hash else None

    impersonation = tuple(arguments.impersonate) if getattr(arguments, "impersonate", None) else ()

    if not arguments.host:
        raise ValueError("An Explicit --host Is Required For MSSQL")

    return MssqlTransportConfig(
        host=arguments.host,
        port=arguments.port or 1433,
        username=credentials.username,
        password=credentials.password,
        domain=credentials.domain,
        database=getattr(arguments, "database", None),
        windows_auth=getattr(arguments, "windows_auth", False),
        hashes=hashes,
        aes_key=credentials.aes_key or None,
        kerberos=credentials.kerberos,
        kdc_host=credentials.kdc_host,
        impersonation_chain=impersonation,
    )


def run_mssql(arguments: argparse.Namespace, out: Output) -> int:
    """Dispatch MSSQL subcommands.

    Returns:
        0 on success, 1 on MSSQL failure.
    """
    destination = arguments.output

    if arguments.mssql_action == "actions":
        for name, description in sorted(MssqlTransport.available_actions()):
            out.result({"action": name, "description": description}, destination)
        return 0

    config = _build_config(arguments)

    try:
        with MssqlTransport(config) as transport:
            if arguments.mssql_action == "info":
                out.result(transport.server_info(), destination)
                return 0

            if arguments.mssql_action == "query":
                rows = transport.query(arguments.sql)
                for row in rows:
                    out.result(row, destination)
                return 0

            if arguments.mssql_action == "run":
                action_name = arguments.action_name
                action_args = " ".join(arguments.action_args) if arguments.action_args else ""
                logger.info("Running Action: {}", action_name)
                result = transport.action(action_name, action_args)
                if result is None:
                    return 0
                if isinstance(result, list) and result and isinstance(result[0], list):
                    for table in result:
                        for row in table:
                            out.result(row, destination)
                elif isinstance(result, list):
                    for row in result:
                        out.result(row, destination)
                return 0

    except MssqlError as error:
        logger.error("MSSQL Operation Failed: {}", type(error).__name__)
        return 1

    return 0
