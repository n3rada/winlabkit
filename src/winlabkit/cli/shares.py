# winlabkit/cli/shares.py

"""Create, list, and remove SMB shares on the target and record them per host."""

from __future__ import annotations

# Built-in imports
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.operations.shares import ShareOperations, ShareSpec
from ..core.store import ProfileStore, store_path
from .targets import open_target

if TYPE_CHECKING:
    import argparse

    from .output import Output


def _grants(values: list[str]) -> tuple[tuple[str, str], ...]:
    """Parse ``ACCOUNT:right`` folder grants; the account may contain a backslash."""
    grants = []
    for value in values:
        account, separator, right = value.rpartition(":")
        if not separator or not account:
            raise ValueError("NTFS Grants Must Look Like ACCOUNT:read|modify|full")
        grants.append((account, right.lower()))
    return tuple(grants)


def run_share(args: argparse.Namespace, out: Output) -> int:
    """Run one ``share`` subcommand and keep the lab database in step."""
    with open_target(args) as target:
        shares = ShareOperations(target.session)
        if args.share_action == "list":
            out.result(shares.list(), args.output)
            return 0
        if args.share_action == "create":
            spec = ShareSpec(
                name=args.name,
                path=args.path,
                full=tuple(args.full),
                change=tuple(args.change),
                read=tuple(args.read),
                ntfs=_grants(args.ntfs),
                description=args.description,
            )
            value = shares.create(spec)
        else:
            value = shares.remove(args.name)
    with ProfileStore(store_path(args.store)) as store:
        host = store.ensure_host(
            str(value["computerName"]), kind=target.host_kind, address=target.address, vm=target.vm
        )
        if args.share_action == "create":
            store.record_share(host, value)
        else:
            store.forget_share(host, args.name)
    out.result(value, getattr(args, "output", None))
    return 0
