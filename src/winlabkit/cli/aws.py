# winlabkit/cli/aws.py

"""Run EC2 lab commands against the selected ~/.aws profile and region."""

from __future__ import annotations

# Built-in imports
import getpass
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.credentials import secret_environment
from ..core.transports.aws import AwsConfig, Ec2Client, Ec2Spec

if TYPE_CHECKING:
    import argparse

    from .output import Output


def run_ec2(args: argparse.Namespace, out: Output) -> int:
    """Run one ``ec2`` subcommand and emit its result."""
    config = AwsConfig(profile=args.aws_profile, region=args.region, timeout=args.timeout)
    action = args.ec2_action
    with Ec2Client(config) as client:
        if action == "list":
            value = {"region": client.region, "instances": client.list(include_unmanaged=args.include_unmanaged)}
        elif action == "show":
            value = client.describe(args.instance_id)
        elif action == "create":
            value = client.create(_spec(args), dry_run=args.dry_run)
            if args.wait and not args.dry_run:
                value = client.wait(value["id"], "running")
        elif action == "start":
            value = client.start(args.instance_id)
            if args.wait:
                value = client.wait(args.instance_id, "running")
        elif action == "stop":
            value = client.stop(args.instance_id, force=args.force)
            if args.wait:
                value = client.wait(args.instance_id, "stopped")
        elif action == "reboot":
            value = client.reboot(args.instance_id)
        elif action == "terminate":
            value = client.terminate(args.instance_id)
            if args.wait:
                value = client.wait(args.instance_id, "terminated")
        elif action == "password":
            passphrase = secret_environment(args.key_passphrase_env)
            if args.ask_key_passphrase:
                passphrase = getpass.getpass("Key Passphrase: ")
            value = client.password(args.instance_id, args.key_file, passphrase)
        else:
            value = client.console_output(args.instance_id)
    out.result(value, args.output)
    return 0


def _spec(args: argparse.Namespace) -> Ec2Spec:
    """Build the launch request, reading the optional user data file as UTF-8."""
    user_data = args.user_data.read_text(encoding="utf-8") if args.user_data else None
    return Ec2Spec(
        name=args.name,
        image_id=args.ami,
        instance_type=args.instance_type,
        subnet_id=args.subnet,
        security_group_ids=tuple(args.security_group),
        key_name=args.key_name,
        user_data=user_data,
        volume_size=args.volume_size,
    )
