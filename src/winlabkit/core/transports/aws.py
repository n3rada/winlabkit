# winlabkit/core/transports/aws.py

"""Manage lab EC2 instances with credentials from one explicit ``~/.aws`` profile."""

from __future__ import annotations

# Built-in imports
import base64
import math
import os
import re
import stat
import uuid
from dataclasses import dataclass
from importlib.metadata import version
from typing import TYPE_CHECKING, Any, Self

# External library imports
import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    ReadTimeoutError,
    WaiterError,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Local application/library specific imports
from ..utils.powershell import RemoteError

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

MANAGED_TAG = "winlabkit:managed"
_INSTANCE = re.compile(r"i-[0-9a-f]{8}(?:[0-9a-f]{9})?")
_IMAGE = re.compile(r"ami-[0-9a-f]{8,17}")
_SUBNET = re.compile(r"subnet-[0-9a-f]{8,17}")
_GROUP = re.compile(r"sg-[0-9a-f]{8,17}")
_TYPE = re.compile(r"[a-z0-9-]{1,20}\.[a-z0-9]{1,20}")
_KEY_NAME = re.compile(r"[A-Za-z0-9 ._:/=+@-]{1,255}")
_PROFILE = re.compile(r"[A-Za-z0-9_.+@-]{1,64}")
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d{1,2}")
_ERROR_CODE = re.compile(r"[A-Za-z0-9.]{1,64}")
# EC2 limits raw user data to 16 KB before base64 encoding.
_USER_DATA_LIMIT = 16 * 1024


class AwsError(RemoteError):
    """Report an AWS failure by its error code only.

    AWS messages can embed encoded authorization details, so only the
    service error code, such as ``UnauthorizedOperation``, is kept.
    """


def _require(pattern: re.Pattern[str], value: str, label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"Invalid {label}")
    return value


@dataclass(frozen=True, slots=True)
class AwsConfig:
    """Select the AWS account and region explicitly.

    Credentials come only from the named profile in the shared ``~/.aws``
    files, never from environment variables or instance metadata.
    https://docs.aws.amazon.com/boto3/latest/guide/credentials.html

    Args:
        profile: Profile name in ``~/.aws/credentials`` or ``~/.aws/config``.
        region: Region such as ``eu-west-3``; defaults to the profile's region.
        timeout: Whole-operation deadline in seconds, also bounding waits.
    """

    profile: str = "default"
    region: str | None = None
    timeout: float = 60

    def __post_init__(self) -> None:
        """Validate the profile, region, and deadline."""
        _require(_PROFILE, self.profile, "AWS Profile")
        if self.region is not None:
            _require(_REGION, self.region, "AWS Region")
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("Invalid Connection Options")


@dataclass(frozen=True, slots=True)
class Ec2Spec:
    """Describe one lab instance from existing AWS resources.

    winlabkit never creates VPCs, subnets, security groups, key pairs, or IAM
    roles; every referenced resource must already exist.
    https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/run_instances.html

    Args:
        name: ``Name`` tag.
        image_id: AMI such as ``ami-0123456789abcdef0``.
        instance_type: Instance type such as ``t3.large``.
        subnet_id: Existing subnet.
        security_group_ids: Existing security groups in that subnet's VPC.
        key_name: Existing key pair; needed to decrypt Windows passwords.
        user_data: Optional launch script, at most 16 KB.
        volume_size: Optional root volume size in GiB.
    """

    name: str
    image_id: str
    instance_type: str
    subnet_id: str
    security_group_ids: tuple[str, ...]
    key_name: str | None = None
    user_data: str | None = None
    volume_size: int | None = None

    def validate(self) -> None:
        """Raise ``ValueError`` for any malformed identifier or size."""
        if not self.name or len(self.name) > 255 or any(ord(character) < 32 for character in self.name):
            raise ValueError("Invalid Instance Name")
        _require(_IMAGE, self.image_id, "AMI")
        _require(_TYPE, self.instance_type, "Instance Type")
        _require(_SUBNET, self.subnet_id, "Subnet")
        if not 1 <= len(self.security_group_ids) <= 5:
            raise ValueError("Between 1 And 5 Security Groups Are Required")
        for group in self.security_group_ids:
            _require(_GROUP, group, "Security Group")
        if self.key_name is not None:
            _require(_KEY_NAME, self.key_name, "Key Pair Name")
        if self.user_data is not None and len(self.user_data.encode("utf-8")) > _USER_DATA_LIMIT:
            raise ValueError("User Data Exceeds 16 KB")
        if self.volume_size is not None and (type(self.volume_size) is not int or not 8 <= self.volume_size <= 16384):
            raise ValueError("Root Volume Size Must Be Between 8 And 16384 GiB")


def _summary(instance: dict[str, Any]) -> dict[str, Any]:
    tags = {tag.get("Key"): tag.get("Value") for tag in instance.get("Tags") or ()}
    launched = instance.get("LaunchTime")
    return {
        "id": instance.get("InstanceId"),
        "name": tags.get("Name"),
        "state": (instance.get("State") or {}).get("Name"),
        "type": instance.get("InstanceType"),
        "image": instance.get("ImageId"),
        "platform": instance.get("PlatformDetails"),
        "launchedAt": launched.isoformat() if hasattr(launched, "isoformat") else launched,
        "publicIp": instance.get("PublicIpAddress"),
        "privateIp": instance.get("PrivateIpAddress"),
        "publicDns": instance.get("PublicDnsName") or None,
        "subnet": instance.get("SubnetId"),
        "vpc": instance.get("VpcId"),
        "keyName": instance.get("KeyName"),
        "managed": tags.get(MANAGED_TAG) == "true",
    }


class Ec2Client:
    """Own one EC2 API client for an explicitly selected profile and region.

    Requests carry ``winlabkit/<version>`` in the User-Agent. Only instances
    tagged ``winlabkit:managed=true`` (set by :meth:`create`) are listed by
    default or may be terminated. Use as a context manager.

    Args:
        config: Profile, region, and deadline.
    """

    def __init__(self, config: AwsConfig | None = None) -> None:
        self.config = config or AwsConfig()
        self._client: Any = None
        self.region: str | None = None

    def __enter__(self) -> Self:
        """Create the client from the named profile, refusing implicit credentials."""
        try:
            session = boto3.Session(profile_name=self.config.profile, region_name=self.config.region)
        except ProfileNotFound:
            raise ValueError("AWS Profile Not Found In ~/.aws") from None
        if session.region_name is None:
            raise ValueError("An AWS Region Is Required; Pass --region Or Set It In The Profile")
        if session.get_credentials() is None:
            raise ValueError("AWS Profile Has No Credentials")
        timeout = min(self.config.timeout, 60)
        client_config = Config(
            user_agent_extra=f"winlabkit/{version('winlabkit')}",
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"mode": "standard", "total_max_attempts": 3},
        )
        self._client = session.client("ec2", config=client_config)
        self.region = session.region_name
        return self

    def __exit__(self, *_: object) -> None:
        """Release the client's HTTP connections."""
        if self._client is not None:
            self._client.close()
            self._client = None

    def _call(self, operation: Callable[..., Any], **arguments: Any) -> Any:
        """Run one AWS request and translate botocore failures into sanitized errors."""
        try:
            return operation(**arguments)
        except ClientError as error:
            code = str(error.response.get("Error", {}).get("Code", ""))
            raise AwsError(f"AWS Error: {code if _ERROR_CODE.fullmatch(code) else 'Unknown'}") from None
        except (NoCredentialsError, PartialCredentialsError, ProfileNotFound):
            raise ValueError("AWS Profile Has No Usable Credentials") from None
        except (ConnectTimeoutError, ReadTimeoutError):
            raise TimeoutError("AWS Request Timed Out") from None
        except EndpointConnectionError:
            raise OSError("AWS Endpoint Is Unreachable") from None
        except WaiterError:
            raise AwsError("AWS Instance Did Not Reach The Requested State") from None
        except BotoCoreError:
            raise AwsError("AWS Client Failed") from None

    def _ec2(self) -> Any:
        if self._client is None:
            raise RuntimeError("EC2 Client Is Not Open")
        return self._client

    def list(self, *, include_unmanaged: bool = False) -> list[dict[str, Any]]:
        """List winlabkit-managed instances, or every instance in the region.

        https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_instances.html
        """
        filters = [] if include_unmanaged else [{"Name": f"tag:{MANAGED_TAG}", "Values": ["true"]}]
        paginator = self._ec2().get_paginator("describe_instances")
        rows: list[dict[str, Any]] = []
        for page in self._call(lambda: list(paginator.paginate(Filters=filters))):
            for reservation in page.get("Reservations", []):
                rows.extend(_summary(instance) for instance in reservation.get("Instances", []))
        return sorted(rows, key=lambda row: (row["name"] or "", row["id"] or ""))

    def describe(self, instance_id: str) -> dict[str, Any]:
        """Return one instance's state, addresses, and identifiers."""
        _require(_INSTANCE, instance_id, "Instance ID")
        response = self._call(self._ec2().describe_instances, InstanceIds=[instance_id])
        instances = [item for reservation in response.get("Reservations", []) for item in reservation["Instances"]]
        if len(instances) != 1:
            raise AwsError("AWS Error: InvalidInstanceID.NotFound")
        return _summary(instances[0])

    def create(self, spec: Ec2Spec, *, dry_run: bool = False) -> dict[str, Any]:
        """Launch exactly one tagged instance with IMDSv2 required.

        Shutdown from inside the guest stops rather than terminates it, and a
        fresh client token makes retried requests idempotent.

        Args:
            spec: Existing image, network, and key resources to use.
            dry_run: Only check permissions; returns ``{"dryRun": True}``.
        """
        spec.validate()
        arguments: dict[str, Any] = {
            "ImageId": spec.image_id,
            "InstanceType": spec.instance_type,
            "MinCount": 1,
            "MaxCount": 1,
            "SubnetId": spec.subnet_id,
            "SecurityGroupIds": list(spec.security_group_ids),
            "ClientToken": str(uuid.uuid4()),
            "InstanceInitiatedShutdownBehavior": "stop",
            "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
            "TagSpecifications": [
                {
                    "ResourceType": resource,
                    "Tags": [{"Key": "Name", "Value": spec.name}, {"Key": MANAGED_TAG, "Value": "true"}],
                }
                for resource in ("instance", "volume")
            ],
            "DryRun": dry_run,
        }
        if spec.key_name:
            arguments["KeyName"] = spec.key_name
        if spec.user_data:
            arguments["UserData"] = spec.user_data
        if spec.volume_size:
            images = self._call(self._ec2().describe_images, ImageIds=[spec.image_id]).get("Images", [])
            if len(images) != 1 or not images[0].get("RootDeviceName"):
                raise AwsError("AWS Error: InvalidAMIID.NotFound")
            arguments["BlockDeviceMappings"] = [
                {"DeviceName": images[0]["RootDeviceName"], "Ebs": {"VolumeSize": spec.volume_size}}
            ]
        try:
            response = self._call(self._ec2().run_instances, **arguments)
        except AwsError as error:
            if dry_run and str(error) == "AWS Error: DryRunOperation":
                return {"dryRun": True, "authorized": True}
            raise
        return _summary(response["Instances"][0])

    def start(self, instance_id: str) -> dict[str, Any]:
        """Start a stopped instance."""
        self._call(self._ec2().start_instances, InstanceIds=[_require(_INSTANCE, instance_id, "Instance ID")])
        return self.describe(instance_id)

    def stop(self, instance_id: str, *, force: bool = False) -> dict[str, Any]:
        """Stop an instance; ``force`` skips the guest's orderly shutdown."""
        _require(_INSTANCE, instance_id, "Instance ID")
        self._call(self._ec2().stop_instances, InstanceIds=[instance_id], Force=force)
        return self.describe(instance_id)

    def reboot(self, instance_id: str) -> dict[str, Any]:
        """Request a guest reboot."""
        self._call(self._ec2().reboot_instances, InstanceIds=[_require(_INSTANCE, instance_id, "Instance ID")])
        return self.describe(instance_id)

    def terminate(self, instance_id: str) -> dict[str, Any]:
        """Terminate an instance that winlabkit created, refusing every other instance.

        The tag check and the request are separate calls, so a tag edited in
        between is not detected; unmanaged instances are still always refused.
        """
        if not self.describe(instance_id)["managed"]:
            raise ValueError("Only Instances Created By winlabkit Can Be Terminated")
        self._call(self._ec2().terminate_instances, InstanceIds=[instance_id])
        return self.describe(instance_id)

    def wait(self, instance_id: str, state: str) -> dict[str, Any]:
        """Wait within the configured deadline for ``running``, ``stopped``, or ``terminated``."""
        _require(_INSTANCE, instance_id, "Instance ID")
        waiters = {"running": "instance_running", "stopped": "instance_stopped", "terminated": "instance_terminated"}
        if state not in waiters:
            raise ValueError("Invalid Instance State")
        delay = 5
        waiter = self._ec2().get_waiter(waiters[state])
        attempts = max(1, math.ceil(self.config.timeout / delay))
        self._call(waiter.wait, InstanceIds=[instance_id], WaiterConfig={"Delay": delay, "MaxAttempts": attempts})
        return self.describe(instance_id)

    def password(self, instance_id: str, key_file: Path, passphrase: str | None = None) -> dict[str, Any]:
        """Decrypt the Windows Administrator password with the launch key pair.

        The password is RSA PKCS#1 v1.5 encrypted and Base64 encoded, as decoded
        by the AWS CLI; it is empty for several minutes after launch.
        https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetPasswordData.html

        Args:
            instance_id: Windows instance launched with the matching key pair.
            key_file: Owner-only PEM or OpenSSH RSA private key file.
            passphrase: Passphrase for an encrypted key file.

        Raises:
            ValueError: The key is not RSA, cannot be read, or does not match.
            AwsError: The password is not available yet.
        """
        _require(_INSTANCE, instance_id, "Instance ID")
        key = _load_rsa_key(key_file, passphrase)
        data = self._call(self._ec2().get_password_data, InstanceId=instance_id).get("PasswordData", "").strip()
        if not data:
            raise AwsError("AWS Password Is Not Available Yet")
        try:
            password = key.decrypt(base64.b64decode(data), padding.PKCS1v15()).decode("utf-8")
        except ValueError:
            raise ValueError("Key Pair Does Not Decrypt This Password") from None
        return {"id": instance_id, "username": "Administrator", "password": password}

    def console_output(self, instance_id: str, *, latest: bool = True) -> dict[str, Any]:
        """Return the instance's serial console output; ``latest`` needs a Nitro instance."""
        _require(_INSTANCE, instance_id, "Instance ID")
        response = self._call(self._ec2().get_console_output, InstanceId=instance_id, Latest=latest)
        output = response.get("Output") or ""
        try:
            text = base64.b64decode(output).decode("utf-8", errors="replace")
        except ValueError:
            text = output
        return {"id": instance_id, "output": text}


def _load_rsa_key(path: Path, passphrase: str | None) -> rsa.RSAPrivateKey:
    """Read an owner-only RSA private key in PEM or OpenSSH format."""
    path = path.expanduser()
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError("Invalid Key File")
        if os.name != "nt" and info.st_mode & 0o077:
            raise ValueError("Key File Must Be Owner-Only")
        data = source.read(65537)
    secret = passphrase.encode("utf-8") if passphrase else None
    try:
        loader = (
            serialization.load_ssh_private_key if b"OPENSSH PRIVATE KEY" in data else serialization.load_pem_private_key
        )
        key = loader(data, password=secret)
    except TypeError:
        raise ValueError("Key File Is Encrypted; Provide Its Passphrase") from None
    except ValueError:
        raise ValueError("Key File Cannot Be Read") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Windows Passwords Require An RSA Key Pair")
    return key
