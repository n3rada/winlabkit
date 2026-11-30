# Manage EC2 Labs

Credentials come only from your `~/.aws` files: the `default` profile, or `--aws-profile NAME` (see [boto3 credentials](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html)). The region comes from the profile unless you pass `--region`. winlabkit uses existing subnets, security groups, and key pairs and never creates network or IAM resources. It tags the instances it launches; `ec2 list` shows only those unless you pass `--all`, and `terminate` refuses every other instance.

```shell
uv run winlabkit ec2 list
uv run winlabkit --timeout 600 ec2 create lab-ec2 --ami ami-0123456789abcdef0 --type t3.large `
    --subnet subnet-0123456789abcdef0 --security-group sg-0123456789abcdef0 --key-name lab-key --wait
uv run winlabkit ec2 show i-0123456789abcdef0              # State and public/private IPs
uv run winlabkit ec2 password i-0123456789abcdef0 --key-file .\lab-key.pem
uv run winlabkit ec2 stop i-0123456789abcdef0 --wait
uv run winlabkit ec2 terminate i-0123456789abcdef0
```

Windows AMIs do not enable SSH by default. To use `--host` afterwards, install OpenSSH Server through `--user-data`.
