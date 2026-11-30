# Bootstrap SSH And Winget

## Bootstrap SSH

`ssh-init` installs [OpenSSH Server](https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse) on a target that does not have it yet, starts the `sshd` service, sets it to start automatically, and opens the firewall. When [winget](https://learn.microsoft.com/windows/package-manager/winget/) is available on the target it is used as the preferred install method; otherwise it falls back to `Add-WindowsCapability`. It works over any transport — WMI, PowerShell Direct, or local — so you can bootstrap SSH on a fresh VM and then save a profile for future SSH access.

By default, `ssh-init` also generates an [Ed25519](https://en.wikipedia.org/wiki/EdDSA#Ed25519) key pair, stores the private key under `<XDG data>/winlabkit/keys/`, and deploys the public key to the target's `authorized_keys` file (using [`administrators_authorized_keys`](https://learn.microsoft.com/windows-server/administration/openssh/openssh_keymanagement#administrative-user) for admin accounts with the correct ACLs). When `--profile` is used, the identity path is saved to the profile automatically, so future connections are passwordless:

```shell
# Install OpenSSH over PowerShell Direct, generate a key, and save a profile
uv run winlabkit --vm lab-vm --vm-transport direct --username labuser --password-env PW ssh-init
uv run winlabkit --host 10.0.0.5 --username labuser --password-env PW \
    --profile lab-ssh profile add lab-ssh --store-credentials

# Or install over WMI with key deployment, then switch to SSH
uv run winlabkit --host 10.0.0.5 --username admin --password-env PW --transport wmi ssh-init
uv run winlabkit --profile lab-ssh defender status   # Now uses SSH with the generated key
```

Use `--ssh-port` to configure a non-default port and `--no-key` to skip key generation.

## Bootstrap Winget

`winget-init` installs the [Windows Package Manager](https://learn.microsoft.com/windows/package-manager/winget/) on targets that do not ship it, such as Windows Server editions. It tries `Repair-WinGetPackageManager` from the `Microsoft.WinGet.Client` PowerShell module first (installing the module from PSGallery when missing), then falls back to downloading the latest MSIX bundle from the [winget-cli releases](https://github.com/microsoft/winget-cli/releases).

```shell
uv run winlabkit --profile lab-admin winget-init
```

`host collect` records whether winget is available, its version, and its path in the lab database.
