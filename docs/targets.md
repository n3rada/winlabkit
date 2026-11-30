# Targets And Transports

Every command acts on exactly one target:

| Option | Target | Transport |
|---|---|---|
| `--host HOST` | A remote Windows machine | SSH (default), or `--transport wmi` for DCOM/WMI with Impacket |
| `--local` | This Windows machine | Local `powershell.exe` |
| `--vm NAME` | A Hyper-V guest | SSH to its reported IP, or `--vm-transport direct` for PowerShell Direct |

Credentials come only from explicit sources: `--password-env VAR`, `--ask-password`, `--identity KEY`, `--nt-hash-env VAR`, `--aes-key-env VAR`, `--kerberos`, `--credentials-file FILE`, or a saved profile.

## WMI Transport

`--transport wmi` reaches a host through DCOM/WMI instead of SSH, using Impacket for NTLM and Kerberos authentication. This works with passwords, NT hashes, AES keys, and Kerberos tickets. It requires administrative credentials and access to the `ADMIN$` share.

```shell
$env:PW = '...'
uv run winlabkit --host 10.0.0.5 --username admin --password-env PW --transport wmi defender status
uv run winlabkit --host 10.0.0.5 --username admin --nt-hash-env HASH --transport wmi user list
uv run winlabkit --host dc.lab.local --username admin --domain LAB --kerberos --kdc-host dc.lab.local --transport wmi service list
```

SSH credentials (`--identity`) do not apply to `--transport wmi`. WMI accepts `--password-env`, `--ask-password`, `--nt-hash-env`, `--aes-key-env`, `--kerberos`, `--ccache`, and `--credentials-file`.

## Hyper-V Routing

When you use `--vm`, winlabkit first connects to the Hyper-V host, then reaches the guest through it:

1. **Hyper-V host**: By default, the local machine (requires Windows). Pass `--hyperv-profile` to name a saved SSH profile of a remote Windows host instead (required on Linux and macOS).

2. **Guest transport**: By default (`--vm-transport ssh`), winlabkit asks the Hyper-V host for the guest's IP, then opens an SSH session to it. Use `--vm-address` when the guest reports several addresses. Use `--vm-wait` to wait for the guest to report an IPv4 address after boot.

   With `--vm-transport direct`, winlabkit runs commands inside the guest through PowerShell Direct over the VMBus. No network connectivity to the guest is needed.

When `--hyperv-profile` is set, its stored credentials reach the Hyper-V host; all other credential flags (`--username`, `--password-env`, etc.) go to the guest.

## Elevation With Native sudo

Windows 11 version 24H2 (build 26045+) includes a native [`sudo`](https://learn.microsoft.com/windows/sudo/) command that elevates individual commands from an unelevated terminal, similar to Linux `sudo`. When the terminal is not already elevated and sudo is configured in inline mode, winlabkit transparently prefixes local commands with `sudo` so operations that require administrator privileges (Hyper-V management, service installation, firewall changes) work without running the entire terminal as administrator.

sudo must be enabled in [**inline** mode](https://devblogs.microsoft.com/commandline/introducing-sudo-for-windows/) for winlabkit to capture output. Enable it with `sudo-init` from an elevated terminal, or manually:

```shell
# From an elevated terminal, enable sudo in inline mode
uv run winlabkit --local sudo-init

# Or set the registry value directly (from an elevated PowerShell)
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' -Name 'Enabled' -Value 3 -Type DWord

# Or enable via Settings > System > For Developers > Enable sudo, then set to "Inline"
```

Once enabled, elevation is automatic from any terminal:

```shell
# List Hyper-V VMs from a non-elevated terminal
uv run winlabkit --local vm list

# Install OpenSSH locally with elevation
uv run winlabkit --local ssh-init
```

`doctor` reports whether sudo is installed and its configured mode.
