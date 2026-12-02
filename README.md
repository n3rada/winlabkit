# winlabkit

A Python library and CLI for driving Windows lab machines. You test detections, drivers, or exploits against disposable Windows VMs and want one tool to:

1. Create a VM from a template disk, start it, and find its IP
2. Checkpoint it, run something inside, and collect what Defender, [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), and the event logs saw
3. Turn on kernel debugging or [Driver Verifier](https://learn.microsoft.com/windows-hardware/drivers/devtest/driver-verifier), then restore the checkpoint for the next run

## Installation

Prefer [`uv`](https://docs.astral.sh/uv/), a fast Python package manager. Alternatively, [`pipx`](https://pypa.github.io/pipx/) or `pip` work as well.

### With `uv` (Recommended)

[`uv tool install`](https://docs.astral.sh/uv/guides/tools/#installing-tools) persistently installs the tool and adds it to your `PATH`:

```shell
uv tool install git+https://github.com/n3rada/winlabkit.git
```

After installation, `winlabkit` is available directly:

```shell
winlabkit --help
```

To upgrade later:

```shell
uv tool upgrade winlabkit
```

> [!TIP]
> Run without installing using [`uvx`](https://docs.astral.sh/uv/guides/tools/#running-tools):
> ```shell
> uvx --from git+https://github.com/n3rada/winlabkit.git winlabkit --help
> ```

### With [`pipx`](https://pypa.github.io/pipx/)

```shell
pipx install 'git+https://github.com/n3rada/winlabkit.git'
```

### With pip

```shell
pip install 'git+https://github.com/n3rada/winlabkit.git'
```

### From Source

```shell
git clone https://github.com/n3rada/winlabkit.git && cd winlabkit
uv sync
uv run winlabkit --help
```

## Development

Install the locked development dependencies and run the offline test suite:

```shell
uv sync --locked --group dev
uv run --locked pytest
uv run --locked ruff check .
uv build
```

Tests use isolated temporary application state and mock outbound connections. Local PowerShell script tests run when `pwsh` is on `PATH`; set `TEST_PWSH` to select another executable. Those tests use controlled Windows cmdlet fixtures and skip when PowerShell is unavailable.

## Requirements

- Python 3.12+
- Targets: Windows with [OpenSSH Server](https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse) or [WinRM](https://learn.microsoft.com/windows/win32/winrm/winrm-service) (`--host`), or reachable over [PowerShell Direct](https://learn.microsoft.com/windows-server/virtualization/hyper-v/powershell-direct) (`--vm`). If neither is installed, `ssh-init` and `winrm-init` can bootstrap them over any transport
- Hyper-V features: run on the Hyper-V host as an administrator or a member of **Hyper-V Administrators**; they drive the [Hyper-V PowerShell module](https://learn.microsoft.com/powershell/module/hyper-v/)

## Platforms

winlabkit runs on Windows, Linux, and macOS (Intel and Apple silicon). `uv run winlabkit doctor` shows what the current machine supports:

| Capability | Windows | Linux / macOS |
|---|---|---|
| SSH, WinRM, WMI, EC2 | Yes | Yes |
| `--local` target, local Hyper-V, PowerShell Direct, `vm copy`, `vm console`, `kernel-debug attach` | Yes | No; reach Hyper-V guests through a Windows host with `--hyperv-profile` |

[Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite) tools are chosen to match each target's architecture (x86, x64, or ARM64).

## Choose A Target

Remote commands accept the hostname or IP address first: `winlabkit HOST --username USER --password 'PASSWORD' host collect`. The explicit `--host HOST` form remains available. Commands select exactly one target:

Once a profile is saved, `winlabkit HOST host collect` automatically reuses the unique profile for that exact host. Use `--username` and `--domain` to narrow multiple matches, or choose `--profile NAME` explicitly.

| Option | Target | Transport |
|---|---|---|
| `--host HOST` | A remote Windows machine | SSH by default; `--transport winrm`, `wmi`, or `auto` are also available |
| `--local` | This Windows machine | Local `powershell.exe`; auto-elevates via [native sudo](docs/targets.md#elevation-with-native-sudo) when available |
| `--vm NAME` | A Hyper-V guest | SSH to its reported IP, or `--vm-transport direct` for PowerShell Direct |

Credentials come from explicit sources: `--password PASSWORD`, `--password-env VAR`, `--ask-password`, `--identity KEY`, `--hashes LM:NT`, `--nt-hash-env VAR`, `--aes-key KEY`, `--ccache FILE`, `--credentials-file FILE`, or a saved profile. See [Connection Selection](docs/connections.md) for NTLM and Kerberos examples and [Targets And Transports](docs/targets.md) for WinRM, Hyper-V routing, and elevation details.

### Lab Defaults

VMs provisioned with `vm lab` or `vm provision` start with two accounts. When `--vm-transport direct` is used without an explicit password source, winlabkit automatically uses the matching lab default:

| Account | Username | Password |
|---|---|---|
| Administrator | `Administrator` | `Adm1n1strat0r!` |
| Low-Privilege | `lowpriv` | `l0Wpr1v!` |

Customize them with `vm defaults init` (persisted under `<data>/defaults/`; `vm defaults show` prints the active values). `ssh-init` stores the deployed key path in the lab database, so later SSH commands auto-select it without `--identity`.

## What Can It Do

| Capability | Description | Docs |
|---|---|---|
| **Profiles and Lab Database** | Save targets, credentials, and host facts for reuse | [profiles](docs/profiles.md) |
| **Bootstrap SSH** | Install OpenSSH Server, generate and deploy Ed25519 keys | [bootstrap](docs/bootstrap.md) |
| **Bootstrap WinRM** | Enable WinRM with NTLM authentication and firewall rules | [bootstrap](docs/bootstrap.md) |
| **Bootstrap Winget** | Install Windows Package Manager on Server editions | [bootstrap](docs/bootstrap.md) |
| **Hyper-V** | Create, start, checkpoint, restore, and remove VMs | [hyper-v](docs/hyper-v.md) |
| **EC2 Labs** | Launch, manage, and terminate tagged Windows instances | [ec2](docs/ec2.md) |
| **Evidence Collection** | Defender status, detections, event logs, evidence export | [evidence](docs/evidence.md) |
| **Host Inventory** | OS build, Secure Boot, BitLocker, Defender, drivers, hotfixes | [inventory](docs/inventory.md) |
| **File Transfer** | get, put, pull, push over any transport | [files](docs/files.md) |
| **Sysinternals** | ProcDump, Sigcheck, Handle, Process Monitor, System Informer | [sysinternals](docs/sysinternals.md) |
| **SQL Server** | Query, inspect, and run actions via mssqlclient-ng | [mssql](docs/mssql.md) |
| **Connections** | Check one host's management ports; select SSH, WinRM, or WMI automatically | [connections](docs/connections.md) |
| **Activation and Media** | MAS activation, ISO downloads, product keys | [activation](docs/activation.md) |
| **Local Users** | Create, list, and remove accounts | [users](docs/users.md) |
| **Services** | List, inspect, start, stop, and restart | [services](docs/services.md) |
| **AppLocker** | Report enforcement modes and rules | [applocker](docs/applocker.md) |
| **Kernel Debugging** | KDNET setup (default), serial, WinDbg attach, Driver Verifier, reboot | [kernel-debug](docs/kernel-debug.md) |
| **Utilities** | Window tiling for screenshots, IOCTL decode/encode | [utilities](docs/utilities.md) |

## Automate It

Add `--jsonl` to get only typed [JSON Lines](https://jsonlines.org/) records on standard output (`result`, `event`, `process`, `log`), always ending with `{"type":"exit","status":N}`. Exit statuses: `0` success, `1` failure, `2` invalid input, `124` timeout, `130` interrupted.

Harnesses can import the library instead of the CLI:

```python
from winlabkit.core.operations.hyperv import HyperVOperations
from winlabkit.core.operations.windows import WindowsOperations
from winlabkit.core.transports.local import LocalPowerShellSession
from winlabkit.core.transports.winrm import WinRmConfig, WinRmSession

# Local Hyper-V host
with LocalPowerShellSession() as host:
    for vm in HyperVOperations(host).list_vms():
        print(vm["name"], vm["state"])

# Remote target over WinRM
with WinRmSession(WinRmConfig("10.0.0.5", username="admin", password="...")) as session:
    print(WindowsOperations(session).defender_status())
```

## Safety

winlabkit only touches the target you name. It does not scan networks, guess IPs, or reuse unrelated credentials. It never accepts a changed SSH host key, and it keeps secrets out of logs, error messages, and script text. It changes security settings such as Secure Boot only behind an explicit flag. Use it only on machines you are authorized to test.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
