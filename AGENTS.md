# WinLabKit - Agent Context

## Purpose and Architecture

Build a standalone Python library and command-line tool for explicitly selected Windows hosts. Keep connection configuration, SSH transport, Windows PowerShell operations, Impacket protocol clients, and CLI presentation in separate modules. Harnesses import the public library instead of shelling out to the CLI

Use a `src/` layout, small `__init__.py` and `__main__.py`, the `cli/` package for argument parsing and presentation, and reusable modules in `core/`:

- `cli/`: `parser.py` builds the command tree, `arguments.py` resolves profiles and credential sources, `targets.py` opens the one selected target as a `PowerShellSession`, `output.py` writes JSON and JSON Lines, and one module per command group (e.g., `remote.py`, `hyperv.py`) dispatches to the library. The CLI holds no protocol or Windows logic
- `core/transports/`: how a host is reached. `base.py` defines `CommandResult` and the `PowerShellSession` Protocol (methods: `powershell`, `powershell_json`, `get`, `put`). Implementations: `ssh.py` (Paramiko), `local.py` (subprocess `powershell.exe`), `direct.py` (PowerShell Direct over VMBus via a host session), and `wmi.py` (DCOM/WMI via Impacket)
- `core/operations/`: what to do on a host, written against `PowerShellSession` only, with reviewable PowerShell programs packaged in `core/operations/scripts/`
- `core/utils/`: validation, deadlines, logging, and PowerShell encoding shared by the other packages
- `core/config.py` and `core/credentials.py`: profiles and credential material

Keep transport-specific behavior in its transport module and Windows-specific behavior in an operations module. Operations receive their session by constructor injection and never construct transports

### Target Selection And Platform Constraints

Every command acts on exactly one target: `--host` (remote), `--local` (this machine), or `--vm` (Hyper-V guest). `cli/targets.py` enforces this and opens the matching transport:

- `--host`: SSH by default; `--transport wmi` switches to DCOM/WMI with Impacket credentials (NTLM, NT hashes, or Kerberos). SSH credentials (`--identity`) do not apply to WMI
- `--local`: runs `powershell.exe` locally. Requires Windows (`core/platform.py` checks at runtime). When the terminal is not already elevated and Windows native [`sudo`](https://learn.microsoft.com/windows/sudo/) is configured in inline mode, commands are transparently elevated (requires Windows 11 24H2+; `sudo-init` configures it)
- `--vm NAME`: a two-hop path. winlabkit first connects to the Hyper-V host (this machine by default, or a remote Windows host via `--hyperv-profile`), then reaches the guest through it. With `--vm-transport ssh` (default), it queries the host for the guest's IP and opens SSH to it. With `--vm-transport direct`, it uses PowerShell Direct over VMBus. Credential flags (`--username`, `--password-env`, etc.) authenticate to the guest; `--hyperv-profile` supplies separate host credentials

Platform gates: `--local` and local Hyper-V require Windows. On Linux and macOS, `--vm` requires `--hyperv-profile` pointing to a remote Windows host. `doctor` prints each capability from `LocalPlatform.capabilities()`, including whether sudo is installed and its configured mode

`ssh-init` generates an Ed25519 key pair by default, stores the private key under `<XDG data>/winlabkit/keys/`, deploys the public key to the target, and saves the identity path in the profile for passwordless reuse. Use `--no-key` to skip

### Common Workflows

**Find and start a Hyper-V VM, then connect over SSH:**

```shell
# 1. List VMs on the local Hyper-V host (auto-elevates when sudo is available)
uv run winlabkit --local vm list                      # Shows name, state, IPs

# 2. Start a stopped VM and wait for it to report an IP
uv run winlabkit --local vm start lab-server
uv run winlabkit --local --timeout 180 vm ip lab-server --wait 120

# 3. If OpenSSH is not installed, bootstrap it over PowerShell Direct
uv run winlabkit --vm lab-server --vm-transport direct --username admin --password-env PW ssh-init

# 4. Save a profile so future commands just use --profile
uv run winlabkit --host <IP> --username admin --password-env PW --accept-new \
    profile add lab-server --store-credentials --detect-identity

# 5. Work with the target using the saved profile
uv run winlabkit --profile lab-server defender status
uv run winlabkit --profile lab-server service list --status Running
uv run winlabkit --profile lab-server host collect
```

**Use WMI when SSH is unavailable:**

```shell
# Connect with NTLM hash or Kerberos, then bootstrap SSH for future use
uv run winlabkit --host 10.0.0.5 --username admin --nt-hash-env HASH --transport wmi ssh-init
uv run winlabkit --host 10.0.0.5 --username admin --password-env PW \
    profile add target --store-credentials
```

**Everything is saved in the lab database** (`uv run winlabkit profile path` shows its location). Profiles store the target, transport, and encrypted credentials. Host records accumulate OS details, crash history, kernel debug keys, tool paths, and Driver Verifier config. Once collected, later commands reuse them: `kernel-debug attach` reconnects with the stored KDNET key, `tools push` knows where tools were installed, and `--profile` replaces all connection flags.

The distribution, executable, and Python package are `winlabkit`. Do not advertise a published package or repository URL until publication is explicitly authorized and complete

## Engineering Standards

- Use American English, ASCII punctuation, and Title Case headings and CLI labels
- Favor KISS, DRY, small responsibilities, composition, and explicit resource ownership
- Target Python 3.12 or newer, use `uv`, a `src/` package, modern type annotations, and Google-style docstrings
- Follow PEP 8 and PEP 257. Sort imports into built-in, external-library, and local-application groups, with a comment for each nonempty group
- Verify external protocol and operating-system behavior against the pinned dependency source, vendor documentation, or RFC before documenting it
- Preserve cancellation, enforce timeouts and output bounds, and return meaningful nonzero exit statuses
- Validate hostnames, ports, remote paths, and protocol arguments at the edge. Never build a local shell command from untrusted input
- Keep passwords, hashes, keys, tickets, tokens, and command output out of diagnostic logs and exception messages. Read secrets from a prompt, environment variable, SSH agent, or explicitly selected credential file
- Verify SSH host keys. Accepting a new key is an explicit option and must never accept a changed key
- Never infer additional targets, discover unrelated networks, change security settings, or reuse unrelated credentials
- No task-specific host, username, lab path, credential, or framework dependency belongs in this repository
- Run Ruff, package builds, and an installed CLI smoke test before completion. Exercise real protocol paths when the required authorized service is available; record unavailable checks honestly
- Keep `uv.lock` committed. Document exact pins needed for upstream API boundaries
- Prefer immutable configuration dataclasses, context managers, `pathlib.Path`, explicit text encodings, narrow exceptions, and constructor injection over mutable global state
- Public APIs and non-obvious helpers have Google-style docstrings covering useful arguments, results, errors, resource ownership, and cleanup behavior
- Group imports with `# Built-in imports`, `# External library imports`, and `# Local application/library specific imports`; sort within each group and omit empty groups
- Use type annotations throughout, built-in collection types, `X | None`, and `Protocol` when callers need a structural interface
- Do not leave TODOs, dead code, broad exception suppression, or unexplained lint suppressions
## Git

Use focused conventional commit subjects and the human contributor's identity. Pull the configured upstream before committing, sign commits, and never commit secrets, runtime evidence, virtual environments, or build artifacts. Do not publish a repository or package without explicit authorization
