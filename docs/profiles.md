# Lab Database And Profiles

## Lab Database

winlabkit keeps a single SQLite database in the [XDG](https://specifications.freedesktop.org/basedir/latest/) data directory (`%LOCALAPPDATA%\winlabkit` on Windows). It stores everything needed to reconnect and recall previous work: saved profiles with encrypted credentials, host facts collected by `host collect`, crash records, kernel debug settings, Driver Verifier configuration, activation history, and tool installation paths. Commands like `kernel-debug`, `verifier`, `crash check`, and `activate` update it automatically, so later runs can reuse stored settings without re-specifying them.

## Profiles

A profile saves the target, transport, and credentials of one connection so you can reuse it with `--profile NAME` instead of repeating flags. Passwords are encrypted with [DPAPI](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) on Windows and AES-GCM elsewhere. `--detect-identity` records the account's integrity level, groups, and privileges.

Passing `HOST` first or `--host HOST` automatically selects a saved profile for that exact endpoint when the match is unique. `--username` and `--domain` narrow the match. If several profiles remain, select one with `--profile NAME`; no connection is attempted. Explicit credential flags replace stored credentials. Local and VM targets do not select remote profiles automatically.

A profile stores `--timeout` only when you pass it to `profile add`. A stored timeout overrides the per-command defaults (600 seconds for checkpoint commands, `--provision-timeout` for `vm lab` and `vm provision`). Profiles saved by earlier versions may carry `"timeout": 60`; save the profile again without `--timeout` to restore those defaults.

```shell
$env:GUEST_PASSWORD = '...'
uv run winlabkit --vm lab-vm --vm-transport direct --username labuser --password-env GUEST_PASSWORD `
    profile add lab-user --store-credentials --detect-identity

uv run winlabkit profile list
uv run winlabkit profile show lab-user          # Never prints secrets
uv run winlabkit --profile lab-user ps --script 'whoami /priv'
```
