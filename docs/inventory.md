# Host Inventory

The lab database keeps one record per machine: OS build and UBR, architecture, last boot, Secure Boot, BitLocker, Defender versions, addresses, installed hotfixes, versions and hashes of chosen drivers, kernel debug settings with the encrypted KDNET key, and Driver Verifier configuration. These facts are reused across sessions, so `kernel-debug attach` can reconnect with the stored key and `tools push` knows where tools were previously installed.

```shell
uv run winlabkit --profile lab-admin host collect --driver srv2.sys
uv run winlabkit host list
uv run winlabkit host show LAB-VM                 # Never prints the KDNET key
```
