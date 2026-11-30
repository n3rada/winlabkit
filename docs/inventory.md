# Host Inventory

The lab database keeps one record per machine: OS build and UBR, architecture, last boot, Secure Boot, BitLocker, Defender versions, addresses, installed hotfixes, versions and hashes of chosen drivers, kernel debug settings with the encrypted KDNET key, and Driver Verifier configuration. These facts are reused across sessions, so `kernel-debug attach` can reconnect with the stored key and `tools push` knows where tools were previously installed.

```shell
uv run winlabkit --profile lab-admin host collect --driver srv2.sys
uv run winlabkit host list
uv run winlabkit host show LAB-VM                 # Never prints the KDNET key
```

The `network` record contains every adapter's name, description, GUID, MAC address, PCI location when available, status, DHCP state for each IP family, addresses and prefixes, routes, DNS settings, MTU, and metrics. `defaultRoutes` lists the gateways and combined route/interface metrics. `outbound.ipv4` and `outbound.ipv6` identify the local source address and route Windows selects toward representative public addresses, together with Windows' existing connectivity assessment. These are routing-table lookups; collection sends no Internet probes. A route does not by itself prove Internet access. `networkCollectedAt` records when the database snapshot was updated.

Kernel debugging still checks the current route to the actual WinDbg address and captures a fresh configuration before enabling KDNET. It does not apply an older inventory snapshot automatically.
