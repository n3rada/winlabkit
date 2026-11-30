# Manage Hyper-V

```shell
uv run winlabkit --local vm list
uv run winlabkit --local vm create lab-vm --root D:\VMs --switch "Lab Switch" --parent D:\Templates\win11.vhdx --start
uv run winlabkit --local --timeout 180 vm ip lab-vm --wait 120
uv run winlabkit --local vm checkpoint lab-vm clean
uv run winlabkit --local vm restore lab-vm clean
uv run winlabkit --local vm console lab-vm
uv run winlabkit --local vm remove lab-vm --delete-files   # Only deletes directories winlabkit created
```

The template disk must be read-only (`--protect-parent` sets it). Switches are never created for you.

## Quick Lab VMs

`vm lab` combines ISO acquisition and VM creation into one step. It creates a generation 2 VM with a blank 64 GB VHDX and the ISO as first boot device:

```shell
# Create from a Windows Server ISO (downloaded and cached automatically)
uv run winlabkit --local vm lab my-server --edition windows-server --switch "Default Switch"

# Point to an existing ISO instead of downloading
uv run winlabkit --local vm lab my-server --iso C:\ISOs\server.iso --switch "Default Switch"

# With resource options and auto-start
uv run winlabkit --local vm lab my-server --edition windows-11 --switch "Default Switch" --memory 8GB --cpus 4 --disk-size 80GB --start
```

The VM directory defaults to `<data>/winlabkit/vms/<name>` (override with `--root`). ISOs fetched by `--edition` are cached under `<cache>/winlabkit/images/` and reused on future runs. Use `media cache` to list cached ISOs.

Hyper-V commands auto-elevate via [native sudo](targets.md#elevation-with-native-sudo) when available. See [targets](targets.md) for `--hyperv-profile` to reach Hyper-V on a remote Windows host from Linux or macOS.
