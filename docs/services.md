# Services

`service list` enumerates Windows services, optionally filtered by name or status. `service info` shows full details for one service. `service start`, `stop`, and `restart` control it.

```shell
uv run winlabkit --profile lab-admin service list --status Running
uv run winlabkit --profile lab-admin service list --filter spool
uv run winlabkit --profile lab-admin service info Spooler
uv run winlabkit --profile lab-admin service stop Spooler
uv run winlabkit --profile lab-admin service start Spooler
```
