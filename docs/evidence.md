# Collect Evidence

```shell
uv run winlabkit --profile lab-user defender status
uv run winlabkit --profile lab-user defender detections --since 1h
uv run winlabkit --profile lab-user events --channel sysmon --since 15m
uv run winlabkit --profile lab-user evidence --since 1h --output-dir .\evidence\run-01
```

## Crash Analysis

`crash check` reports bugchecks, unclean shutdowns, and minidump files on the target. New crash events are recorded in the lab database.

```shell
uv run winlabkit --profile lab-admin crash check
uv run winlabkit --profile lab-admin crash check --since 24h
```

## Screenshots

`screenshot` captures the target's screen as a PNG. Use `--screen` to select a specific monitor by its zero-based index; the default captures all screens.

```shell
uv run winlabkit --profile lab-admin screenshot .\captures\desktop.png
uv run winlabkit --profile lab-admin screenshot .\captures\primary.png --screen 0
```

## Scheduled Tasks

`schtasks list` shows tasks with security-relevant fields, filtered by path glob or state. `schtasks info` shows full details for one task.

```shell
uv run winlabkit --profile lab-admin schtasks list
uv run winlabkit --profile lab-admin schtasks list --path '\Microsoft\Windows\*' --state Ready
uv run winlabkit --profile lab-admin schtasks info '\Microsoft\Windows\UpdateOrchestrator\Schedule Scan'
```
