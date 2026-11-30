# Utilities

## Window Tiling

`tile` arranges two windows side by side on the target, useful for LPE demo screenshots where a low-privilege shell sits next to a SYSTEM shell.

```shell
uv run winlabkit --profile lab-admin tile powershell cmd
uv run winlabkit --profile lab-admin tile "labuser" "SYSTEM" --layout left-right
uv run winlabkit --profile lab-admin tile "low" "high" --screen 0
```

Combine with `screenshot` to capture the result:

```shell
uv run winlabkit --profile lab-admin tile powershell cmd && uv run winlabkit --profile lab-admin screenshot .\demo.png
```

## IOCTL Reference

`ioctl decode` breaks a Windows I/O control code into its CTL_CODE components. `ioctl list` prints the built-in reference table of known constants, filtered by keyword. `ioctl encode` builds a code from its parts.

```shell
uv run winlabkit ioctl decode 0x70000
uv run winlabkit ioctl list --device disk
uv run winlabkit ioctl list --device scsi
uv run winlabkit ioctl encode 0x0007 0x0106 0 0
```
