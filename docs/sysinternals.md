# Sysinternals, Process Dumps, And Tracing

## Dump Processes

`procdump` installs Microsoft-signed [ProcDump](https://learn.microsoft.com/sysinternals/downloads/procdump) on the target the first time, records where it lives, and reuses it afterwards. The [Sysinternals license](https://learn.microsoft.com/sysinternals/license-terms) forbids redistributing the tools, so winlabkit downloads Microsoft's official [suite](https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite) into your local cache (`tools fetch`) instead of shipping it. Dumps of `lsass.exe` are refused. `vm copy` uses [Copy-VMFile](https://learn.microsoft.com/powershell/module/hyper-v/copy-vmfile).

```shell
uv run winlabkit --profile lab-admin procdump spoolsv .\dumps\spoolsv.dmp --type plus
uv run winlabkit --profile lab-admin tools push                 # Whole suite, signatures verified
uv run winlabkit --local vm copy lab-vm .\tool.exe C:\Tools\tool.exe   # Host to guest, no credentials
```

## Inspect And Trace

```shell
uv run winlabkit --profile lab-admin sysinternals sigcheck -nobanner C:\Windows\System32\drivers\srv2.sys
uv run winlabkit --profile lab-admin sysinternals handle -nobanner -p spoolsv
uv run winlabkit --profile lab-admin procmon start
uv run winlabkit --profile lab-admin procmon stop .\traces\repro.pml
uv run winlabkit --profile lab-admin tools push systeminformer   # Interactive use through vm console
uv run winlabkit --profile lab-admin share create lab C:\lab --full Administrators --change labuser --ntfs labuser:modify
```

Only read-only console tools run remotely, such as [Sigcheck](https://learn.microsoft.com/sysinternals/downloads/sigcheck) and [Handle](https://learn.microsoft.com/sysinternals/downloads/handle). Captures use [Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon). [System Informer](https://github.com/winsiderss/systeminformer) comes from its official releases, verified against the published SHA-256; it is installed but never started by winlabkit, because starting it loads its kernel driver.
