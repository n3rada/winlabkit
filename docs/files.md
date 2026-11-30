# Move Files

`get` and `put` copy one file; `pull` and `push` copy a whole folder as one archive, into a destination that must not exist yet. They work over SSH, locally, and through PowerShell Direct.

```shell
uv run winlabkit --profile lab-admin pull C:\Windows\Minidump .\dumps\run-01
uv run winlabkit --profile lab-admin push .\tools C:\Tools
```
