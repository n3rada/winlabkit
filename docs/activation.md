# Activation And Media

These commands use [Microsoft Activation Scripts](https://massgrave.dev/) (MAS) and the [massgrave.dev](https://massgrave.dev/) index for genuine installation media and product keys. `media` and `keys` run locally without a target; `activate` runs on the connected target.

> [!NOTE]
> massgrave.dev is a community project that aggregates official Microsoft download links and published product keys. winlabkit fetches from their public index — it does not host or redistribute any Microsoft software.

## Activate

`activate` runs MAS on the connected target. The default method is HWID; pass `--method` to choose KMS38, Ohook, or TSforge.

```shell
uv run winlabkit --profile lab-admin activate
uv run winlabkit --profile lab-admin activate --method TSforge
```

## Installation Media

`media list` browses available Windows ISO download links by edition. `media download` streams one to a local file.

```shell
uv run winlabkit media list windows-11
uv run winlabkit media list windows-server --language en-us
uv run winlabkit media download 'https://...' .\isos\win11.iso
```

Supported editions: `windows-11`, `windows-10`, `windows-ltsc`, `windows-arm`, `windows-server`, `windows-8.1`, `windows-8`, `windows-7`.

## Product Keys

`keys` looks up product keys from massgrave.dev. Use `--product` to filter by a case-insensitive substring.

```shell
uv run winlabkit keys
uv run winlabkit keys --product 'windows 11'
uv run winlabkit keys --product sql
```
