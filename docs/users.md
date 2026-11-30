# Local Users

`user add` creates a local account on the target, sets its password, and optionally adds it to groups. `user list` enumerates accounts with group memberships. `user remove` deletes an account.

```shell
$env:LABPW = 'P@ssw0rd!'
uv run winlabkit --profile lab-admin user add labuser --password-env LABPW --group Users
uv run winlabkit --profile lab-admin user list
uv run winlabkit --profile lab-admin user remove labuser
```
