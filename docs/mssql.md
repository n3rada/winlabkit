# Query SQL Server

`mssql` connects to SQL Server through [mssqlclient-ng](https://github.com/n3rada/mssqlclient-ng) and supports SQL authentication, Windows authentication, Kerberos, NTLM hashes, and login impersonation chains.

```shell
uv run winlabkit --host db.lab.local --username sa --ask-password mssql info
uv run winlabkit --host db.lab.local --username sa --ask-password mssql query 'SELECT name FROM sys.databases'
uv run winlabkit --host db.lab.local --username sa --ask-password mssql actions
uv run winlabkit --host db.lab.local --username sa --ask-password mssql run whoami
```

`mssql info` prints the server version, current user, and database. `mssql query` runs a T-SQL statement and prints rows. `mssql actions` lists the built-in mssqlclient-ng actions (whoami, databases, impersonate, and others), and `mssql run` executes one by name.

`connect` reports whether TCP 1433 is reachable on the selected host. SQL authentication and queries use `mssql`; automatic Windows transport selection does not enable SQL Server operating-system execution features.

The library boundary is pinned by `uv.lock`: `mssqlclient-ng` commit `c5d702175c07914958e119aee4f22ce735d71881` provides `MssqlClient`, `MssqlConfig`, and the action registry. Impacket is a direct dependency from the official `fortra/impacket` development branch (`master`), currently locked to `d4d5936a8124e940a548e42799b5c1740f412e9b`. WMI uses that revision's `DCOMConnection`, `IWbemLevel1Login`, and `SMBConnection` APIs.
