# Query SQL Server

`mssql` connects to SQL Server through [mssqlclient-ng](https://github.com/NeffIsBack/mssqlclient-ng) and supports SQL authentication, Windows authentication, Kerberos, NTLM hashes, and login impersonation chains.

```shell
uv run winlabkit --host db.lab.local --username sa --ask-password mssql info
uv run winlabkit --host db.lab.local --username sa --ask-password mssql query 'SELECT name FROM sys.databases'
uv run winlabkit --host db.lab.local --username sa --ask-password mssql actions
uv run winlabkit --host db.lab.local --username sa --ask-password mssql run whoami
```

`mssql info` prints the server version, current user, and database. `mssql query` runs a T-SQL statement and prints rows. `mssql actions` lists the built-in mssqlclient-ng actions (whoami, databases, impersonate, and others), and `mssql run` executes one by name.
