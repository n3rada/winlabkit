# Connection Selection

```shell
# Inspect only the selected host's SSH, WinRM, SMB, RPC, and SQL ports
uv run winlabkit HOST connect
uv run winlabkit --host HOST connect

# Reuse the unique saved profile for this host
uv run winlabkit HOST host collect

# Authenticate with the first usable Windows transport
uv run winlabkit --host HOST --username USER --password 'PASSWORD' --transport auto connect --authenticate
uv run winlabkit --host HOST --username USER --password-env PW --transport auto connect --authenticate
uv run winlabkit --host HOST --username USER --password-env PW --transport auto host collect

# Explicit WMI with a password or NT hash
uv run winlabkit --host HOST --username USER --password-env PW --transport wmi host collect
uv run winlabkit --host HOST --username USER --nt-hash-env HASH --transport wmi ssh-init
uv run winlabkit --host HOST --username USER -hashes 'LMHASH:NTHASH' --transport wmi host collect

# Kerberos using an AES key or an explicitly selected ticket cache
uv run winlabkit --host HOST --username USER --domain REALM -k -dc-ip KDC --server-name SERVER -aesKey AESKEY --transport wmi host collect
uv run winlabkit --host HOST --username USER --domain REALM -k -dc-ip KDC --server-name SERVER --ccache CACHE --transport wmi host collect

# SQL access uses the existing SQL client
uv run winlabkit --host HOST --username USER --password-env PW mssql --windows-auth info
```

Automatic selection tries SSH, HTTPS WinRM, HTTP WinRM, and WMI using the supplied credentials. Unknown or changed SSH host keys and invalid HTTPS certificates stop selection. Use `--accept-new` to explicitly trust a previously unknown SSH key. The requested operation runs once, after a harmless PowerShell check succeeds. A saved profile records its chosen transport.

WMI requires TCP 135, the target's negotiated RPC endpoint, and SMB on TCP 445 with access to administrative shares. File transfers accept absolute drive paths on that same host. WMI supports NTLM passwords, NT hashes, and explicitly selected Kerberos material through `--kerberos`, `--kdc-host`, `--server-name`, `--aes-key-env`, and `--ccache`. The implementation uses a separate worker for each operation to bound blocking Impacket calls. Temporary input and output are normally removed; a timeout or lost connection can prevent remote cleanup.
