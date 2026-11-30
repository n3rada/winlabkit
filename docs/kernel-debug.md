# Kernel Debugging

```shell
# KDNET: the guest connects to WinDbg on HOST_IP:50000; the key is stored encrypted
uv run winlabkit --profile lab-admin kernel-debug net --host-ip HOST_IP --port 50000
uv run winlabkit --profile lab-admin kernel-debug attach    # Starts WinDbg with the stored key

# Driver Verifier with Special Pool on one driver, effective after the next boot
uv run winlabkit --profile lab-admin verifier enable example.sys --flags 0x1
uv run winlabkit --profile lab-admin verifier reset
```

See Microsoft's guides for [KDNET](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection), [WinDbg](https://learn.microsoft.com/windows-hardware/drivers/debugger/), and [verifier.exe](https://learn.microsoft.com/windows-hardware/drivers/devtest/verifier-command-line). Kernel debugging refuses to run while Secure Boot or BitLocker is on. For a Hyper-V guest, stop it and run `vm debug NAME --pipe NAME --disable-secure-boot` on the host. Both settings need a reboot of the target.
