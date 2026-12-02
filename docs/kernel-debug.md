# Kernel Debugging

```shell
# KDNET: the guest connects to WinDbg on HOST_IP:50000; the key is stored encrypted
uv run winlabkit --profile lab-admin kernel-debug network --host-ip HOST_IP
uv run winlabkit --profile lab-admin kernel-debug enable --host-ip HOST_IP --port 50000
uv run winlabkit --profile lab-admin kernel-debug attach    # Starts WinDbg with the stored key

# Let another debugger initiate attachment using the same key
uv run winlabkit TARGET kernel-debug listen
uv run winlabkit TARGET kernel-debug attach --target-ip KDNET_TARGET_IP

# Remove non-present KDNET devices after disabling debugging and rebooting
uv run winlabkit TARGET kernel-debug cleanup

# Driver Verifier with Special Pool on one driver, effective after the next boot
uv run winlabkit --profile lab-admin verifier enable example.sys --flags 0x1
uv run winlabkit --profile lab-admin verifier reset
```

See Microsoft's guides for [KDNET](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection), [WinDbg](https://learn.microsoft.com/windows-hardware/drivers/debugger/), and [verifier.exe](https://learn.microsoft.com/windows-hardware/drivers/devtest/verifier-command-line). Kernel debugging refuses to run while Secure Boot or BitLocker is on. For a Hyper-V guest, stop it and run `vm debug NAME --pipe NAME --disable-secure-boot` on the host. Both settings need a reboot of the target.

## Adapter Selection And Recovery

`kernel-debug listen` removes the configured WinDbg destination from an existing KDNET setup while preserving its key, port, NIC selection, and recovery task. After reboot, a debugger can initiate attachment with `WinDbgX.exe -k net:port=50000,key=KEY,target=KDNET_TARGET_IP`. Use the address acquired by the debugger transport; it can differ from the Windows static address. KDNET authenticates with the shared key and does not provide a source-subnet allowlist. See Microsoft's [debugger-initiated connection documentation](https://learn.microsoft.com/windows-hardware/drivers/debugger/performing-kernel-mode-debugging-using-kd).

WinLabKit queries the target's route to the WinDbg address and captures that NIC's identity, static addresses and prefixes, DHCP state, routes, DNS servers, DNS suffix, MTU, and metrics. It selects the same PCI NIC for KDNET when a PCI location is available. Use `--bus-params BUS.DEVICE.FUNCTION` to select another supported PCI NIC explicitly. `kernel-debug network` inspects this configuration without changing it; library callers use `KernelDebugOperations.network(host_ip)`.

For a static address, enabling KDNET first registers the `KDNET-Network-Recovery` startup task as SYSTEM. The task contains the saved configuration and restores it to the original NIC or an identified Microsoft Kernel Debug Network Adapter. It refuses ambiguous adapters or an address active on another adapter. It disables itself after success and retains a nonzero task result after failure. The enable result and the lab database's `debugNetwork` field also retain the snapshot. `kernel-debug off` removes the recovery task. Existing DHCP leases are not converted into static addresses.

`--host-ip` always identifies the computer running WinDbg. The debugger transport obtains its own target-side address using DHCP or link-local addressing; it does not take a static target address from `hostip`. Restoring the Windows TCP/IP configuration preserves ordinary SSH and Internet routing after Windows boots. It does not assign that address to the separate boot-time debugger transport.

Enabling KDNET can replace the normal NIC driver with the Microsoft Kernel Debug Network Adapter. An adapter disappearing from the usual Windows view does not prove that Hyper-V removed the VM's virtual NIC. From the VM console, inspect `Get-NetAdapter -IncludeHidden` and `Get-NetIPConfiguration -All`. If KDNET was enabled on the Hyper-V host itself, check the external virtual switch binding as described in Microsoft's [Hyper-V KDNET troubleshooting guide](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-network-debugging-of-a-virtual-machine-host).

To restore the previous networking path, run these commands from an elevated console on the affected Windows target:

```powershell
bcdedit /debug off
shutdown /r /t 0
```

WinLabKit can also apply the first step with `kernel-debug off` through an available console or PowerShell Direct session. It does not reboot automatically. Confirm that normal networking has returned before configuring KDNET again.
