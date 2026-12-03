# Kernel Debugging

```shell
# KDNET: the guest connects to WinDbg on HOST_IP:50000; the key is stored encrypted
uv run winlabkit --profile lab-admin kernel-debug network --host-ip HOST_IP --bus-params DEBUG_NIC_BDF
uv run winlabkit --profile lab-admin kernel-debug enable --host-ip HOST_IP --port 50000 --bus-params DEBUG_NIC_BDF
uv run winlabkit kernel-debug attach --computer COMPUTER_NAME    # Run on the debugger host before reboot

# Let another debugger initiate attachment using the same key
uv run winlabkit TARGET kernel-debug listen
uv run winlabkit kernel-debug attach --computer COMPUTER_NAME --target-ip KDNET_TARGET_IP

# Explicitly use link-local KDNET when the debug network has no DHCP server
uv run winlabkit TARGET kernel-debug listen --no-dhcp

# Remove non-present KDNET devices after disabling debugging and rebooting
uv run winlabkit TARGET kernel-debug cleanup

# Refresh the manual recovery script on the target desktop
uv run winlabkit TARGET kernel-debug repair

# Driver Verifier with Special Pool on one driver, effective after the next boot
uv run winlabkit --profile lab-admin verifier enable example.sys --flags 0x1
uv run winlabkit --profile lab-admin verifier reset
```

See Microsoft's guides for [KDNET](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection), [WinDbg](https://learn.microsoft.com/windows-hardware/drivers/debugger/), and [verifier.exe](https://learn.microsoft.com/windows-hardware/drivers/devtest/verifier-command-line). Kernel debugging refuses to run while Secure Boot or BitLocker is on. For a Hyper-V guest, stop it and run `vm debug NAME --pipe NAME --disable-secure-boot` on the host. Both settings need a reboot of the target.

## Adapter Selection And Recovery

`kernel-debug enable --host-ip HOST_IP` configures target-initiated KDNET. It defaults to `--dhcp` even when Windows uses a static management address, explicitly replaces a previous `--no-dhcp` setting, and verifies the debugger address, port, DHCP mode, PCI selection, and key by reading BCD back. `--no-dhcp` is an explicit opt-out. The CLI reuses the selected host's encrypted database key, then falls back to the target's current key, and generates a key only when neither exists. It stores the resulting key without printing it. On the debugger computer, use `kernel-debug attach --computer COMPUTER_NAME` and start WinDbg before rebooting the target. No `--target-ip` is needed for this mode. Without a DHCP server, boot can pause while KDNET waits before falling back to APIPA on the same local network.

`kernel-debug listen` removes the configured WinDbg destination from an existing KDNET setup while preserving its key, port, NIC selection, and DHCP setting. Add `--dhcp` or `--no-dhcp` to explicitly select the debugger transport's address mode. The command reads BCD back and verifies the requested result. After reboot, any reachable debugger with the shared key can initiate attachment using the actual KDNET address. Use `kernel-debug attach --computer COMPUTER_NAME --target-ip KDNET_TARGET_IP` on that debugger computer. The ordinary Windows NIC address can differ from the debugger transport's address. Link-local KDNET requires the same Layer 2 network; a stable routable address normally requires a DHCP reservation. KDNET does not provide a source-subnet allowlist. See Microsoft's [debugger-initiated connection documentation](https://learn.microsoft.com/windows-hardware/drivers/debugger/performing-kernel-mode-debugging-using-kd).

WinLabKit queries the target's route to the WinDbg address and captures that NIC's identity, static addresses and prefixes, DHCP state, routes, DNS servers, DNS suffix, MTU, and metrics. It selects the same PCI NIC for KDNET when a PCI location is available. Enabling refuses a NIC carrying an IPv4 or IPv6 default route unless `--allow-shared-nic` is explicitly supplied. Use `--bus-params BUS.DEVICE.FUNCTION` to select a separate supported PCI NIC. `kernel-debug network` inspects this configuration without changing it; library callers use `KernelDebugOperations.network(host_ip)`.

Before changing kernel debugging, WinLabKit writes `Repair-KernelDebugNetwork.ps1` on the target account's desktop. Enabling debugging refreshes the saved static network configuration; other changes preserve an existing repair script. `kernel-debug repair` refreshes it explicitly without changing BCD. Run the script from an elevated PowerShell console if networking fails. By default it disables kernel debugging for the next boot, then restores static addresses, routes, DNS, MTU, and metrics to the original or uniquely matching NIC. Pass `-KeepDebugging` to restore networking without disabling debugging. The script refuses ambiguous adapters and addresses active on unrelated adapters. It never reboots automatically, contains no KDNET key, and does not convert DHCP leases into static addresses. The enable result and the database's `debugNetwork` field also retain the selected NIC's snapshot.

`--host-ip` always identifies the computer running WinDbg. The debugger transport obtains its own target-side address using DHCP or link-local addressing; it does not take a static target address from `hostip`. Restoring the Windows TCP/IP configuration preserves ordinary SSH and Internet routing after Windows boots. It does not assign that address to the separate boot-time debugger transport.

Dedicated Windows NIC setup follows the IPv4 management route's address mode. DHCP management selects DHCP. Static management selects the next usable address within the same subnet, pings only that candidate, checks its ARP owner, and waits for Windows duplicate-address detection. An occupied address, subnet boundary, gateway, or different existing static address stops setup. The dedicated Windows NIC receives a higher route metric and no default gateway. This Windows configuration does not select KDNET's independent address mode, and the Windows static address is not a verified KDNET endpoint. `--allow-shared-nic` preserves the existing Windows addressing instead. To apply the same Windows policy to an already configured dedicated KDNET NIC without changing BCD, run `winlabkit TARGET kernel-debug configure-network`. The result and saved `debugNetwork.addressing` record identify the Windows address mode. The desktop repair snapshot is refreshed after successful configuration.

Enabling KDNET can replace the normal NIC driver with the Microsoft Kernel Debug Network Adapter. An adapter disappearing from the usual Windows view does not prove that Hyper-V removed the VM's virtual NIC. From the VM console, inspect `Get-NetAdapter -IncludeHidden` and `Get-NetIPConfiguration -All`. If KDNET was enabled on the Hyper-V host itself, check the external virtual switch binding as described in Microsoft's [Hyper-V KDNET troubleshooting guide](https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-network-debugging-of-a-virtual-machine-host).

To restore the previous networking path, run these commands from an elevated console on the affected Windows target:

```powershell
bcdedit /debug off
shutdown /r /t 0
```

WinLabKit can also apply the first step with `kernel-debug off` through an available console or PowerShell Direct session. It does not reboot automatically. Confirm that normal networking has returned before configuring KDNET again.
