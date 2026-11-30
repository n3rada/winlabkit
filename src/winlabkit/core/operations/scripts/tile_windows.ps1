# Tile windows side by side on the target's primary screen.
# https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-movewindow
# https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-showwindow
Add-Type @'
using System;
using System.Runtime.InteropServices;
public class WinTile {
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int h2, bool r);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
'@

Add-Type -AssemblyName System.Windows.Forms

$SW_RESTORE = 9
$results = [System.Collections.Generic.List[object]]::new()

# Resolve the work area of the target screen.
$screen = if ($q.screen -ne $null) {
    [System.Windows.Forms.Screen]::AllScreens[$q.screen]
} else {
    [System.Windows.Forms.Screen]::PrimaryScreen
}
if (-not $screen) { throw "operation: Screen Index $($q.screen) Not Found" }
$wa = $screen.WorkingArea

$slots = @()
$layout = $q.layout
if ($layout -eq 'left-right') {
    $half = [math]::Floor($wa.Width / 2)
    $slots = @(
        @{ x = $wa.X;         y = $wa.Y; w = $half;              h = $wa.Height },
        @{ x = $wa.X + $half; y = $wa.Y; w = $wa.Width - $half;  h = $wa.Height }
    )
} elseif ($layout -eq 'top-bottom') {
    $half = [math]::Floor($wa.Height / 2)
    $slots = @(
        @{ x = $wa.X; y = $wa.Y;         w = $wa.Width; h = $half },
        @{ x = $wa.X; y = $wa.Y + $half; w = $wa.Width; h = $wa.Height - $half }
    )
} else {
    throw "operation: Unknown Layout $layout"
}

$targets = @($q.windows)
if ($targets.Count -ne $slots.Count) {
    throw "operation: Layout $layout Requires Exactly $($slots.Count) Window Selectors"
}

for ($i = 0; $i -lt $targets.Count; $i++) {
    $selector = $targets[$i]
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.MainWindowHandle -ne [IntPtr]::Zero -and (
            $_.MainWindowTitle -like "*$selector*" -or $_.ProcessName -eq $selector
        )
    })
    if ($procs.Count -eq 0) { throw "operation: No Visible Window Matching '$selector'" }
    $proc = $procs[0]
    $hwnd = $proc.MainWindowHandle
    $slot = $slots[$i]

    [void][WinTile]::ShowWindow($hwnd, $SW_RESTORE)
    [void][WinTile]::MoveWindow($hwnd, $slot.x, $slot.y, $slot.w, $slot.h, $true)
    [void][WinTile]::SetForegroundWindow($hwnd)

    $rect = New-Object WinTile+RECT
    [void][WinTile]::GetWindowRect($hwnd, [ref]$rect)
    $results.Add([pscustomobject]@{
        selector = $selector
        process  = $proc.ProcessName
        pid      = $proc.Id
        title    = $proc.MainWindowTitle
        position = @{ x = $rect.Left; y = $rect.Top; width = $rect.Right - $rect.Left; height = $rect.Bottom - $rect.Top }
    })
}

ConvertTo-Json -Compress -Depth 3 -InputObject @{
    layout  = $layout
    screen  = @{ index = [Array]::IndexOf([System.Windows.Forms.Screen]::AllScreens, $screen); width = $wa.Width; height = $wa.Height }
    windows = @($results)
}
