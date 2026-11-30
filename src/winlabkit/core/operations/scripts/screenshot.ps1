# Capture the screen on a Windows host with an interactive desktop.
# System.Drawing: https://learn.microsoft.com/dotnet/api/system.drawing.graphics.copyfromscreen
# System.Windows.Forms.Screen: https://learn.microsoft.com/dotnet/api/system.windows.forms.screen
# Requires Desktop Experience on Server editions and an active interactive session.
try {
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
} catch {
    throw 'winlabkit: Desktop Experience Is Required For Screenshots (System.Drawing Unavailable)'
}
$screens = [System.Windows.Forms.Screen]::AllScreens
if ($null -ne $q.screen) {
    $idx = [int]$q.screen
    if ($idx -lt 0 -or $idx -ge $screens.Count) {
        throw "winlabkit: Screen Index $idx Out Of Range (0..$($screens.Count - 1))"
    }
    $bounds = $screens[$idx].Bounds
} else {
    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
}
$path = Join-Path ([IO.Path]::GetTempPath()) ('winlabkit-' + [guid]::NewGuid().ToString('N') + '.png')
$bitmap = [System.Drawing.Bitmap]::new($bounds.Width, $bounds.Height)
try {
    $gfx = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    } catch {
        throw 'winlabkit: No Interactive Desktop Available For Screen Capture'
    } finally {
        $gfx.Dispose()
    }
    $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
} finally {
    $bitmap.Dispose()
}
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    path         = $path
    bytes        = (Get-Item -LiteralPath $path).Length
    width        = $bounds.Width
    height       = $bounds.Height
    screens      = $screens.Count
} | ConvertTo-Json -Compress
