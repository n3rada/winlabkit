# Read, enable, or reset Driver Verifier on the target.
# Syntax and exit codes: https://learn.microsoft.com/windows-hardware/drivers/devtest/verifier-command-line
# verifier.exe returns 0 for success, 1 for an error, and 2 when a reboot is needed.
# Settings take effect at the next boot; this program never restarts the target.
$verifier = Join-Path $env:SystemRoot 'System32\verifier.exe'

function Invoke-TargetVerifier([string[]]$Arguments) {
    $text = & $verifier @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -notin @(0, 2)) { throw ('operation: Driver Verifier Failed With Status ' + $LASTEXITCODE) }
    [pscustomobject]@{ text = $text.Trim(); rebootRequired = $LASTEXITCODE -eq 2 }
}

$change = $null
switch ($q.mode) {
    'status' { }
    'reset' { $change = Invoke-TargetVerifier @('/reset') }
    default {
        $arguments = if ($q.standard) { @('/standard') } else { @('/flags', ('0x{0:X}' -f [int64]$q.flags)) }
        $arguments += @('/driver') + @($q.drivers)
        $change = Invoke-TargetVerifier $arguments
    }
}
$settings = Invoke-TargetVerifier @('/querysettings')
[pscustomobject]@{
    computerName   = $env:COMPUTERNAME
    mode           = $q.mode
    settings       = $settings.text
    rebootRequired = [bool]($change -and ($change.rebootRequired -or $q.mode -ne 'status'))
} | ConvertTo-Json -Compress
