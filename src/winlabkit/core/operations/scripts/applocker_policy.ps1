# Query effective AppLocker policy and service status on the target.
# https://learn.microsoft.com/powershell/module/applocker/get-applockerpolicy
# https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview
$svc = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
$svcStatus = if ($svc) { $svc.Status.ToString() } else { 'NotInstalled' }
$svcStart = if ($svc) { $svc.StartType.ToString() } else { 'NotInstalled' }

$collections = @('Exe','Msi','Script','Dll','Appx')
$rules = [System.Collections.Generic.List[object]]::new()
$enforcement = @{}

try {
    $policy = Get-AppLockerPolicy -Effective -ErrorAction Stop
    foreach ($col in $collections) {
        $entries = $policy.RuleCollections | Where-Object { $_.RuleCollectionType -eq $col }
        if (-not $entries) {
            $enforcement[$col] = 'NotConfigured'
            continue
        }
        $enforcement[$col] = $entries.EnforcementMode.ToString()
        foreach ($r in $entries) {
            foreach ($rule in $r) {
                $conditions = @($rule.Conditions | ForEach-Object {
                    if ($_ -is [Microsoft.Security.ApplicationId.PolicyManagement.PolicyModel.FilePublisherCondition]) {
                        "Publisher: $($_.PublisherName) / $($_.ProductName)"
                    } elseif ($_ -is [Microsoft.Security.ApplicationId.PolicyManagement.PolicyModel.FilePathCondition]) {
                        "Path: $($_.Path)"
                    } elseif ($_ -is [Microsoft.Security.ApplicationId.PolicyManagement.PolicyModel.FileHashCondition]) {
                        "Hash: $($_.Hashes.Count) hash(es)"
                    } else {
                        $_.GetType().Name
                    }
                })
                $rules.Add([pscustomobject]@{
                    collection = $col
                    name       = $rule.Name
                    action     = $rule.Action.ToString()
                    userOrGroup = $rule.UserOrGroupSid
                    description = $rule.Description
                    conditions = $conditions -join '; '
                })
            }
        }
    }
} catch [System.Management.Automation.CommandNotFoundException] {
    ConvertTo-Json -Compress -InputObject @{
        service     = @{ status = $svcStatus; startType = $svcStart }
        enforcement = @{}
        rules       = @()
        error       = 'AppLocker Module Not Available'
    }
    return
}
ConvertTo-Json -Compress -Depth 3 -InputObject @{
    service     = @{ status = $svcStatus; startType = $svcStart }
    enforcement = $enforcement
    rules       = @($rules)
}
