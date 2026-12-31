# 仅读取明确指定的一个本机服务或目录，不执行目标程序。
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$report = @{Running=$false; Reader=$false; Restricted=$false; Identity=$false}
$system = 'S-1-5-18'
$administrators = 'S-1-5-32-544'
if ($req.service) {
    if ($req.service -notmatch '^[A-Za-z0-9_. $-]{1,128}$') { throw 'Invalid service' }
    $service = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='$($req.service)'")
    if ($service.Count -ne 1 -or $service[0].Name -ne $req.service) { throw 'Unknown service' }
    $report.Running = $service[0].State -eq 'Running'
    if ($req.readerSid) {
        # 同时允许单项服务 SID，避免给予所有同账号服务读取权限。
        $accounts = @('NT SERVICE\' + $req.service)
        $start = [string]$service[0].StartName
        if ($start -and $start -ne 'LocalSystem') { $accounts += $start }
        foreach ($name in $accounts) {
            try {
                $user = [Security.Principal.NTAccount]::new($name)
                if ($user.Translate([Security.Principal.SecurityIdentifier]).Value -eq $req.readerSid) {
                    $report.Identity = $true
                }
            } catch [Security.Principal.IdentityNotMappedException] { continue }
        }
    }
}
if ($req.directory) {
    $acl = Get-Acl -LiteralPath $req.directory
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $report.Restricted = $owner -in @($system,$administrators)
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        $sid = $ace.IdentityReference.Value
        if ($sid -in @($system,$administrators)) { continue }
        if ($sid -ne $req.readerSid -or $ace.AccessControlType -ne 'Allow') {
            $report.Restricted = $false
            continue
        }
        $rights = [int]$ace.FileSystemRights
        $allowed = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [int][Security.AccessControl.FileSystemRights]::Synchronize
        if (($rights -band (-bnot $allowed)) -ne 0) { $report.Restricted = $false }
        $files = [Security.AccessControl.InheritanceFlags]::ObjectInherit
        if (($rights -band 1) -and ($ace.InheritanceFlags -band $files)) { $report.Reader = $true }
    }
}
[Console]::Write((ConvertTo-Json -InputObject $report -Compress))
