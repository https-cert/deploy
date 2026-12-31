# Run the fixed script with Windows PowerShell. Input is JSON on stdin, never executable text.
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
# 与 Go 的 IDNA 比较保持一致，注册时仍保留原始 BindingInformation。
function ConvertTo-AnsslHost([string]$name) {
    if (!$name -or $name.Contains('*') -or $name.Contains('..')) { return '' }
    if ($name.Contains(':')) { return [Net.IPAddress]::Parse($name).ToString().ToLowerInvariant() }
    return ([Globalization.IdnMapping]::new().GetAscii($name)).TrimEnd('.').ToLowerInvariant()
}
$assembly = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
if ($req.action -eq 'probe') {
    # 仅验证当前身份可运行 PowerShell，不加载 IIS 或写入配置。
    [Console]::Write('true')
    exit 0
}
Add-Type -Path $assembly
$manager = [Microsoft.Web.Administration.ServerManager]::new()
try {
    $rows = @()
    if ($req.action -eq 'ftp') {
        # 包括站点默认值，即使站点暂时停用也不能清理其配置引用的副本。
        $sites = $manager.GetApplicationHostConfiguration().GetSection('system.applicationHost/sites')
        $entries = @($sites.GetChildElement('siteDefaults'))
        foreach ($entry in $sites.GetCollection()) { $entries += $entry }
        foreach ($entry in $entries) {
            $ssl = $entry.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('ssl')
            $value = $ssl.GetAttributeValue('serverCertHash')
            if ($value -is [byte[]]) { $thumbprint = [BitConverter]::ToString($value).Replace('-', '') }
            else { $thumbprint = ([string]$value) -replace '\s', '' }
            if (!$thumbprint) { continue }
            if ($thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'invalid ftp certificate' }
            $name = [string]$ssl.GetAttributeValue('serverCertStoreName')
            if (!$name) { $name = 'My' }
            $rows += [ordered]@{Store=$name; Hash=$thumbprint}
        }
        [Console]::Write((ConvertTo-Json -InputObject $rows -Compress))
        exit 0
    }
    if ($req.action -eq 'http') {
        # 评估 HTTP 跳转前，要求目标站点和源端口都能从现有配置中确认。
        $selected = @($manager.Sites | Where-Object { $_.Id -eq $req.siteId })
        if ($selected.Count -ne 1) { throw 'Missing site' }
        $site = $selected[0]
        foreach ($binding in $site.Bindings) {
            if ($binding.Protocol -ne 'http') { continue }
            $rows += @{SiteID=[long]$site.Id; Host=$binding.Host; IP=$binding.EndPoint.Address.ToString(); Port=$binding.EndPoint.Port}
        }
        $result = @{Started=([string]$site.State -eq 'Started'); HTTP=$rows}
        [Console]::Write((ConvertTo-Json -InputObject $result -Depth 4 -Compress))
        exit 0
    }
    $target = $null
    foreach ($site in $manager.Sites) {
        $siteState = 'Unknown'
        try { $siteState = [string]$site.State } catch { $siteState = 'Unknown' }
        foreach ($binding in $site.Bindings) {
            if ($binding.Protocol -ne 'https') { continue }
            # HTTP.sys 注册丢失时库名可能也为空。保留这个信息给同一次提交的受限恢复。
            $storeName = ''
            $hash = ''
            $boundHash = ''
            $expires = ''
            $keyState = 'empty'
            $flags = [int]$binding.SslFlags
            if (($flags -band 2) -eq 0) {
                if ($binding.CertificateStoreName) { $storeName = $binding.CertificateStoreName }
                if ($binding.CertificateHash) {
                    if (!$storeName) { $storeName = 'My' }
                    $hash = [BitConverter]::ToString($binding.CertificateHash).Replace('-', '')
                    $boundHash = $hash
                    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$storeName\$hash" -ErrorAction SilentlyContinue
                    if ($cert -and $cert.HasPrivateKey) {
                        $keyState = 'ready'
                        $expires = $cert.NotAfter.ToString('yyyy-MM-dd')
                    } else {
                        if ($cert) { $keyState = 'no-key' } else { $keyState = 'missing' }
                        $hash = ''
                    }
                }
            }
            $row = [ordered]@{SiteID=[long]$site.Id; Site=$site.Name; Info=$binding.BindingInformation;
                Host=$binding.Host; IP=$binding.EndPoint.Address.ToString(); Port=$binding.EndPoint.Port;
                Flags=$flags; Store=$storeName; Hash=$hash; BoundHash=$boundHash; Expires=$expires; State=$siteState; KeyState=$keyState}
            $rows += $row
            if ($req.action -eq 'switch' -and $site.Id -eq $req.binding.SiteID -and $row.Info -ceq $req.binding.Info) {
                if ($target -or $siteState -ne 'Started' -or $boundHash -ne $req.binding.Hash -or $hash -ne $req.binding.Hash -or $flags -ne $req.binding.Flags -or ($flags -band 2)) { throw 'stale binding' }
                if (!$hash -and ($keyState -ne 'empty' -or $req.binding.KeyState -ne 'empty' -or $row.Site -cne $req.binding.Site)) { throw 'unconfirmed empty binding' }
                if ($req.binding.Store -notin @('My','WebHosting') -or ($storeName -and $storeName -ne $req.binding.Store)) { throw 'changed certificate store' }
                if ($row.IP -ne $req.binding.IP -or $row.Port -ne $req.binding.Port -or (ConvertTo-AnsslHost $row.Host) -ne $req.binding.Host) { throw 'changed listener' }
                $target = $binding
            }
        }
    }
    if ($req.action -eq 'list') { [Console]::Write((ConvertTo-Json -InputObject $rows -Compress)); exit 0 }
    if (!$target -or $req.hash -notmatch '^[0-9A-F]{40}$') { throw 'missing binding' }
    # Recheck shared HTTP.sys slots against the same snapshot that will be committed.
    $old = $req.binding
    foreach ($row in $rows) {
        if ($row.SiteID -eq $old.SiteID -and $row.Info -ceq $old.Info) { continue }
        if ($row.Port -ne $old.Port -or ($row.Flags -band 1) -ne ($old.Flags -band 1)) { continue }
        if ($old.Flags -band 1) {
            if ((ConvertTo-AnsslHost $row.Host) -eq $old.Host) { throw 'shared SNI' }
        } elseif ($row.IP -eq $old.IP -or $row.IP -in @('0.0.0.0','::') -or $old.IP -in @('0.0.0.0','::')) { throw 'shared IP' }
    }
    $newCert = Get-Item -LiteralPath "Cert:\LocalMachine\$($old.Store)\$($req.hash)"
    if (!$newCert.HasPrivateKey) { throw 'no private key' }
    # 仅设置指纹可能提交成功但未恢复 HTTP.sys 注册，按顺序一次提交原绑定的完整证书配置。
    $target.CertificateHash = $newCert.GetCertHash()
    $target.CertificateStoreName = $old.Store
    $target.SslFlags = [Enum]::ToObject([Microsoft.Web.Administration.SslFlags], [int]$old.Flags)
    # 只有明确进入提交的错误才允许当前进程在同一把锁内检查空指纹回滚。
    try { $manager.CommitChanges() } catch {
        [Console]::Write('false')
        exit 0
    }
    [Console]::Write('true')
} finally { $manager.Dispose() }
