# 限制为已有的单一 IIS FTPS 站点或已启用的本机 WinRM HTTPS 监听器。
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
$s = $req.service
$write = $req.action -eq 'switch'
if (!$write -and $req.action -ne 'read') { throw 'Invalid action' }
if ($write -and ($req.next -notmatch '^[0-9A-F]{40}$' -or $req.current -notmatch '^[0-9A-F]{40}$')) {
    throw 'Invalid certificate'
}

# JSON 字段只从本机配置读取。紧邻提交时对比证书、策略和站点快照。
function Assert-AnsslChange([string]$hash, [string]$store, [string]$policy, [string]$info) {
    if ($hash -notmatch '^[0-9A-F]{40}$' -or $store -notin @('My', 'WebHosting')) { throw 'Missing existing certificate' }
    if (!$write) { return }
    if ($hash -ne $req.current -or $store -ne $req.store -or $policy -cne $req.policy -or $info -cne $req.info) {
        throw 'Listener changed'
    }
    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$store\$($req.next)"
    if (!$cert.HasPrivateKey) { throw 'No machine key' }
}

if ($s.kind -eq 'ftps') {
    Add-Type -Path (Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll')
    $manager = [Microsoft.Web.Administration.ServerManager]::new()
    try {
        $target = $null
        foreach ($site in $manager.Sites) {
            $ftp = @($site.Bindings | Where-Object { $_.Protocol -eq 'ftp' })
            foreach ($binding in $ftp) {
                if ($binding.EndPoint.Port -ne $s.port) { continue }
                # 证书设置属于整个站点。多监听器、共享端口或 FTP 虚拟主机均不允许一次性修改。
                if ($target -or $ftp.Count -ne 1 -or $site.Id -ne $s.siteId -or $binding.Host -or
                    $binding.EndPoint.Address.ToString() -ne $s.ip) {
                    throw 'Ambiguous FTP site'
                }
                $target = $site
                $info = [string]$binding.BindingInformation
            }
        }
        if (!$target -or (($s.port -eq 990) -ne [bool]$s.implicit)) { throw 'Incorrect FTP mode' }
        $sites = $manager.GetApplicationHostConfiguration().GetSection('system.applicationHost/sites')
        $entries = @($sites.GetCollection() | Where-Object { $_.GetAttributeValue('id') -eq $s.siteId })
        if ($entries.Count -ne 1) { throw 'Missing FTP site' }
        # 同一站点的 FTP 和 Web 可独立启停，必须读取 FTP 自己的动态 state 属性。
        $server = $entries[0].GetChildElement('ftpServer')
        if ([string]$server.GetAttributeValue('state') -notin @('Started','1')) { throw 'FTP listener inactive' }
        $ssl = $server.GetChildElement('security').GetChildElement('ssl')
        $setting = $ssl.GetAttribute('serverCertHash')
        if (!$ssl.IsLocallyStored -or $setting.IsInheritedFromDefaultValue) { throw 'FTP certificate inherited' }
        $value = $setting.Value
        if ($value -is [byte[]]) { $hash = [BitConverter]::ToString($value).Replace('-', '') }
        else { $hash = ([string]$value) -replace '\s', '' }
        $store = [string]$ssl.GetAttributeValue('serverCertStoreName')
        if (!$store) { $store = 'My' }
        $policy = [string]$target.Name + '/' + $ssl.GetAttributeValue('controlChannelPolicy') + '/' + $ssl.GetAttributeValue('dataChannelPolicy') + '/' + $ssl.GetAttributeValue('ssl128')
        Assert-AnsslChange $hash $store $policy $info
        if ($write) {
            $next = $req.next
            if ($value -is [byte[]]) {
                $next = (Get-Item -LiteralPath "Cert:\LocalMachine\$store\$($req.next)").GetCertHash()
            }
            $ssl.SetAttributeValue('serverCertHash', $next)
            $manager.CommitChanges()
            $hash = $req.next
        }
        $result = @{Site=$target.Name; Info=$info; Hash=$hash; Store=$store; Policy=$policy}
    } finally { $manager.Dispose() }
} elseif ($s.kind -in @('winrm','http-sys')) {
    # 只读取本机 WSMan 提供程序，拒绝同端口的第二个监听器。禁止修改来源为组策略的配置。
    $selected = $null
    foreach ($listener in (Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener')) {
        if ('Transport=HTTPS' -notin $listener.Keys) { continue }
        $attributes = @{}
        foreach ($item in (Get-ChildItem -LiteralPath $listener.PSPath)) { $attributes[$item.Name] = $item }
        if ([int]$attributes.Port.Value -ne $s.port) { continue }
        if ($s.kind -ne 'winrm' -or $selected -or $attributes.Enabled.Value -ne 'true' -or
            $attributes.Hostname.Value -ne $s.host -or $attributes.CertificateThumbprint.SourceOfValue -eq 'GPO') {
            throw 'WinRM owner or policy mismatch'
        }
        $address = @($listener.Keys | Where-Object { $_ -like 'Address=*' })
        if ($address.Count -ne 1 -or
            ($address[0] -ne ('Address=IP:' + $s.ip) -and !($address[0] -eq 'Address=*' -and $s.ip -in @('0.0.0.0','::')))) {
            throw 'WinRM address mismatch'
        }
        $selected = $attributes.CertificateThumbprint
        $info = [string]$address[0] + '/' + $s.port + '/' + $s.host
        $policy = [string]$attributes.URLPrefix.Value + '/' + $selected.SourceOfValue
    }
    if ($s.kind -eq 'http-sys') {
        if ($write) { throw 'Incorrect HTTP.sys operation' }
        $result = @{Site='HTTP.sys'}
    } else {
        if (!$selected) { throw 'No matching WinRM HTTPS listener' }
        $hash = ([string]$selected.Value) -replace '\s', ''
        Assert-AnsslChange $hash 'My' $policy $info
        if ($write) {
            Set-Item -LiteralPath $selected.PSPath -Value $req.next -Force
            $hash = $req.next
        }
        $result = @{Site='WinRM HTTPS'; Info=$info; Hash=$hash; Store='My'; Policy=$policy}
    }
} else { throw 'Unsupported listener' }
[Console]::Write((ConvertTo-Json -InputObject $result -Compress))
