# 只编入 Windows 验收程序，要求独立测试机显式启用。
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$fixture = $request.fixture
$name = 'ANSSL-Acceptance'
$protocol = 'https'
$siteID = 0
$bindingInfo = '127.0.0.1:' + [int]$fixture.Port + ':'
if ($fixture.Kind -eq 'ftps') {
    $name = 'ANSSL-Acceptance-FTP'
    $protocol = 'ftp'
} elseif ($fixture.Kind -eq 'iis') {
    $bindingInfo += 'anssl-acceptance.test'
} else { throw 'Invalid fixture type' }
if ($fixture.Port -lt 1024 -or $fixture.Port -gt 65535 -or $fixture.Store -notin @('My','WebHosting')) {
    throw 'Invalid test endpoint'
}
if ($fixture.Hashes.Count -ne 2 -or $fixture.Hashes[0] -notmatch '^[0-9A-F]{40}$') {
    throw 'Invalid test certificates'
}
Add-Type -Path (Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll')
$manager = [Microsoft.Web.Administration.ServerManager]::new()

# 按站点名确认测试 FTP 配置，不能写入全局站点默认值。
function Get-AnsslFixtureFtp {
    $section = $manager.GetApplicationHostConfiguration().GetSection('system.applicationHost/sites')
    $entries = @($section.GetCollection() | Where-Object { $_.GetAttributeValue('name') -ceq $name })
    if ($entries.Count -ne 1) { throw 'Missing FTP fixture' }
    return $entries[0].GetChildElement('ftpServer')
}
try {
    $existing = $manager.Sites[$name]
    if ($request.action -eq 'remove') {
        if ($existing) {
            $path = $existing.Applications['/'].VirtualDirectories['/'].PhysicalPath
            $binding = $existing.Bindings[0]
            # 只移除本次建立且已恢复的独立站点。任何新增绑定、路径或应用均要求人工复核。
            if ($path -cne $fixture.Directory -or $existing.Applications.Count -ne 1 -or
                $existing.Applications['/'].VirtualDirectories.Count -ne 1 -or
                $existing.Bindings.Count -ne 1 -or $binding.Protocol -ne $protocol -or
                $binding.BindingInformation -cne $bindingInfo) { throw 'Test site changed' }
            if ($protocol -eq 'ftp') {
                $ssl = (Get-AnsslFixtureFtp).GetChildElement('security').GetChildElement('ssl')
                if ($ssl.GetAttributeValue('serverCertStoreName') -ne $fixture.Store -or
                    $ssl.GetAttributeValue('serverCertHash') -ne $fixture.Hashes[0]) { throw 'Test FTP changed' }
            } elseif ([int]$binding.SslFlags -ne 1 -or $binding.CertificateStoreName -ne $fixture.Store -or
                [BitConverter]::ToString($binding.CertificateHash).Replace('-', '') -ne $fixture.Hashes[0]) {
                throw 'Test HTTPS changed'
            }
            $manager.Sites.Remove($existing)
            $manager.CommitChanges()
        }
    } else {
        if ($existing) { throw 'Reserved site already exists' }
        foreach ($site in $manager.Sites) {
            foreach ($binding in $site.Bindings) {
                if ($binding.Protocol -in @('http', 'https', 'ftp') -and $binding.EndPoint.Port -eq $fixture.Port) {
                    throw 'Port in use'
                }
            }
        }
        if ($request.action -eq 'create') {
            $old = Get-Item -LiteralPath "Cert:\LocalMachine\$($fixture.Store)\$($fixture.Hashes[0])"
            if (!$old.HasPrivateKey) { throw 'Missing private key' }
            if ($protocol -eq 'ftp') {
                $site = $manager.Sites.Add($name, $protocol, $bindingInfo, $fixture.Directory)
                # 回环控制连接仅进行 AUTH TLS。禁用用户登录，脚本不需要任何 FTP 凭据。
                $security = (Get-AnsslFixtureFtp).GetChildElement('security')
                $auth = $security.GetChildElement('authentication')
                $auth.GetChildElement('anonymousAuthentication').SetAttributeValue('enabled', $false)
                $auth.GetChildElement('basicAuthentication').SetAttributeValue('enabled', $false)
                $ssl = $security.GetChildElement('ssl')
                $ssl.SetAttributeValue('controlChannelPolicy', 'SslRequire')
                $ssl.SetAttributeValue('dataChannelPolicy', 'SslRequire')
                $ssl.SetAttributeValue('serverCertStoreName', $fixture.Store)
                $ssl.SetAttributeValue('serverCertHash', $fixture.Hashes[0])
            } else {
                # 一次登记 SNI、证书库和证书，避免构造缺少指纹的中间绑定。
                $site = $manager.Sites.Add($name, $bindingInfo, $fixture.Directory, $old.GetCertHash(),
                    $fixture.Store, [Microsoft.Web.Administration.SslFlags]::Sni)
            }
            $manager.CommitChanges()
            $siteID = [long]$site.Id
            # 状态与启动操作使用相同的服务。只启动本次创建的回环监听器。
            if ($protocol -eq 'ftp') {
                $ftp = Get-AnsslFixtureFtp
                if ([string]$ftp.GetAttributeValue('state') -in @('Stopped','3')) {
                    [void]$ftp.Methods['Start'].CreateInstance().Execute()
                }
            } elseif ($site.State -eq 'Stopped') { [void]$site.Start() }
            $limit = [DateTime]::UtcNow.AddSeconds(8)
            while ($true) {
                if ($protocol -eq 'ftp') {
                    if ([string]$ftp.GetAttributeValue('state') -in @('Started','1')) { break }
                } elseif ($site.State -eq 'Started') { break }
                if ([DateTime]::UtcNow -gt $limit) { throw 'Test site not started' }
                Start-Sleep -Milliseconds 200
            }
        } elseif ($request.action -ne 'check') {
            throw 'Invalid fixture command'
        }
    }
} finally { $manager.Dispose() }
if ($request.action -eq 'remove') {
    $verify = [Microsoft.Web.Administration.ServerManager]::new()
    try {
        if ($verify.Sites[$name]) { throw 'Site cleanup incomplete' }
    } finally { $verify.Dispose() }
}
[Console]::Write((ConvertTo-Json -InputObject @{OK=$true; ID=$siteID} -Compress))
