# Run the fixed script with Windows PowerShell. Input is JSON on stdin, never executable text.
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($req.action -eq 'hasKey') {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($req.binding.Store, 'LocalMachine')
    try {
        $store.Open('ReadOnly,OpenExistingOnly')
        $found = $store.Certificates.Find('FindByThumbprint', $req.binding.Hash, $false)
        [Console]::Write((($found.Count -gt 0 -and $found[0].HasPrivateKey) | ConvertTo-Json))
    } finally { $store.Close() }
    exit 0
}
$assembly = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
# Machines without IIS can still use the local computer certificate store.
if ($req.action -eq 'list' -and !(Test-Path -LiteralPath $assembly)) { [Console]::Write('[]'); exit 0 }
Add-Type -Path $assembly
$manager = [Microsoft.Web.Administration.ServerManager]::new()
try {
    $rows = @()
    $target = $null
    foreach ($site in $manager.Sites) {
        foreach ($binding in $site.Bindings) {
            if ($binding.Protocol -ne 'https') { continue }
            $storeName = 'My'
            $hash = ''
            $boundHash = ''
            $expires = ''
            $flags = [int]$binding.SslFlags
            if (($flags -band 2) -eq 0) {
                if ($binding.CertificateStoreName) { $storeName = $binding.CertificateStoreName }
                if ($binding.CertificateHash) {
                    $hash = [BitConverter]::ToString($binding.CertificateHash).Replace('-', '')
                    $boundHash = $hash
                    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$storeName\$hash" -ErrorAction SilentlyContinue
                    if ($cert -and $cert.HasPrivateKey) { $expires = $cert.NotAfter.ToString('yyyy-MM-dd') } else { $hash = '' }
                }
            }
            $row = [ordered]@{SiteID=[long]$site.Id; Site=$site.Name; Info=$binding.BindingInformation;
                Host=$binding.Host; IP=$binding.EndPoint.Address.ToString(); Port=$binding.EndPoint.Port;
                Flags=$flags; Store=$storeName; Hash=$hash; BoundHash=$boundHash; Expires=$expires}
            $rows += $row
            if ($req.action -eq 'switch' -and $site.Id -eq $req.binding.SiteID -and $row.Info -ceq $req.binding.Info) {
                if ($target -or $hash -ne $req.binding.Hash -or $storeName -ne $req.binding.Store -or $flags -ne $req.binding.Flags -or ($flags -band 2)) { throw 'stale binding' }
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
            if ($row.Host.TrimEnd('.') -eq $old.Host) { throw 'shared SNI' }
        } elseif ($row.IP -eq $old.IP -or $row.IP -in @('0.0.0.0','::') -or $old.IP -in @('0.0.0.0','::')) { throw 'shared IP' }
    }
    $newCert = Get-Item -LiteralPath "Cert:\LocalMachine\$($old.Store)\$($req.hash)"
    if (!$newCert.HasPrivateKey) { throw 'no private key' }
    $target.CertificateHash = $newCert.GetCertHash()
    $manager.CommitChanges()
} finally { $manager.Dispose() }
