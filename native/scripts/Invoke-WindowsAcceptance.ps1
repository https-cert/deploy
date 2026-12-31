#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Portable', 'Core', 'Service', 'IIS', 'HTTP', 'FTPS', 'Installer', 'All')]
    [string] $Suite = 'Portable',
    [ValidateSet('My', 'WebHosting')]
    [string] $Store = 'My',
    [switch] $Isolated,
    [switch] $EnableTrial,
    [string] $ReportPath,
    [string] $Bundle = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw '此验收套件仅在 Windows 运行。' }
if (![Environment]::Is64BitProcess) { throw '请使用 64 位 PowerShell。' }
if ($EnableTrial -and $Suite -notin @('IIS', 'All')) { throw '启用试绑必须同时验证专用 IIS 站点。' }
if ($Suite -ne 'Portable') {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '需要管理员权限。' }
    if (!$Isolated) { throw '请仅在可还原的专用测试机上使用 -Isolated。' }
}
$Bundle = (Resolve-Path -LiteralPath $Bundle).ProviderPath
$arch = $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant()
if ($arch -notin @('amd64','arm64')) { throw '当前架构没有对应验收程序。' }
$zipArch = if ($arch -eq 'amd64') { 'x64' } else { 'arm64' }
$hashes = @{}
foreach ($line in (Get-Content -LiteralPath (Join-Path $Bundle 'SHA256SUMS') -Encoding UTF8)) {
    if ($line -notmatch '^([a-fA-F0-9]{64}) [ *]([a-zA-Z0-9_.-]+)$' -or $hashes.ContainsKey($Matches[2])) { throw '校验清单格式异常。' }
    $hashes[$Matches[2]] = $Matches[1]
}

# 按阶段保留核验进度。只收集测试程序的公开现场记录，排除标准错误及本机路径。
$report = [ordered]@{
    os = [Environment]::OSVersion.Version.ToString()
    architecture = $arch
    powershell = $PSVersionTable.PSVersion.ToString()
    suite = $Suite
    store = $Store
    enableTrial = [bool]$EnableTrial
    started = [DateTime]::UtcNow.ToString('o')
    finished = $null
    passed = $false
    artifacts = [ordered]@{}
    checks = [Collections.Generic.List[object]]::new()
}

# 每次仅登记已实际运行的用例，发生中断时没有通过记录的用例需要重新验收。
function Add-AnsslCheck([string]$name, [string[]]$evidence = @()) {
    $report.checks.Add([ordered]@{ name = $name; at = [DateTime]::UtcNow.ToString('o'); evidence = @($evidence) })
}

# 只执行发行目录下、名称完全匹配且通过摘要复核的本次产物。
function Get-AnsslArtifact([string]$pattern) {
    $names = @($hashes.Keys | Where-Object { $_ -cmatch $pattern })
    if ($names.Count -ne 1) { throw "验收产物数量不符 $pattern" }
    $path = Join-Path $Bundle $names[0]
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hashes[$names[0]]) { throw "文件摘要不符 $path" }
    $report.artifacts[$names[0]] = $hashes[$names[0]]
    return $path
}

# 双管道异步读取，发生超时或脚本中断时保留现场记录。仅给子进程提供显式验收开关。
function Invoke-AnsslProgram([string]$file, [string]$arguments, [hashtable]$flags, [int[]]$accepted = @(0), [switch]$Management) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $file
    $start.Arguments = $arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    foreach ($key in @($start.EnvironmentVariables.Keys)) {
        if ($key -like 'ANSSL_TEST_*' -or $key -eq 'ANSSL_PREVIEW_DIR') { $start.EnvironmentVariables.Remove($key) }
    }
    foreach ($key in $flags.Keys) { $start.EnvironmentVariables[$key] = $flags[$key] }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $failure = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(360000)) { throw "程序超时，请检查验收进程 $($process.Id) 和恢复目录" }
        $text = $output.GetAwaiter().GetResult()
        $stderr = $failure.GetAwaiter().GetResult()
        if ($process.ExitCode -notin $accepted) { throw "验收失败 $arguments $text $stderr" }
        if ($Management) {
            # health 允许以 4 报告服务未就绪。运维脚本必须能依赖真实进程退出码。
            $reply = $text | ConvertFrom-Json
            if ($reply.code -ne $process.ExitCode) { throw "管理命令退出码与响应不一致 $arguments" }
            return $reply
        }
        return $text
    } finally { $process.Dispose() }
}

# 每项用例单独检查 PASS，防止当前编译目标缺少用例或跳过测试时出现假通过。
function Invoke-AnsslTest([string]$name, [hashtable]$flags = @{}) {
    $arguments = '-test.v -test.count=1 -test.timeout=5m -test.run=^' + $name + '$'
    $output = Invoke-AnsslProgram $script:tests $arguments $flags
    Write-Host $output.Trim()
    if ($output -notmatch ("(?m)^--- PASS: " + $name + " ") -or $output -match '(?m)^[ \t]*--- (FAIL|SKIP):') {
        throw "用例未完整通过 $name"
    }
    $evidence = @()
    foreach ($line in ($output -split '\r?\n')) {
        if ($line -match '^\s*desktop_windows_test\.go:\d+: (Windows \d+\.\d+\.\d+ type=\d+ elevated=(?:true|false) iis=(?:true|false) management=(?:true|false) ftp=(?:true|false) certificates=\d+)$') {
            $evidence += $Matches[1]
        }
        if ($line -match '^\s*(?:iis_acceptance|fixture|endpoint|lifecycle)_windows_test\.go:\d+: (试绑前，.*|试绑及清理通过，.*|专用测试站点 .*|(?:http-sys|ftps) 127\.0\.0\.1:.*|已核对专用站点.*|已核实专用 HTTP\.sys.*|已在本机 .*启用试绑|SCM .*)$') {
            $evidence += $Matches[1]
        }
    }
    Add-AnsslCheck $name $evidence
}

# 验证便携版和安装版均可在无窗口环境读取状态，检查进程实际退出码与响应。
function Test-AnsslProgram([string]$exe) {
    $available = Invoke-AnsslProgram $exe '--manage help' @{} -Management
    if ('health' -notin $available.data) { throw '管理入口不可用。' }
    $state = Invoke-AnsslProgram $exe '--manage status' @{} -Management
    if ($state.version -ne $available.version -or $state.data.enabled -isnot [bool] -or $state.data.running -isnot [bool]) {
        throw '无法读取服务状态。'
    }
    $health = Invoke-AnsslProgram $exe '--manage health' @{} @(0,4) -Management
    if ($health.version -ne $state.version) { throw '健康检查未返回预期版本。' }
    Write-Host "版本 $($state.version) 服务登记 $($state.data.enabled) 健康检查 $($health.code)"
    return @{ version = $state.version; data = $state.data; healthCode = $health.code }
}

# 在全新账号的独立目录验证静默安装、覆盖安装和卸载，不覆盖已有安装或用户配置。
function Test-AnsslInstaller([string]$portable) {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\cn.anssl.desktop'
    $shortcuts = @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('DesktopDirectory'))
    foreach ($folder in $shortcuts) {
        if (@(Get-ChildItem -LiteralPath $folder -Filter 'ANSSL*.lnk').Count) { throw '检测到现有快捷方式，请使用全新测试账号。' }
    }
    if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'ANSSL Desktop')) -or
        (Get-Process -Name 'ANSSL' -ErrorAction SilentlyContinue)) { throw '请在全新测试账号上验证安装器。' }
    $installer = Get-AnsslArtifact ('^anssl-native-setup-[a-z0-9.+-]+-' + $arch + '\.exe$')
    $expected = (Get-FileHash -LiteralPath $portable -Algorithm SHA256).Hash
    $destination = Join-Path $env:LOCALAPPDATA ('Programs\ANSSL-fixture-' + [guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $destination) { throw '测试安装目录已存在。' }
    $exe = Join-Path $destination 'ANSSL.exe'
    $uninstall = Join-Path $destination 'Uninstall.exe'
    $installed = $false
    try {
        foreach ($pass in @('首次安装','覆盖安装')) {
            $process = Start-Process -FilePath $installer -ArgumentList "/S /D=$destination" -Wait -PassThru
            if ($process.ExitCode -ne 0 -or (Get-ItemProperty -LiteralPath $key).InstallLocation -ne $destination) {
                throw "$pass 失败，请检查独立目录 $destination"
            }
            if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $expected) { throw '安装版与便携版内容不一致。' }
            $installed = $true
            $state = Test-AnsslProgram $exe
            if ($state.data.enabled) { throw '新安装账号出现未知服务。' }
            Add-AnsslCheck $pass @($state.version)
            Write-Host "$pass 通过"
        }
    } finally {
        if ($installed -and (Get-ItemProperty -LiteralPath $key).InstallLocation -eq $destination) {
            $process = Start-Process -FilePath $uninstall -ArgumentList '/S' -Wait -PassThru
            $limit = [DateTime]::UtcNow.AddSeconds(30)
            while ((Test-Path -LiteralPath $key) -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 250 }
            if ($process.ExitCode -ne 0 -or (Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath $exe)) {
                throw "卸载未完成，请核对 $destination"
            }
            Add-AnsslCheck '静默卸载'
            Write-Host '静默卸载通过'
        }
    }
}

$stream = $null
if ($ReportPath) {
    $reportFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
    if ([IO.Path]::GetExtension($reportFile) -ne '.json') { throw '验收报告需要新的 JSON 文件。' }
    $stream = [IO.File]::Open($reportFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
}
try {
    Write-Host "Windows $([Environment]::OSVersion.Version) $arch 验收 $Suite"
    $tests = Get-AnsslArtifact ('^ANSSL-test-' + $arch + '\.exe$')
    if ($Suite -in @('Portable','Installer','All')) {
        $zip = Get-AnsslArtifact ('^ANSSL-[a-z0-9.+-]+-windows-' + $zipArch + '\.zip$')
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('anssl-verify-' + [guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $dir)
        try {
            Expand-Archive -LiteralPath $zip -DestinationPath $dir
            $portable = Join-Path $dir 'ANSSL\ANSSL.exe'
            $state = Test-AnsslProgram $portable
            Add-AnsslCheck 'Portable' @($state.version, "enabled=$($state.data.enabled)", "running=$($state.data.running)", "health=$($state.healthCode)")
            if ($Suite -in @('Installer','All')) {
                if ($state.data.enabled) { throw '已有服务，不适合首次安装测试。' }
                Test-AnsslInstaller $portable
            }
        } finally { Remove-Item -LiteralPath $dir -Recurse -Force }
    }
    if ($Suite -in @('Core','All')) {
        foreach ($name in @('TestUserDataProtection','TestMemoryStore','TestAccountLease','TestConfigMigration',
            'TestUpgradeFrom020','TestUpgradeFrom031','TestConfigRejectDamage','TestMachineJournalLease',
            'TestServiceStandby','TestServiceImageChange','TestServiceBackupArchive','TestBackupCorruptConfiguration','TestServiceHandoff')) {
            Invoke-AnsslTest $name
        }
        Invoke-AnsslTest 'TestLocalStores' @{ANSSL_TEST_STORES='1'}
        Invoke-AnsslTest 'TestWindowsReferences' @{ANSSL_TEST_REFERENCES='1'}
        Invoke-AnsslTest 'TestIsolatedCSR' @{ANSSL_TEST_CSR='1'}
    }
    if ($Suite -in @('Service','All')) {
        Invoke-AnsslTest 'TestIsolatedServiceLifecycle' @{ANSSL_TEST_SCM='1'}
    }
    if ($Suite -in @('IIS','All')) {
        $flags = @{ANSSL_TEST_PROVISION_IIS='1'; ANSSL_TEST_STORE=$Store}
        if ($EnableTrial) { $flags.ANSSL_TEST_ENABLE_TRIAL = '1' }
        Invoke-AnsslTest 'TestProvisionedIIS' $flags
    }
    if ($Suite -in @('HTTP','All')) {
        Invoke-AnsslTest 'TestProvisionedHTTP' @{ANSSL_TEST_PROVISION_HTTP='1'; ANSSL_TEST_STORE=$Store}
    }
    if ($Suite -in @('FTPS','All')) {
        Invoke-AnsslTest 'TestProvisionedFTPS' @{ANSSL_TEST_PROVISION_FTPS='1'; ANSSL_TEST_STORE=$Store}
    }
    $report.passed = $true
} finally {
    if ($stream) {
        try {
            $report.finished = [DateTime]::UtcNow.ToString('o')
            $raw = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $report -Depth 6))
            $stream.Write($raw, 0, $raw.Length)
        } finally { $stream.Dispose() }
    }
}
Write-Host "验收通过 $Suite"
