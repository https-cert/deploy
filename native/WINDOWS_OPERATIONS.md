# ANSSL Windows 运维与验收

## 手动验证一次 IIS 换证

使用已启动、域名明确的测试站点。准备一张覆盖该主机名的新证书，保留原证书和可用的机器私钥。原绑定应独占对应的 HTTP.sys 证书位置。先在 IIS 管理器记下站点、主机名、监听地址、端口、SNI、证书库和原证书指纹。

1. 以管理员身份打开 ANSSL。在「连接设置」保存 Access Key。在「站点巡检」点击「立即巡检」，记录该绑定当前送达的证书指纹。
2. 进入「云端证书」，找到新证书，点击「部署」并选中对应的 IIS 绑定。点击「本机部署」，核对站点、主机名、IP 和端口、证书库、绑定方式及原指纹。核对新证书的域名、算法、到期日和云端提供的目标链 SHA-256。先取消一次，刷新检查原绑定。
3. 再次打开同一目标并点击「确认部署」。若提示云端版本变化，先刷新证书列表并确认新版本。单次部署只作用于选中的绑定。选择「计算机证书库」时，验收对象是 `LocalMachine\My` 中的证书和私钥。
4. 在「部署记录」确认结果，再到「站点巡检」执行「立即巡检」。对照 IIS 管理器和「本机证书」，核实绑定指纹、实际送达的叶证书指纹与目标机器副本一致，原有端口、SNI、其他 SSL 标志和证书库符合记录。悬停在送达指纹上查看实际证书链。Windows 指纹与完整链 SHA-256 的计算范围不同，完整链还可能包含握手时省略的自签根。
5. 已授权的其他绑定逐个核验。需要测试手动回退时，在「部署记录」选择对应的「回退」，核对旧副本仍有效、可信且覆盖该主机。回退后复查原指纹及本机 HTTPS，继续自动部署前重新授权该绑定。

「已回滚」表示已复核原绑定和实际 HTTPS。「待核验」或「需人工处理」时，保留两份证书，在 IIS 管理器核对现场，再到「连接设置」点击「立即复查」。模拟切换后验证失败或检验 HTTP.sys 试绑，请在隔离机运行下方的 `IIS` 套件。

## 运行方式

解压与系统架构一致的 `ANSSL-…-windows-x64.zip` 或 `ANSSL-…-windows-arm64.zip`。保留 `ANSSL\ANSSL.exe` 原名。安装版也可在程序目录使用以下命令。

在 64 位 PowerShell 中切到 `ANSSL.exe` 所在目录。桌面版是图形程序，通过管道收集 JSON 并等待进程退出。Windows PowerShell 5.1 需要同时设置管道的输入输出编码。`--manage help` 返回当前文件提供的命令清单。

```powershell
[Console]::OutputEncoding = $OutputEncoding = [Text.UTF8Encoding]::new($false)
& .\ANSSL.exe --manage help | ConvertFrom-Json
& .\ANSSL.exe --manage status | ConvertFrom-Json
$inventory = & .\ANSSL.exe --manage inventory | ConvertFrom-Json
$inventory.data.bindings | Format-List
$inventory.data.certificates | Select-Object ID, Name, NotAfter, HasKey
```

每次只运行一个命令。带参数的命令从标准输入读取一个 UTF-8 JSON 对象，最多 128 KiB。输出含 `version`、`code` 和适用的 `data` 或 `error`。原生程序的退出码可从 `$LASTEXITCODE` 取得。

| 退出码 | 处理方式 |
| --- | --- |
| 0 | 操作完成。评估结果仍需核对 `review` 中的环境条件 |
| 2 | 核对命令、参数、指纹和清单是否已过期 |
| 3 | 使用原 Windows 账号的管理员终端重试 |
| 4 | 服务、站点或评估存在待处理项，查看明细 |
| 5 | 操作失败。先检查账号、配置、锁和待核验记录 |
| 6 | 部分完成或记录待补写，按项复查 |
| 7 | 当前系统缺少所需管理能力 |

## 开机服务

`status`、`health`、`inventory`、`audit`、`diagnose`、`export`、`assess` 和 `endpoint-preview` 读取本机状态。完整站点清单、巡检和端点检查需管理员权限。`audit` 的检查范围为本机，桌面和服务可结合云端规则巡检。`diagnose` 和 `export` 另行检查 ANSSL 网络连通性。导出使用新的绝对 ZIP 路径。

```powershell
& .\ANSSL.exe --manage health | ConvertFrom-Json
& .\ANSSL.exe --manage audit | ConvertFrom-Json
& .\ANSSL.exe --manage diagnose | ConvertFrom-Json
@{path = (Join-Path $env:TEMP 'anssl-check.zip')} | ConvertTo-Json -Compress |
    .\ANSSL.exe --manage export | ConvertFrom-Json
```

修改配置前退出同一账号的桌面程序和托盘。以该账号的管理员身份运行。命令会等待正在接单的服务交接，退出后将接单权交还服务。若返回占用或核验中，先等在途任务完成。

1. 已有配置可用 `migrate` 迁移。首次配置通过 `connect` 验证并保存 Access Key。下面的示例以隐藏输入接收密钥，避免写入命令行参数或命令历史。
2. 用 `inventory` 获取明确的目标。`grant` 逐个授权，IIS 使用 `target` 填清单中的 `Ref`，`current` 填同一绑定的 `Hash`。计算机证书库使用 `{"target":"store"}`。`revoke` 仅需 `target`。本机授权后，在云端为该设备关联证书和具体目标。
3. 运行 `service-enable` 开启服务。用 `health` 验证服务、接单方、实际通信和设备开关。等待首轮注册及状态采样后再判定。旧服务端缺少设备开关时，健康检查会报告状态未知。
4. 升级后用 `service-repair` 同步服务副本。停用时使用 `service-disable`，检查服务已移除和原账号配置已回迁。`window` 以 Windows 本机时间限制新的云端部署，例如 `{"window":{"enabled":true,"start":22,"end":6}}`。

```powershell
$access = Read-Host 'Access Key' -AsSecureString
try {
    @{accessKey = [Net.NetworkCredential]::new('', $access).Password} |
        ConvertTo-Json -Compress | .\ANSSL.exe --manage connect | ConvertFrom-Json
} finally { $access.Dispose() }
```

## 证书与恢复

| 命令 | JSON 字段和检查条件 |
| --- | --- |
| `deploy` | `target`、`certKey` 和 IIS 的 `current`。从云端下载一次并验证，授权由 `grant` 单独管理 |
| `deploy-local` | 已有 IIS 的 `target`、`current` 与只含一项的 `items`。回退到历史副本时可传原 `operation`。成功后复核自动部署授权 |
| `batch-check`、`batch-adopt`、`batch-retain`、`batch-remove` | `items` 为 1 至 512 个明确的证书副本。先检查，再对选中的副本执行纳管、保留或移除。核对逐项 `Done` 和原因 |
| `pending` | 无参数。列出当前账号可复查的操作 ID、原指纹、目标指纹和下次核验时间 |
| `review` | `operation` 填待核验操作的 `ID`，检查绑定和实际 TLS |
| `close` | 人工处理完成后传 `operation` 和 `current`。此处 `current` 为待核验操作记录的 `Next` 指纹。结束保护并撤销相关自动授权 |

副本用 `{"store":"My","hash":"40位十六进制指纹"}` 表示，也可使用 `WebHosting`。相同指纹在两个库中是两个副本。先确认清单读取完整。批量移除会逐个重新核对引用、有效期、可回退版本及恢复保护。

```powershell
$selected = Read-Host '已核对的 My 证书指纹'
@{items = @(@{store = 'My'; hash = $selected})} |
    ConvertTo-Json -Depth 4 -Compress | .\ANSSL.exe --manage batch-check | ConvertFrom-Json
```

若出现证书已生效但记录待保存，先检查数据目录权限和磁盘空间，待执行器重试。遇到第三方改动、空指纹或站点消失，先保留新旧证书，核对 IIS、HTTP.sys 和实际握手，再执行复查。机器恢复目录为 `%ProgramFiles%\ANSSLRecovery`。服务配置损坏时，可从原管理员桌面重新检测，必要时备份密文并关闭服务。降级前使用与程序版本匹配的配置备份。

## FTPS、HTTP.sys 和 WinRM

本机管理员通过 `endpoint-preview` 预览。输入 `service` 和 `next`，后者为同库内已安装的证书身份。新旧证书均须有可用机器私钥、有效可信链且覆盖目标名称，原监听器必须能正常送达旧证书。确认实际端口、名称、策略及证书后，将预览中的 `confirmation` 加回原输入并执行 `endpoint-authorize`。授权 15 分钟有效，同一位置的新授权替换旧授权。

| `service.kind` | 必填选择条件 |
| --- | --- |
| `ftps` | `siteId`、`host`、`ip`、`port`。只接受独立站点的单个 FTP 监听器及本地证书设置。990 端口加 `implicit:true`，其他端口通过 `AUTH TLS` 验证 |
| `http-sys` | 非 IIS 注册的 `appId`、`host`、`ip`、`port`。按名称注册时使用 `sni:true` 和 `0.0.0.0`。需系统支持原位更新 |
| `winrm` | 既有 HTTPS 监听器的 `appId`、`host`、`ip`、`port`。需 WSMan 与 HTTP.sys 登记一致，且有可独立进入的管理控制台 |

以下示例只获取 FTPS 预览。先将示例值换为实际已登记的站点、地址和名称。

```powershell
$request = @{
    service = @{kind = 'ftps'; siteId = 10; host = 'files.example.test'; ip = '127.0.0.1'; port = 2121}
    next = @{store = 'My'; hash = (Read-Host '目标证书指纹')}
}
$preview = $request | ConvertTo-Json -Depth 5 -Compress |
    .\ANSSL.exe --manage endpoint-preview | ConvertFrom-Json
$preview.data | Format-List
```

`endpoint-list` 列出当前账号未过期的授权。`endpoint-revoke` 和 `endpoint-apply` 仅接受 `{"authorization":"授权返回的编号"}`。执行前重读现场和策略，写入前消费一次性授权。切换后回读目标并验证实际 TLS，异常时仅在仍能确认归属的情况下尝试恢复。中断后用 `pending` 和 `review` 核验。

## 只读评估

`assess` 返回 `blocked`、`review`、`reload` 和 `recovery`，供逐项核对阻断原因、权限、重载、回退和解绑方案。以下目标的交付范围为可运行的评估。

- `iis-first`、`iis-hostless`、`iis-ip`、`iis-ccs`、`iis-redirect` 需要 `siteId`、`host`、`ip`、`port` 和实际 `sni` 值。前 3 项加 `certificate`，跳转加 `httpPort`。
- `rdp`、`sql`、`exchange`、`kestrel` 需要 `host` 和 `certificate`。RDP 用 `independentConsole` 标明独立控制台，SQL 使用实际 `MSSQLSERVER` 或 `MSSQL$实例` 服务名，Exchange 选择 `MSExchangeTransport` 或 `W3SVC`，Kestrel 用具体的 `service`。
- `nginx`、`apache`、`tomcat`、`pfx`、`pem` 需要本地既有专用 `directory`、`readerSid` 和 `source`。来源可选 `file`、`cloud` 或 `machine`。Apache 与 Tomcat 另传 `service`。机器密钥保留原导出限制。

`renewal-check` 计算 DNS 名单的续签范围、时间、阻断项和通知。示例使用本地测试 CA 目录。可补充 RFC 3339 格式的 `notBefore`、`notAfter` 和 `retryAfter`。实际签发测试使用两台独立的本地 Pebble 测试 CA，生产续签仍由现有云端流程负责。

```powershell
@{names = @('*.example.test'); directory = 'https://localhost:14000/dir'
  challenge = 'dns-01'; owner = 'local'; cloudManaged = $false
  pending = $false; cleanup = $false} |
    ConvertTo-Json -Compress | .\ANSSL.exe --manage renewal-check | ConvertFrom-Json
```

## Windows 桌面自测

在已有客户端的 Windows 电脑上，将验收包解压到独立可写目录。x64 双击 `Check-Desktop-amd64.exe`，ARM64 双击 `Check-Desktop-arm64.exe`。程序使用普通账号，启动时核对构建时写入的三个 SHA-256 摘要。PowerShell 执行策略为 `Restricted` 的电脑也可直接启动此工具。命令行运行时可指定报告名。

```powershell
.\Check-Desktop-amd64.exe -report .\desktop.json
```

此套件验证便携程序的只读管理命令、DPAPI、内存证书库、临时目录配置迁移和账号锁，并只读枚举本机个人库和 WebHosting 库。报告的环境记录包含 Windows 构建号、系统类型、是否已提权、IIS 与 FTP 组件状态和证书数量。桌面测试使用模拟账号和证书，可与已运行的 ANSSL 共存。

工具在报告旁创建同名的 `.views` 目录，保存小窗口、深浅色、缩放和交互场景的测试窗口图像。自动化时可以用 `-save-views=false` 关闭保存。核对报告的 `passed`、逐项结果和退出码。`service.health` 为 4 表示开机服务或通信尚未就绪。重复运行时使用新的文件名，双击入口自动生成文件名。

## Windows 隔离验收

在 GitHub Actions 的 `ANSSL Desktop` 中手动运行预览并勾选 `windows_acceptance`，可用同一批产物在两个托管的 x64 临时环境中验收。先在全新账号上检查便携版与静默安装，再安装 IIS 与 FTP 角色，运行核心、服务、IIS、HTTP.sys 和 FTPS 套件，最后用 `WebHosting` 重跑 IIS。任一套件失败时该机器停止后续步骤，已生成的报告供复核。两套报告分别为 `acceptance-windows-2022` 和 `acceptance-windows-2025`，保留 14 天。验收包 `windows-acceptance` 保留 7 天。

RDP、注销、无人登录重启、跨版本升级、拒绝 UAC 与独立管理通道验证需要可重复进入的专用测试机，操作见本节末尾。

从源码生成验收包时，在装有 NSIS 的 macOS 上用新的构建路径执行 `make -C native acceptance OUT=build/check-001`。命令先核对正式程序与便携包内容，再把两个架构的 Windows 产物、平台与桌面测试程序、说明和脚本放入输出的 `windows-acceptance.…` 目录。

将完整目录放在 Windows 测试机本地。在目录内打开 64 位 PowerShell。`Portable` 可使用普通账号。其余脚本套件需要管理员权限、可还原的专用测试机和 `-Isolated`。安装器使用全新测试账号，IIS 和 FTPS 需要对应的角色服务、管理组件和运行中的服务。先为单机创建快照并关闭同账号桌面窗口。

```powershell
.\Invoke-WindowsAcceptance.ps1 -Suite Portable -ReportPath .\portable.json
.\Invoke-WindowsAcceptance.ps1 -Suite Core -Isolated -ReportPath .\core.json
.\Invoke-WindowsAcceptance.ps1 -Suite Service -Isolated -ReportPath .\scm.json
.\Invoke-WindowsAcceptance.ps1 -Suite Installer -Isolated -ReportPath .\setup.json
.\Invoke-WindowsAcceptance.ps1 -Suite IIS -Isolated -Store My -ReportPath .\iis-my.json
.\Invoke-WindowsAcceptance.ps1 -Suite IIS -Isolated -Store WebHosting -ReportPath .\iis-web.json
.\Invoke-WindowsAcceptance.ps1 -Suite HTTP -Isolated -ReportPath .\http.json
.\Invoke-WindowsAcceptance.ps1 -Suite FTPS -Isolated -ReportPath .\ftps.json
```

各套件可以单独运行。`-Suite All` 顺序执行同一证书库的全部套件。`-ReportPath` 接受新的 JSON 文件名，记录系统构建、架构、套件、校验过的产物、测试名称及切换和清理证据。命令成功、`passed` 为真且所选套件用例完整方可记为通过。归档报告时另记系统版本、IIS 角色版本和运行身份。

| 套件 | 检查内容 |
| --- | --- |
| `Portable` | 解压便携包，核对版本、帮助、服务状态、健康检查及退出码 |
| `Core` | 用户密文、配置迁移、跨进程锁、故障备份、交接、真实机器库读取和临时不可导出 CNG 密钥 |
| `Service` | 随机测试服务的 SYSTEM 接管、待命、异常退出恢复、程序升级、无效候选回滚、卸载回迁 |
| `Installer` | 全新账号静默安装、同版本覆盖、安装内容与便携包一致性和静默卸载 |
| `IIS` | 回环高端口、SNI、试绑、真实 TLS、切换后强制故障、原绑定及握手复核和清理 |
| `HTTP` | 专用 AppID、无监听静态注册的占用检测、有效注册检查、原位切换与回滚 |
| `FTPS` | 独立回环 FTP 站点、显式 TLS 升级、实际送达与回退 |

IIS、HTTP、FTPS 套件临时创建机器密钥、测试叶证书和限定的信任记录。脚本使用匹配架构的专用程序，检查每个文件的 SHA-256。发生冲突或中断时，检查 `%ProgramFiles%\ANSSLRecovery` 中的 `test-fixture.json`、`iis-acceptance.json`、`http-trial.json`，核对测试站点、端口、注册者和指纹。确认原业务配置后再处置本次建立的资源，也可还原隔离机快照。

HTTP.sys 试绑默认关闭。仅在隔离验收时给 `IIS` 套件加 `-EnableTrial`，待当前站点、临时注册、证书、信任记录和密钥清理完成后，才会为本机、当前系统构建、架构、实现版本和选定证书库写入启用标记。启用后，预检失败或标记与系统不匹配会阻止正式切换。`My` 与 `WebHosting` 分别验收。

### 需要另行观测的场景

在 Server 2022、Server 2025 x64 桌面体验上各留一份记录。使用专用测试账号和已授权的独立站点。记录脱敏设备标识、授权数量、待核验数量、测试任务编号和实际 HTTPS 证书摘要。保持独立管理控制台可用。

1. 先记录原站点握手、服务版本和云端连接数。在桌面与服务间交接时发起一笔任务，核对只有一处写入、同一设备只有一个接单方、最终结果一致。
2. 分别断开远程桌面、退出托盘、注销。在另一台授权测试机发起测试任务并检查每个阶段的实际证书。重启后先保持无人登录，延迟联网再恢复，记录设备首次上线和首笔成功任务的时间。随后登录复核服务事件、历史与现场。
3. 测试上一个正式版本升级、拒绝提权、签名更新、升级失败回退、匹配的配置备份恢复。保留一笔待核验操作，在服务移交和停用后复核证书保护、设备标识及授权。
4. 另外覆盖 IPv6、同端口多个 SNI、独立 IP、停站、缺少私钥、双管理员、磁盘写满与 WinRM 专用监听器。人工核对显示缩放、辅助功能及服务身份的代理与时间检查。保留失败现场的脱敏证据。
