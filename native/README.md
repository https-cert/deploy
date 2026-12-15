# ANSSL 桌面版

在 Windows、macOS 和 Linux 上管理、转换和部署网站证书。本地导入和 PEM、DER、PFX 转换无需登录。自动部署由桌面进程执行，退出程序或注销后停止。

## 安装

在 [GitHub Releases](https://github.com/https-cert/deploy/releases) 选择 `native-v` 开头的版本，支持 x64（amd64）和 ARM64。

| 系统 | 安装方式 | 部署目标 |
| --- | --- | --- |
| Windows 10 / 11 | 运行安装程序，或解压 ZIP 后保留 `ANSSL.exe` 原名 | 计算机证书库、已有的 IIS HTTPS 绑定 |
| macOS 13 及以上 | 打开 DMG，将 `ANSSL.app` 拖入应用程序目录 | 当前用户的 PEM 目录 |
| Linux 桌面（GTK 4.14+） | 安装 DEB、RPM，或解压后运行 `./anssl-native` | 当前用户的 PEM 目录 |

## 部署证书

1. 在「连接设置」验证并保存 [ANSSL 开放平台](https://anssl.cn/open-platform) 的 Access Key。
2. 在「云端证书」选择「部署」，核对域名和目标，点击「本机部署」执行一次。
3. 需要自动更新证书时，Windows 先做「本机授权」再「关联规则」。macOS 和 Linux 选择「部署并开启自动更新」，程序每 15 分钟检查一次。

Windows 写入证书库或修改 IIS 绑定需要管理员权限。仅导入证书不会改变 IIS 绑定，解除关联也会保留本机证书。

macOS 和 Linux 将证书链与未加密私钥保存在用户专属目录。请让服务读取界面显示的 `fullchain.pem` 和 `private.key` 路径，并自行配置服务重载。Linux 若无系统密钥服务，账号和规则仅在当前会话有效。

## 开发与发布

从仓库根目录使用 Go 1.27.5，保留父模块及 `pb/deployPB`。

```sh
make -C native test     # 单元测试
make -C native verify   # 测试、竞态检查、静态检查和三端双架构构建
make -C native package  # 完整打包，需要 macOS 和 NSIS
```

更新[版本号](mygo.json)和[更新记录](CHANGELOG.md)后，推送匹配的标签（如 `native-v0.1.0`）。[GitHub Actions](../.github/workflows/native.yml) 会生成发布草稿，手动触发只生成预览包。发布时保留 `--latest=false`，避免影响 CLI 更新。

首次发布前，将与 `updates.publicKey` 配对的 `mygo-update.key` 文件原文保存为 Actions Secret `MYGO_UPDATER_PRIVATE_KEY`，并离线备份。工作流已配置[应用更新签名](https://mygo.run/zh/docs/updates)。[Windows 代码签名](https://mygo.run/zh/docs/distribution)需另配证书和签名工具。
