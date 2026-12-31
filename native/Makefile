# 模块独立于开发机上层的 go.work，复用本仓库的部署协议。
export GOWORK := off
MAC := darwin/arm64,darwin/amd64
WIN := windows/amd64,windows/arm64
LINUX := linux/amd64,linux/arm64
PLATFORMS := $(MAC),$(WIN),$(LINUX)
MYGO := go tool mygo
OUT ?= build
DIST ?=
SIGNED ?= 0

# MyGo 会在模块根目录短暂生成 Windows 图标资源，避免并行 vet 打开已经移除的 syso。
.NOTPARALLEL:

.PHONY: build build-mac build-windows build-linux test race vet verify package acceptance

# 日常交叉编译无需 NSIS 或 macOS 的磁盘映像工具。
build:
	$(MYGO) build -o "$(OUT)" -platform $(PLATFORMS) -skip-installer -skip-dmg

build-mac:
	$(MYGO) build -o "$(OUT)" -platform $(MAC) -skip-dmg

build-windows:
	$(MYGO) build -o "$(OUT)" -platform $(WIN) -skip-installer

build-linux:
	$(MYGO) build -o "$(OUT)" -platform $(LINUX)

# 测试使用临时文件、回环服务和内存证书库，不依赖真实账号或 IIS。
test:
	go mod tidy -diff
	CGO_ENABLED=0 go test ./...

race:
	go test -race ./...

vet:
	$(MYGO) vet .
	@set -e; for os in darwin linux windows; do \
		for arch in amd64 arm64; do \
			echo "go vet $$os/$$arch"; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go vet ./...; \
		done; \
	done

verify: test race vet build

# 全量发布包需要 macOS 和 makensis。只签署显式请求的版本，私钥不作为命令行参数。
# 在同一个 shell 中核对本次发布目录，防止旧版本的安装包、便携包和更新归档混入。
package: SHELL := /bin/bash
package:
	@set -euo pipefail; \
	signed="$(SIGNED)"; \
	case "$$signed" in \
		0) unset MYGO_UPDATER_PRIVATE_KEY; flags='' ;; \
		1) test -n "$${MYGO_UPDATER_PRIVATE_KEY:-}" || { echo '缺少更新签名密钥' >&2; exit 1; }; flags='-signed' ;; \
		*) echo 'SIGNED 只能为 0 或 1' >&2; exit 1 ;; \
	esac; \
	$(MYGO) build -o "$(OUT)" -platform $(PLATFORMS); \
	unset MYGO_UPDATER_PRIVATE_KEY; \
	dest="$(DIST)"; \
	if test -z "$$dest"; then dest=$$(mktemp -d "$(OUT)/dist.XXXXXXXX"); fi; \
	go run ./cmd/dist -src "$(OUT)" -out "$$dest" $$flags; \
	(cd "$$dest" && shasum -a 256 -c SHA256SUMS); \
	version=$$(go run ./cmd/dist -version); \
	prefix="$$dest/anssl-native-$$version"; \
	for arch in amd64 arm64; do \
		app="$(OUT)/darwin-$$arch/ANSSL.app"; \
		plist="$$app/Contents/Info.plist"; \
		test "$$(plutil -extract CFBundleShortVersionString raw -o - "$$plist")" = "$$version"; \
		test "$$(plutil -extract CFBundleIconFile raw -o - "$$plist")" = 'AppIcon.icns'; \
		test -s "$$app/Contents/Resources/AppIcon.icns"; \
		codesign --verify --strict --deep "$$app"; \
		hdiutil verify -quiet "$$prefix-$$arch.dmg"; \
		win_arch=$$arch; \
		if [[ "$$arch" == amd64 ]]; then win_arch=x64; fi; \
		exe="$(OUT)/windows-$$arch/ANSSL.exe"; \
		unzip -p "$$dest/ANSSL-$$version-windows-$$win_arch.zip" ANSSL/ANSSL.exe | cmp - "$$exe"; \
		tar -xOzf "$$prefix-linux-$$arch.tar.gz" anssl-native | cmp - "$(OUT)/linux-$$arch/anssl-native"; \
		tar -xOzf "$$prefix-linux-$$arch.tar.gz" anssl-native.png | cmp - resources/icon.png; \
		if [[ "$$signed" == 1 ]]; then \
			tar -xOzf "$$prefix-windows-$$arch.tar.gz" ANSSL.exe | cmp - "$$exe"; \
			tar -xOzf "$$prefix-darwin-$$arch.tar.gz" ANSSL.app/Contents/MacOS/ANSSL | cmp - "$$app/Contents/MacOS/ANSSL"; \
		fi; \
		echo "已核对 $$arch 的应用版本、磁盘映像、便携包及归档内容"; \
	done; \
	echo "发布资产已生成于 $$dest"

# 用同一次打包的两套 Windows 文件和专用测试程序组装验收目录，测试程序只随验收包分发。
acceptance: SHELL := /bin/bash
acceptance: DIST := $(if $(DIST),$(DIST),$(OUT)/dist)
acceptance: package
	@set -euo pipefail; \
	unset MYGO_UPDATER_PRIVATE_KEY; \
	version=$$(go run ./cmd/dist -version); \
	dest=$$(mktemp -d "$(OUT)/windows-acceptance.XXXXXXXX"); \
	artifact_digest() { shasum -a 256 -- "$$1" | awk '{print $$1}'; }; \
	for arch in amd64 arm64; do \
		win_arch=$$arch; \
		if [[ "$$arch" == amd64 ]]; then win_arch=x64; fi; \
		cp "$(DIST)/anssl-native-setup-$$version-$$arch.exe" "$(DIST)/ANSSL-$$version-windows-$$win_arch.zip" "$$dest/"; \
		GOOS=windows GOARCH=$$arch CGO_ENABLED=0 go test -c -o "$$dest/ANSSL-test-$$arch.exe" ./internal/platform; \
		GOOS=windows GOARCH=$$arch CGO_ENABLED=0 go test -c -o "$$dest/ANSSL-desktop-test-$$arch.exe" ./internal/desktop; \
		portable=$$(artifact_digest "$$dest/ANSSL-$$version-windows-$$win_arch.zip"); \
		desktop=$$(artifact_digest "$$dest/ANSSL-desktop-test-$$arch.exe"); \
		platform=$$(artifact_digest "$$dest/ANSSL-test-$$arch.exe"); \
		GOOS=windows GOARCH=$$arch CGO_ENABLED=0 go build -trimpath \
			-ldflags "-s -w -X main.version=$$version -X main.portableSHA=$$portable -X main.desktopSHA=$$desktop -X main.platformSHA=$$platform" \
			-o "$$dest/Check-Desktop-$$arch.exe" ./cmd/desktopcheck; \
	done; \
	cp scripts/Invoke-WindowsAcceptance.ps1 WINDOWS_OPERATIONS.md "$$dest/"; \
	(cd "$$dest" && shasum -a 256 -- *.exe *.zip *.ps1 *.md > SHA256SUMS && shasum -a 256 -c SHA256SUMS); \
	echo "Windows 验收目录 $$dest"
