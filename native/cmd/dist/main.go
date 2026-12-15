// Command dist 收集 MyGo 桌面安装包，上传前用内置公钥核对每个平台的更新签名。
package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// project 仅读取发布所需的公开配置，私钥由 MyGo 在构建时使用。
type project struct {
	Version    string `json:"version"`    // Version 为用户看到的语义版本。
	Identifier string `json:"identifier"` // Identifier 是签名绑定的应用标识。
	Slug       string `json:"slug"`       // Slug 构成发布资产文件名。
	Updates    struct {
		GitHub    string `json:"github"`    // GitHub 为更新源仓库。
		TagPrefix string `json:"tagPrefix"` // TagPrefix 隔离同仓库的 CLI 版本。
		PublicKey []byte `json:"publicKey"` // PublicKey 为 MyGo 配置的 Ed25519 公钥。
	} `json:"updates"` // Updates 为签名和更新源设置。
}

// manifest 对应 MyGo 全量更新，忽略不参与校验的展示字段。
type manifest struct {
	Version    string `json:"version"`    // Version 必须与打包版本一致。
	URL        string `json:"url"`        // URL 必须引用当前标签的对应平台压缩包。
	Size       int    `json:"size"`       // Size 是完整压缩包字节数。
	Signature  []byte `json:"signature"`  // Signature 签署 SHA-256 摘要。
	Signature2 []byte `json:"signature2"` // Signature2 同时绑定应用、版本、更新类型和平台。
}

// loadProject 在发版脚本、Makefile 和 Actions 之间共用版本来源。
func loadProject() (project, error) {
	var p project
	data, err := os.ReadFile("mygo.json")
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	if !regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(p.Version) ||
		p.Identifier == "" || p.Slug != "anssl-native" || p.Updates.TagPrefix != "native-v" ||
		len(p.Updates.PublicKey) != ed25519.PublicKeySize || p.Updates.GitHub == "" {
		return p, errors.New("请核对 mygo.json 的桌面版本、应用标识和更新源")
	}
	return p, nil
}

// verify 使用当前版本 MyGo 的 update.File.Statement 格式复核签名，避免跨平台误传。
func (p project) verify(target string, raw, archive []byte) error {
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	url := fmt.Sprintf("https://github.com/%s/releases/download/%s%s/%s-%s-%s.tar.gz",
		p.Updates.GitHub, p.Updates.TagPrefix, p.Version, p.Slug, p.Version, target)
	if m.URL != url || m.Version != p.Version || m.Size != len(archive) || m.Size == 0 {
		return fmt.Errorf("%s 更新清单的版本、地址或大小不匹配", target)
	}
	digest := sha256.Sum256(archive)
	statement := fmt.Appendf(nil, "mygo-update-file-2\napp %s\nkind archive\ntarget %s\nversion %s\nfrom \nsha256 %x\n",
		p.Identifier, target, p.Version, digest)
	if len(p.Updates.PublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(p.Updates.PublicKey, digest[:], m.Signature) ||
		!ed25519.Verify(p.Updates.PublicKey, statement, m.Signature2) {
		return fmt.Errorf("%s 更新包签名校验失败", target)
	}
	return nil
}

// portable 将固定名称的可执行文件放入独立目录，保留桌面快捷方式与应用内更新需要的文件名。
func portable(exe []byte) ([]byte, error) {
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	entry, err := w.Create("ANSSL/ANSSL.exe")
	if err != nil {
		return nil, err
	}
	if _, err = entry.Write(exe); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// collect 按固定文件名单独拷贝，旧版本、配置、私钥和调试文件不会进入发布目录。
func (p project) collect(src, dst string, signed bool) error {
	var sums []string
	// copyAsset 同时计算实际将上传的资产摘要，不信任其他构建留下的校验文件。
	copyAsset := func(target, name, output string) ([]byte, error) {
		path := filepath.Join(src, target, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, fmt.Errorf("无效的发布文件 %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		mode := info.Mode().Perm()
		if name == "ANSSL.exe" {
			data, err = portable(data)
			if err != nil {
				return nil, err
			}
			mode = 0644
		}
		sums = append(sums, fmt.Sprintf("%x  %s\n", sha256.Sum256(data), output))
		return data, os.WriteFile(filepath.Join(dst, output), data, mode)
	}
	prefix := p.Slug + "-" + p.Version
	for _, arch := range []string{"amd64", "arm64"} {
		rpm := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
		win := map[string]string{"amd64": "x64", "arm64": "arm64"}[arch]
		for _, osName := range []string{"darwin", "windows", "linux"} {
			target := osName + "-" + arch
			var assets []string
			switch osName {
			case "darwin":
				assets = []string{prefix + "-" + arch + ".dmg"}
			case "windows":
				assets = []string{p.Slug + "-setup-" + p.Version + "-" + arch + ".exe"}
				if _, err := copyAsset(target, "ANSSL.exe", "ANSSL-"+p.Version+"-windows-"+win+".zip"); err != nil {
					return err
				}
				if arch == "amd64" {
					assets = append(assets, "install.ps1")
				}
			case "linux":
				assets = []string{p.Slug + "_" + p.Version + "_" + arch + ".deb", prefix + "-1." + rpm + ".rpm"}
				if arch == "amd64" {
					assets = append(assets, "install.sh")
				}
			}
			for _, name := range assets {
				if _, err := copyAsset(target, name, name); err != nil {
					return err
				}
			}
			if signed || osName == "linux" {
				name := prefix + "-" + target + ".tar.gz"
				archive, err := copyAsset(target, name, name)
				if err != nil {
					return err
				}
				if signed {
					name = "update-" + target + ".json"
					raw, err := copyAsset(target, name, name)
					if err != nil {
						return err
					}
					if err = p.verify(target, raw, archive); err != nil {
						return err
					}
				}
			}
		}
	}
	slices.Sort(sums)
	return os.WriteFile(filepath.Join(dst, "SHA256SUMS"), []byte(strings.Join(sums, "")), 0644)
}

// stage 必须使用空目录，避免上次打包的签名清单混入普通预览构建。
func (p project) stage(src, dst string, signed bool) error {
	if err := os.MkdirAll(dst, 0755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dst)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("发布目录 %s 已有文件，请换用空目录", dst)
	}
	return p.collect(src, dst, signed)
}

// main 预览只读版本，正式构建额外核对 GitHub 标签与目标仓库。
func main() {
	version := flag.Bool("version", false, "输出桌面版版本号")
	signed := flag.Bool("signed", false, "要求六份签名更新清单")
	src := flag.String("src", "build", "MyGo 构建输出")
	dst := flag.String("out", "build/dist", "本次发布资产目录")
	flag.Parse()
	p, err := loadProject()
	if err != nil {
		log.Fatal(err)
	}
	if *version {
		fmt.Println(p.Version)
		return
	}
	if *signed && os.Getenv("GITHUB_ACTIONS") == "true" &&
		(os.Getenv("GITHUB_REF_NAME") != p.Updates.TagPrefix+p.Version || os.Getenv("GITHUB_REPOSITORY") != p.Updates.GitHub) {
		log.Fatal("发布标签或仓库与 mygo.json 不一致")
	}
	if err := p.stage(*src, *dst, *signed); err != nil {
		log.Fatal(err)
	}
}
