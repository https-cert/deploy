package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestVerifyUpdate 使用临时密钥对分别测试归档内容、发布渠道和签名绑定，完全不读取正式签名密钥。
func TestVerifyUpdate(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := project{Identifier: "cn.example.app", Slug: "anssl-native", Version: "0.1.0"}
	p.Updates.GitHub, p.Updates.TagPrefix, p.Updates.PublicKey = "example/repo", "native-v", pub
	const target = "windows-amd64"
	archive := []byte("sample update archive")
	digest := sha256.Sum256(archive)
	statement := fmt.Appendf(nil, "mygo-update-file-2\napp cn.example.app\nkind archive\ntarget windows-amd64\nversion 0.1.0\nfrom \nsha256 %x\n", digest)
	m := manifest{Version: p.Version, Size: len(archive), URL: "https://github.com/example/repo/releases/download/native-v0.1.0/anssl-native-0.1.0-windows-amd64.tar.gz",
		Signature: ed25519.Sign(priv, digest[:]), Signature2: ed25519.Sign(priv, statement)}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.verify(target, raw, archive); err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(archive)
	altered[0] ^= 1
	if p.verify(target, raw, altered) == nil || p.verify("darwin-arm64", raw, archive) == nil || p.verify(target, raw, archive[1:]) == nil {
		t.Fatal("接受了已修改、错平台或不完整的更新包")
	}
	for field, mutate := range map[string]func(*manifest){
		"version":            func(m *manifest) { m.Version = "0.1.1" },
		"url":                func(m *manifest) { m.URL = "https://example.org/other.tar.gz" },
		"archive signature":  func(m *manifest) { m.Signature = nil },
		"platform signature": func(m *manifest) { m.Signature2 = m.Signature },
	} {
		t.Run(field, func(t *testing.T) {
			bad := m
			mutate(&bad)
			data, err := json.Marshal(bad)
			if err != nil || p.verify(target, data, archive) == nil {
				t.Fatal("接受了无效的更新清单")
			}
		})
	}
	p.Identifier = "cn.example.other"
	if p.verify(target, raw, archive) == nil {
		t.Fatal("接受了另一应用的签名")
	}
}

// TestPortableName 模拟发布时只打包固定路径程序，避免更新后仍然运行旧文件名。
func TestPortableName(t *testing.T) {
	app := []byte("test executable")
	data, err := portable(app)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != 1 || z.File[0].Name != "ANSSL/ANSSL.exe" {
		t.Fatal("便携包目录或文件名错误", err)
	}
	f, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(app, got) {
		t.Fatal("程序内容被更改", err)
	}
}

// TestNoMixedArtifacts 不得向已有本地文件的目录追加发布产物，也不能把缺少安装包的构建当成功。
func TestNoMixedArtifacts(t *testing.T) {
	dir := t.TempDir()
	p := project{}
	if err := os.WriteFile(filepath.Join(dir, "old.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if p.stage(t.TempDir(), dir, false) == nil || p.stage(t.TempDir(), t.TempDir(), true) == nil {
		t.Fatal("混合或缺少发布文件")
	}
}
