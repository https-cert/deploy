//go:build darwin || linux

package filestore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// sample 生成短时有效的临时网站证书，在文件层独立测试写入和切换。
func sample(t *testing.T, serial int64) *deploy.Bundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: []string{"sample.example.org"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := deploy.ForImport(cert, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Key = key
	return bundle
}

// newStore 每个测试使用空的专属证书目录，不访问当前用户的真实配置或服务。
func newStore(t *testing.T) *Store {
	t.Helper()
	store, err := New(filepath.Join(t.TempDir(), "certificates"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// TestFileLifecycle 从公开副本到补充密钥、切换和清理，逐步核对真实路径及读写限制。
func TestFileLifecycle(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	first, second := sample(t, 1), sample(t, 2)
	public := *first
	public.Key = nil
	if err := s.Add(ctx, &public, false); err != nil {
		t.Fatal(err)
	}
	items := s.Inspect(ctx).Items
	if len(items) != 1 || items[0].HasKey || items[0].ID.Store != deploy.FileStore || items[0].ID.Hash != first.Hash {
		t.Fatal("未按公开叶证书的实际指纹归档")
	}
	if s.Add(ctx, first, false) == nil || s.Publish(ctx, "cert_a", "", &public) == nil {
		t.Fatal("不应覆盖公开证书或发布缺少私钥的副本")
	}
	if err := s.Add(ctx, first, true); err != nil {
		t.Fatal(err)
	}
	if s.Add(ctx, first, true) == nil || s.Remove(ctx, items[0]) == nil {
		t.Fatal("不应重复升级或按过期快照移除")
	}
	dir := filepath.Join(s.Directory(), first.Hash)
	for name, want := range map[string]os.FileMode{"": 0700, chainFile: 0600, stampFile: 0600, keyFile: 0600} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s 权限应为 %o，读取结果 %v", name, want, err)
		}
	}
	const key = "cert_a"
	if err := s.Publish(ctx, key, "", first); err != nil {
		t.Fatal(err)
	}
	live := deploy.LiveName(key)
	path := filepath.Join(s.Directory(), live)
	inv := s.Inspect(ctx)
	if inv.Problem != "" || inv.Links[live] != first.Hash || len(inv.Items) != 1 || !inv.Items[0].Active || !inv.Items[0].HasKey {
		t.Fatal("活动链接或证书清单不匹配", inv.Problem)
	}
	if s.Remove(ctx, inv.Items[0]) == nil || s.Publish(ctx, key, "", second) == nil || s.Unpublish(ctx, key, second.Hash) == nil {
		t.Fatal("活动版本或过期确认未受保护")
	}
	if err := s.Publish(ctx, key, first.Hash, second); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(path, chainFile), filepath.Join(path, keyFile))
	if err != nil || pair.Leaf == nil || !pair.Leaf.Equal(second.Leaf) {
		t.Fatal("稳定目录没有切换到新证书和匹配的密钥", err)
	}
	if current, err := s.Live(key); err != nil || current != second.Hash || len(s.Inspect(ctx).Items) != 2 {
		t.Fatal("切换应保留旧版本", err)
	}
	if err := s.Remove(ctx, inv.Items[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.Unpublish(ctx, key, second.Hash); err != nil {
		t.Fatal(err)
	}
	if current, err := s.Live(key); err != nil || current != "" {
		t.Fatal("部署链接未移除", err)
	}
	last := s.Inspect(ctx)
	if len(last.Items) != 1 || last.Items[0].Active || last.Items[0].ID.Hash != second.Hash {
		t.Fatal("移除链接不应删除证书")
	}
	if err := s.Remove(ctx, last.Items[0]); err != nil || len(s.Inspect(ctx).Items) != 0 {
		t.Fatal("精确清理失败", err)
	}
}

// TestForeignContent 在同一目录被手工修改后，不允许覆盖、传播或删除用户文件。
func TestForeignContent(t *testing.T) {
	for _, name := range []string{chainFile, keyFile, stampFile, "extra.conf", "symlink"} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			ctx := t.Context()
			b := sample(t, 7)
			if err := s.Add(ctx, b, false); err != nil {
				t.Fatal(err)
			}
			before := s.Inspect(ctx).Items[0]
			path := filepath.Join(s.Directory(), b.Hash, name)
			if name == "symlink" {
				if err := os.Symlink(t.TempDir(), path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("user file"), 0600); err != nil {
				t.Fatal(err)
			}
			if s.Remove(ctx, before) == nil || s.Publish(ctx, "cert", "", b) == nil {
				t.Fatal("不应操作已被替换的版本")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("用户文件丢失", err)
			}
		})
	}
}

// TestFileConflicts 拒绝错误指纹、密钥对、活动路径冲突以及中途取消的导入。
func TestFileConflicts(t *testing.T) {
	s := newStore(t)
	b := sample(t, 4)
	wrong := *b
	wrong.Key = sample(t, 5).Key
	if s.Add(t.Context(), &wrong, false) == nil {
		t.Fatal("写入了不匹配的私钥")
	}
	wrong.Hash = "../certificates"
	if s.Add(t.Context(), &wrong, false) == nil {
		t.Fatal("接受了无效指纹")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Add(ctx, b, false); !errors.Is(err, context.Canceled) {
		t.Fatal("已取消的导入未停止", err)
	}
	link := filepath.Join(s.Directory(), deploy.LiveName("cert"))
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := s.Publish(t.Context(), "cert", "", b); err == nil {
		t.Fatal("覆盖了非受管链接")
	}
	if inv := s.Inspect(t.Context()); inv.Problem == "" || len(inv.Items) != 0 {
		t.Fatal("未报告异常或取消后残留副本")
	}
	if _, err := New(link); err == nil {
		t.Fatal("不应使用目录链接作为受管目录")
	}
	if err := os.Chmod(s.Directory(), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s.Directory()); err == nil {
		t.Fatal("接受了过宽的目录权限")
	}
}
