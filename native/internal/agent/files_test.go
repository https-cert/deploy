//go:build darwin || linux

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/filestore"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fileAPI 返回一次性证书材料，并记录下载次数和网络检查失败。
type fileAPI struct {
	cert           openapi.Certificate // cert 是本轮证书列表和详情。
	data           openapi.Material    // data 是用测试 CA 签发的 PEM。
	downloads      int                 // downloads 统计实际的私钥下载。
	err            error               // err 模拟证书服务暂不可用。
	beforeDownload func()              // beforeDownload 在网络请求中插入用户操作，验证规则版本。
}

// Certificates 只提供当前可见的受管网站。
func (f *fileAPI) Certificates(context.Context) ([]openapi.Certificate, error) {
	return []openapi.Certificate{f.cert}, f.err
}

// Detail 返回当前版本以执行真实的确认与下载前检查。
func (f *fileAPI) Detail(context.Context, string) (openapi.Certificate, error) {
	return f.cert, f.err
}

// Download 模拟一次材料获取，回调只执行一次。
func (f *fileAPI) Download(context.Context, string) (openapi.Material, error) {
	f.downloads++
	if callback := f.beforeDownload; callback != nil {
		f.beforeDownload = nil
		callback()
	}
	return f.data, f.err
}

// issueFile 为不同的生效期生成可验证的独立证书，仅本次测试信任生成的签发者。
func issueFile(t *testing.T, f *fileAPI, days int) fileSource {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0)}
	ca.Subject.CommonName = "ANSSL Test Root"
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "server.example.org"
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(days)), DNSNames: []string{domain},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, days), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f.cert = openapi.Certificate{Key: "cert_test", Domain: domain, Algorithm: "EC256", Status: "normal", NotBefore: leaf.NotBefore.Format(time.RFC3339), NotAfter: leaf.NotAfter.Format(time.RFC3339)}
	f.data = openapi.Material{Domain: domain, FullChain: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return fileSource{fileCloud: f, roots: roots}
}

// fileClient 使用实际的临时磁盘存储，任何错误的平台接口调用都不应访问 Windows 服务。
func fileClient(t *testing.T) (*Agent, *filestore.Store) {
	t.Helper()
	machine, err := filestore.New(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	client := New(machine, Config{ID: "device", Key: "test"}, func(c Config) error {
		if !c.ValidIdentity() {
			t.Fatal("未保存完整本机配置")
		}
		return nil
	}, "test", true)
	return client, machine
}

// TestFileRenewal 使用真实证书链完成订阅、无更新、错误恢复、续签、暂停和解除操作。
func TestFileRenewal(t *testing.T) {
	ctx := t.Context()
	a, store := fileClient(t)
	f := &fileAPI{}
	api := issueFile(t, f, 30)
	c, _ := a.snapshot()
	r := Request{Action: "subscribe", Certificate: f.cert, Rule: openapi.Rule{ClientID: c.ID, CertKey: f.cert.Key}}
	if err := a.editFiles(ctx, c, r, api); err != nil {
		t.Fatal(err)
	}
	c, s := a.snapshot()
	if len(s.FileRules) != 1 || !s.FileRules[0].Auto || len(s.Rules) != 1 || s.Rules[0].Targets[0].Kind != "files" || len(s.Installed) != 1 {
		t.Fatal("订阅未创建本机目录规则和部署记录")
	}
	first := s.FileRules[0].Hash
	a.checkFiles(ctx, c, api)
	if f.downloads != 1 {
		t.Fatal("同一版本不应重复下载私钥")
	}
	f.err = errors.New("offline")
	a.checkFiles(ctx, c, api)
	if _, s = a.snapshot(); s.FileProblem == "" || s.LastFileCheck.IsZero() {
		t.Fatal("缺少上次检查失败提示")
	}
	f.err = nil
	api = issueFile(t, f, 5)
	a.checkFiles(ctx, c, api)
	c, s = a.snapshot()
	if s.FileProblem != "" || s.FileRules[0].Problem == "" || f.downloads != 1 {
		t.Fatal("应拒绝更短有效期并保留原版本")
	}
	api = issueFile(t, f, 60)
	a.checkFiles(ctx, c, api)
	c, s = a.snapshot()
	second := s.FileRules[0].Hash
	active, err := store.Live(f.cert.Key)
	if err != nil || second == first || second != active || f.downloads != 2 || s.FileRules[0].Problem != "" || len(s.Installed) != 2 {
		t.Fatal("未完成已验证的自动续签", err)
	}
	// 请求中途暂停，已经返回的材料也不能切换活动链接。
	api = issueFile(t, f, 90)
	pause := Request{Action: "pauseFile", Rule: s.Rules[0]}
	f.beforeDownload = func() {
		if out := a.Handle(ctx, pause); out.Error != "" {
			t.Fatal(out.Error)
		}
	}
	a.checkFiles(ctx, c, api)
	if active, err = store.Live(f.cert.Key); err != nil || active != second {
		t.Fatal("暂停期间旧请求仍覆盖了已部署版本", err)
	}
	if out := a.Handle(ctx, pause); out.Error == "" {
		t.Fatal("过期确认被重复接受")
	}
	c, s = a.snapshot()
	if s.FileRules[0].Auto || !s.LastFileCheck.IsZero() {
		t.Fatal("暂停后仍显示旧的检查状态")
	}
	s = a.Handle(ctx, Request{Action: "resumeFile", Rule: s.Rules[0]})
	if s.Error != "" || !s.FileRules[0].Auto {
		t.Fatal("恢复失败", s.Error)
	}
	if out := a.Handle(ctx, Request{Action: "unpublish", Rule: s.Rules[0], Hash: second}); out.Error == "" {
		t.Fatal("自动部署仍在运行时移除了部署链接")
	}
	s = a.Handle(ctx, Request{Action: "forgetFile", Rule: s.Rules[0]})
	if s.Error != "" || len(s.Rules) != 0 {
		t.Fatal("解除本机规则失败", s.Error)
	}
	local := a.Handle(ctx, Request{Action: "local"})
	if local.Local.Links[deploy.LiveName(f.cert.Key)] != second || len(local.Local.Items) != 2 {
		t.Fatal("解除规则影响了文件或部署链接")
	}
	for _, item := range local.Local.Items {
		if item.ID.Hash == second && RemovalProblem(&local, item) == "" {
			t.Fatal("活动证书不应允许删除")
		}
	}
	s = a.Handle(ctx, Request{Action: "unpublish", Rule: r.Rule, Hash: second})
	if s.Error != "" || len(store.Inspect(ctx).Items) != 2 {
		t.Fatal("移除链接不应移除历史副本", s.Error)
	}
}

// TestFilePlatformActions 通过统一入口确认文件平台的公有证书导入和精准移除不依赖 IIS。
func TestFilePlatformActions(t *testing.T) {
	a, _ := fileClient(t)
	ctx := t.Context()
	for _, action := range []string{"allow", "save", "deploy", "deny", "reconnect"} {
		if s := a.Handle(ctx, Request{Action: action}); s.Error == "" {
			t.Fatalf("文件平台意外执行了 %s", action)
		}
	}
	_, _, job, _ := localSample(t)
	plan, err := a.PrepareImport(ctx, job)
	if err != nil || plan.Info.ID.Store != deploy.FileStore {
		t.Fatal("错误的预览目标", err)
	}
	if s := a.Handle(ctx, Request{Action: "import", Import: plan}); s.Error != "" {
		t.Fatal(s.Error)
	}
	s := a.Handle(ctx, Request{Action: "local"})
	if len(s.Local.Items) != 1 || !s.Local.Items[0].ID.Equal(plan.Info.ID) || !s.Installed[0].Manual() {
		t.Fatal("导入后查询到的版本与预览不一致")
	}
	if out := a.Handle(ctx, Request{Action: "remove", Remove: &s.Local.Items[0]}); out.Error != "" || len(out.Installed) != 0 {
		t.Fatal("单个副本移除失败", out.Error)
	}
}
