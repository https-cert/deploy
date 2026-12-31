package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// memoryStore 用内存对象模拟手动导入与删除，绝不打开 Windows 系统存储。
type memoryStore struct {
	deploy.Machine                       // Machine 任何意料外的部署动作都会使测试失败。
	info           deploy.LocalInventory // info 模拟当前证书存储与 IIS 组件。
	sites          []deploy.Binding      // sites 允许在用户查看预览后改变站点绑定。
	failure        error                 // failure 模拟读取 IIS 失败。
	adds           int                   // adds 记录写入数量。
	removes        int                   // removes 记录删除数量。
	httpIDs        []deploy.Identity     // httpIDs 模拟非 IIS 的 HTTP.sys 证书引用。
	ftpIDs         []deploy.Identity     // ftpIDs 模拟 IIS FTP 或 FTPS 引用。
	referenceErr   error                 // referenceErr 模拟外部服务查询中断。
}

// References 每次都返回实时状态，允许模拟用户确认前有其他服务开始使用该证书。
func (m *memoryStore) References(context.Context) ([]deploy.Identity, []deploy.Identity, error) {
	return m.httpIDs, m.ftpIDs, m.referenceErr
}

// Inspect 返回当前已安装的证书清单。
func (m *memoryStore) Inspect(context.Context) deploy.LocalInventory { return m.info }

// List 返回此刻的 IIS 结果，避免错误使用旧快照。
func (m *memoryStore) List(context.Context) ([]deploy.Binding, error) {
	return slices.Clone(m.sites), m.failure
}

// Add 在指定位置新增，同一指纹只有确认补全私钥后才可更新。
func (m *memoryStore) Add(_ context.Context, b *deploy.Bundle, upgrade bool) error {
	c, err := deploy.ParseLocal("My", b.Leaf.Raw, b.Key != nil)
	if err != nil {
		return err
	}
	m.adds++
	if upgrade {
		for i, item := range m.info.Items {
			if item.ID.Equal(c.ID) {
				m.info.Items[i] = c
				return nil
			}
		}
		return errors.New("未找到要补充的证书")
	}
	m.info.Items = append(m.info.Items, c)
	return nil
}

// Remove 仅从内存数组移除目标副本，不接触系统。
func (m *memoryStore) Remove(_ context.Context, c deploy.LocalCertificate) error {
	m.removes++
	m.info.Items = slices.DeleteFunc(m.info.Items, func(item deploy.LocalCertificate) bool { return c.ID.Equal(item.ID) })
	return nil
}

// localSample 生成带域名的临时公开证书，在内存中测试导入预览和用户确认后的状态变更。
func localSample(t *testing.T) (*Agent, *memoryStore, convert.Job, *deploy.Bundle) {
	t.Helper()
	m := &memoryStore{info: deploy.LocalInventory{Administration: true, IIS: true}}
	a := New(m, Config{}, func(c Config) error {
		if !c.ValidIdentity() {
			t.Fatal("存储了不完整配置")
		}
		return nil
	}, "test", true)
	a.Journal = new(memoryJournal).store("tester")
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	temp := &x509.Certificate{SerialNumber: big.NewInt(15), DNSNames: []string{"server.example.org"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, temp, temp, &sk.PublicKey, sk)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sample.cer")
	if err = os.WriteFile(path, der, 0600); err != nil {
		t.Fatal(err)
	}
	j := convert.Job{Mode: convert.ImportPublic, Source: path}
	b, err := convert.Prepare(t.Context(), j, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 仅用于模拟已验证私钥进入写入前的状态，正式信任链检查由转换测试覆盖。
	b.Key = sk
	return a, m, j, b
}

// TestStoreImportFlow 离线导入只写已预览的内容，现有公有副本由用户确认后补充私钥。
func TestStoreImportFlow(t *testing.T) {
	a, m, j, keyed := localSample(t)
	plan, err := a.PrepareImport(t.Context(), j)
	if err != nil || plan.Upgrade || plan.Info.HasKey || m.adds != 0 {
		t.Fatal("预览时写入了证书", err)
	}
	if err = os.WriteFile(j.Source, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	s := a.Handle(t.Context(), Request{Action: "import", Import: plan})
	if s.Error != "" || m.adds != 1 || len(s.Installed) != 1 || !s.Installed[0].Manual() || !s.Installed[0].ID.Equal(plan.Info.ID) || !a.config.LocalOnly {
		t.Fatal("未按照离线预览完成导入", s.Error)
	}
	if again := a.Handle(t.Context(), Request{Action: "import", Import: plan}); again.Error == "" || m.adds != 1 {
		t.Fatal("重复消费了导入确认")
	}
	upgrade, err := a.stage(t.Context(), keyed, "", 0)
	if err != nil || !upgrade.Upgrade || !upgrade.Info.HasKey {
		t.Fatal("未识别出公开证书补充密钥", err)
	}
	s = a.Handle(t.Context(), Request{Action: "import", Import: upgrade})
	if s.Error != "" || len(m.info.Items) != 1 || !m.info.Items[0].HasKey || len(s.Installed) != 1 {
		t.Fatal("补充密钥后副本异常", s.Error)
	}
	if _, err = a.stage(t.Context(), keyed, "", 0); err == nil {
		t.Fatal("允许重复导入已有密钥的证书")
	}
	c := m.info.Items[0]
	s = a.Handle(t.Context(), Request{Action: "remove", Remove: &c})
	if s.Error != "" || len(s.Installed) != 0 || m.removes != 1 || len(m.info.Items) != 0 || len(s.Events) != 3 {
		t.Fatal("移除后未清理单个安装记录或丢失历史", s.Error)
	}
}

// TestStoreRecordFailure 记录写入失败不应掩盖已生效的导入或删除，更不能引导用户重复操作。
func TestStoreRecordFailure(t *testing.T) {
	a, m, job, _ := localSample(t)
	a.Save = func(Config) error { return errors.New("无法保存") }
	plan, err := a.PrepareImport(t.Context(), job)
	if err != nil {
		t.Fatal(err)
	}
	s := a.Handle(t.Context(), Request{Action: "import", Import: plan})
	if s.Error != "" || s.StoreWarning == "" || m.adds != 1 || len(m.info.Items) != 1 || len(s.Installed) != 0 {
		t.Fatal("没有明确区分导入成功与历史记录保存失败", s.Error, s.StoreWarning)
	}
	s = a.Handle(t.Context(), Request{Action: "remove", Remove: &plan.Info})
	if s.Error != "" || s.StoreWarning == "" || m.removes != 1 || len(m.info.Items) != 0 {
		t.Fatal("没有明确区分移除成功与历史记录保存失败", s.Error, s.StoreWarning)
	}
	s = a.Handle(t.Context(), Request{Action: "remove", Remove: &plan.Info})
	if s.Error == "" || s.StoreWarning != "" || m.removes != 1 {
		t.Fatal("实际移除失败被当作记录写入失败")
	}
}

// TestRemovalGuard 即使已预览，最后一刻的绑定变化、存储变化或 IIS 读取失败也会阻止删除。
func TestRemovalGuard(t *testing.T) {
	a, m, j, _ := localSample(t)
	plan, err := a.PrepareImport(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	cert := plan.Info
	plan.Discard()
	remove := func(want string) {
		t.Helper()
		s := a.Handle(t.Context(), Request{Action: "remove", Remove: &cert})
		if s.Error == "" || !strings.Contains(s.Error, want) || m.removes != 0 {
			t.Fatalf("没有阻止删除，预期 %s，实际 %s", want, s.Error)
		}
	}
	remove("已不在")
	m.info.Items = []deploy.LocalCertificate{cert}
	m.sites = []deploy.Binding{{Site: "测试站点", Store: "MY", BoundHash: strings.ToLower(cert.ID.Hash)}}
	remove("正在使用")
	m.sites[0].Hash = cert.ID.Hash
	m.sites[0].BoundHash = ""
	remove("正在使用")
	m.sites = nil
	m.failure = errors.New("denied")
	remove("无法核对")
	m.failure = nil
	m.info.Administration = false
	remove("管理组件")
	m.info.Administration = true
	m.info.Items[0].HasKey = true
	remove("发生变化")
	m.info.Items[0] = cert
	m.info.Items[0].DER = []byte("changed")
	remove("发生变化")
	m.info.Items[0] = cert
	m.info.Problem = "partial"
	remove("完整读取")
	m.info.Problem = ""
	cert.Website = false
	remove("网站证书")
	cert.Website = true
	cert.ID.Store = "Root"
	remove("网站证书")
	cert = plan.Info
	m.sites = []deploy.Binding{{Store: "WebHosting", BoundHash: cert.ID.Hash}}
	s := a.Handle(t.Context(), Request{Action: "remove", Remove: &cert})
	if s.Error != "" || m.removes != 1 {
		t.Fatal("误判其他存储同指纹的绑定", s.Error)
	}
}

// TestPlanExpiry 预览取消、过期、账号切换、证书库变更后均不能提交，对已有内容无影响。
func TestPlanExpiry(t *testing.T) {
	a, m, j, keyed := localSample(t)
	try := func(p *ImportPlan) {
		t.Helper()
		s := a.Handle(t.Context(), Request{Action: "import", Import: p})
		if s.Error == "" || m.adds != 0 || p.take() != nil {
			t.Fatal("失效的预览仍可写入")
		}
	}
	cancel, err := a.PrepareImport(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	cancel.Discard()
	try(cancel)
	stale, err := a.PrepareImport(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	stale.payload.expires = time.Time{}
	try(stale)
	switched, err := a.stage(t.Context(), keyed, "cert_example", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.commit(Config{ID: "new", Key: "different"}, ""); err != nil {
		t.Fatal(err)
	}
	try(switched)
	old, err := a.stage(t.Context(), keyed, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	m.info.Items = []deploy.LocalCertificate{cancel.Info}
	try(old)
}

// TestStoreViewerAndLock 仅查看模式以及并发部署时不能绕过后台校验。
func TestStoreViewerAndLock(t *testing.T) {
	a, m, j, _ := localSample(t)
	plan, err := a.PrepareImport(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	a.write.Lock()
	s := a.Handle(t.Context(), Request{Action: "import", Import: plan})
	a.write.Unlock()
	if s.Error == "" || m.adds != 0 || plan.take() != nil {
		t.Fatal("写锁失效或材料未清理")
	}
	viewer := New(m, Config{}, nil, "test", false)
	if _, err := viewer.PrepareImport(t.Context(), j); err == nil {
		t.Fatal("普通用户获得写入预览")
	}
	for _, action := range []string{"remove", "import"} {
		if result := viewer.Handle(t.Context(), Request{Action: action}); result.Error == "" || m.adds+m.removes != 0 {
			t.Fatal("普通用户获得写权限")
		}
	}
}

// TestExternalReferences 使用纯证书库机器验证预览、提交前重查和查询失败时的独立处理。
func TestExternalReferences(t *testing.T) {
	a, m, job, _ := localSample(t)
	ctx := t.Context()
	m.info.IIS, m.info.Administration = false, false
	plan, err := a.PrepareImport(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	m.referenceErr = errors.New("无法查询系统服务")
	if s := a.Handle(ctx, Request{Action: "import", Import: plan}); s.Error != "" || m.adds != 1 {
		t.Fatal("外部查询错误阻断了本机导入", s.Error)
	}
	cert := plan.Info
	id := deploy.Identity{Store: "MY", Hash: strings.ToLower(cert.ID.Hash)}
	for _, want := range []string{"HTTP.sys", "FTP", "无法查询系统服务"} {
		m.httpIDs, m.ftpIDs, m.referenceErr = nil, nil, nil
		before := a.Handle(ctx, Request{Action: "local"})
		if p := RemovalProblem(&before, cert); p != "" {
			t.Fatal("无引用时不能操作", p)
		}
		switch want {
		case "HTTP.sys":
			m.httpIDs = []deploy.Identity{id}
		case "FTP":
			m.ftpIDs = []deploy.Identity{id}
		default:
			m.referenceErr = errors.New(want)
		}
		after := a.Handle(ctx, Request{Action: "local"})
		if !strings.Contains(RemovalProblem(&after, cert), want) || after.Error != "" {
			t.Fatal("未显示实际保护原因", want)
		}
		if result := a.Handle(ctx, Request{Action: "remove", Remove: &cert}); !strings.Contains(result.Error, want) || m.removes != 0 {
			t.Fatal("执行时绕过了外部引用检查", want, result.Error)
		}
	}
	m.referenceErr = nil
	id.Store = "WebHosting"
	m.httpIDs = []deploy.Identity{id}
	if result := a.Handle(ctx, Request{Action: "remove", Remove: &cert}); result.Error != "" || m.removes != 1 {
		t.Fatal("错误阻止不同存储中的同指纹副本", result.Error)
	}
}
