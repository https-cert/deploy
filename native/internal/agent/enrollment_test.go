package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// enrollmentStore 用临时密钥模拟仅能通过提供程序签名的本机密钥，记录实际生成和关联次数。
type enrollmentStore struct {
	*memoryStore                   // memoryStore 保存可检查的公开副本。
	key          *ecdsa.PrivateKey // key 仅存在于测试内存中。
	id           string            // id 绑定预写成功后分配的唯一密钥。
	creates      int               // creates 表示创建机器密钥的次数。
	installs     int               // installs 表示真正变更存储的次数。
}

// SignEnrollment 只允许按同一编号恢复原操作，避免为一次失败连续生成不同密钥。
func (m *enrollmentStore) SignEnrollment(_ context.Context, e deploy.Enrollment, fresh bool) ([]byte, error) {
	if fresh && m.id != "" {
		return nil, errors.New("重复生成")
	}
	if m.id == "" {
		m.creates++
		m.id = e.ID
	}
	if m.id != e.ID {
		return nil, errors.New("密钥编号不同")
	}
	return deploy.CreateCSR(e.Names, m.key)
}

// CheckEnrollment 模拟本机公钥与 CSR 公钥的核对，不需要网络或测试机系统信任。
func (m *enrollmentStore) CheckEnrollment(_ context.Context, e deploy.Enrollment) error {
	req, err := e.Request()
	if err != nil || m.id != e.ID || !m.key.PublicKey.Equal(req.PublicKey) {
		return errors.New("机器密钥不匹配")
	}
	return nil
}

// InstallIssued 将公开证书关联到模拟密钥，复查路径必须保持零额外写入。
func (m *enrollmentStore) InstallIssued(ctx context.Context, e deploy.Enrollment, b *deploy.Bundle, upgrade, recordOnly bool) error {
	if err := m.CheckEnrollment(ctx, e); err != nil {
		return err
	}
	if recordOnly {
		return nil
	}
	if upgrade || b.Key != nil || !m.key.PublicKey.Equal(b.Leaf.PublicKey) {
		return errors.New("安装模式错误")
	}
	c, err := deploy.ParseLocal("My", b.Leaf.Raw, true)
	if err != nil {
		return err
	}
	m.info.Items = append(m.info.Items, c)
	m.installs++
	return nil
}

// TestOfflineEnrollment 在保存签名和安装记录时模拟中断，继续导出或补记不得产生第二把密钥或第二次写入。
func TestOfflineEnrollment(t *testing.T) {
	a, base, _, bundle := localSample(t)
	m := &enrollmentStore{memoryStore: base, key: bundle.Key.(*ecdsa.PrivateKey)}
	a.Machine = m
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "request.csr")
	request := Request{Action: "csr", CSRPath: path, CSRNames: "server.example.org"}
	save := a.Save
	fail := func(Config) error { return errors.New("disk full") }
	a.Save = fail
	if s := a.Handle(ctx, request); s.Error == "" || m.creates != 0 {
		t.Fatal("意图未持久化即创建密钥")
	}
	a.Save = func(c Config) error {
		if len(c.Enrollments) > 0 && len(c.Enrollments[0].CSR) > 0 {
			return fail(c)
		}
		return save(c)
	}
	s := a.Handle(ctx, request)
	if s.Error == "" || len(s.Enrollments) != 1 || len(s.Enrollments[0].CSR) != 0 || m.creates != 1 {
		t.Fatal("签名保存失败后丢失申请", s.Error)
	}
	a.Save = save
	request.OperationID, request.CSRNames = s.Enrollments[0].ID, ""
	s = a.Handle(ctx, request)
	if s.Error != "" || len(s.Enrollments) != 1 || m.creates != 1 {
		t.Fatal(s.Error)
	}
	e := s.Enrollments[0]
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || !bytes.Equal(block.Bytes, e.CSR) || len(rest) != 0 || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("导出内容不正确")
	}
	if s = a.Handle(ctx, request); s.Error == "" || m.creates != 1 {
		t.Fatal("覆盖已有文件或重复创建了密钥")
	}
	bundle.Key = nil
	preview := func() *ImportPlan {
		t.Helper()
		plan, err := a.stageImport(ctx, bundle, "", 0, &e)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	bad := preview()
	bad.EnrollmentID = "other"
	if s = a.Handle(ctx, Request{Action: "import", Import: bad}); s.Error == "" || m.installs != 0 {
		t.Fatal("被修改的申请仍可执行")
	}
	a.Save = fail
	s = a.Handle(ctx, Request{Action: "import", Import: preview()})
	if s.StoreWarning == "" || m.installs != 1 || len(s.Enrollments) != 1 {
		t.Fatal("安装后记录保存失败未保留申请")
	}
	a.Save = save
	// 同一标识同时存在有私钥和无私钥的记录时，任意枚举顺序都应拒绝补记。
	items := m.info.Items
	public := items[len(items)-1]
	public.HasKey = false
	m.info.Items = append([]deploy.LocalCertificate{public}, items...)
	for range 2 {
		if _, err := a.stageImport(ctx, bundle, "", 0, &e); err == nil {
			t.Fatal("重复的证书库标识通过补记预览")
		}
		slices.Reverse(m.info.Items)
	}
	m.info.Items = items
	plan := preview()
	if !plan.RecordOnly {
		t.Fatal("补记预览变为普通导入")
	}
	s = a.Handle(ctx, Request{Action: "import", Import: plan})
	if s.Error != "" || m.installs != 1 || len(s.Enrollments) != 0 || len(s.Installed) != 1 || !s.Installed[0].Manual() || m.adds != 0 {
		t.Fatal("补记错误", s.Error)
	}
	if s = a.Handle(ctx, request); s.Error == "" {
		t.Fatal("已结束的申请被重放")
	}
}

// TestRequestNames 验证中文域名、通配符、重复条目和无效输入，任何非法项均阻止创建。
func TestRequestNames(t *testing.T) {
	names, err := deploy.RequestNames("例子.example.，XN--FSQU00A.EXAMPLE *.Example.org")
	if err != nil || !slices.Equal(names, []string{"xn--fsqu00a.example", "*.example.org"}) {
		t.Fatal(names, err)
	}
	for _, bad := range []string{"", "*.", "127.0.0.1", "https://example.org", "a.*.org", "good.example, bad..example", "*.127.0.0.1", "bad_name.example", "example.org:443", ".example.org", "foo.example\x00"} {
		if _, err := deploy.RequestNames(bad); err == nil {
			t.Errorf("错误接受 %q", bad)
		}
	}
}
