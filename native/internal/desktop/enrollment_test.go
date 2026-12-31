package desktop

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// TestCertificateRequest 通过离线本机页面生成请求，检查系统文件选择器、确认步骤和预览的关联关系。
func TestCertificateRequest(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	snap := a.state.Peek()
	snap.ID, snap.Online = "", false
	e := deploy.Enrollment{ID: "0191280d-93c4-7570-ba4a-1bf0a3483bbd", Names: []string{"example.org", "*.example.org"}, At: time.Now(), CSR: []byte("public")}
	snap.Enrollments = []deploy.Enrollment{e}
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	dir := t.TempDir()
	a.files.save = func(ext string) (string, error) {
		if ext != ".csr" {
			t.Fatal(ext)
		}
		return filepath.Join(dir, "request"), nil
	}
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "证书申请")
	click(t, tt, "申请域名")
	tt.Type("service.example.org")
	captureView(t, tt, "csr")
	click(t, tt, "生成并保存 CSR")
	if len(sent) != 1 || sent[0].Action != "csr" || sent[0].CSRNames != "service.example.org" || sent[0].CSRPath != filepath.Join(dir, "request.csr") {
		t.Fatal("生成请求参数未保留")
	}
	click(t, tt, "证书申请")
	click(t, tt, "重新导出")
	if len(sent) != 2 || sent[1].OperationID != e.ID || sent[1].CSRNames != "" {
		t.Fatal("使用了新的申请编号")
	}
	a.imports.pick = func(string, []string) (string, error) { return filepath.Join(dir, "chain.pem"), nil }
	a.imports.inspect = func(job convert.Job, ready func(*agent.ImportPlan, error)) {
		if job.EnrollmentID != e.ID || job.Mode != convert.ImportPublic {
			t.Fatal(job.Mode)
		}
		ready(&agent.ImportPlan{Info: snap.Local.Items[0], EnrollmentID: e.ID}, nil)
	}
	click(t, tt, "证书申请")
	click(t, tt, "安装签发结果")
	captureView(t, tt, "csr-install")
	if len(sent) != 2 || a.importPreview.Peek() == nil {
		t.Fatal("安装结果绕过了确认窗口")
	}
	click(t, tt, "确认安装")
	if len(sent) != 3 || sent[2].Action != "import" || sent[2].Import.EnrollmentID != e.ID {
		t.Fatal("申请与预览不匹配")
	}
}
