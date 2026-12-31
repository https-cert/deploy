package desktop

import (
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	"image/png"
	"os"
	"strings"
	"testing"
)

// click 模拟管理员通过可见按钮操作，失败时保留屏幕文字便于定位。
func click(t *testing.T, tt *ui.Tester, label string) {
	t.Helper()
	if err := tt.Click(label); err != nil {
		t.Fatalf("%s: %v %q", label, err, tt.Texts())
	}
}

// TestView 验证密钥输入、目标匹配、二次确认、单次部署和云端规则互相独立。
func TestView(t *testing.T) {
	a := newApp()
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "Access Key")
	tt.Type("test-only")
	if strings.Contains(strings.Join(tt.Texts(), ""), "test-only") {
		t.Fatal("密钥出现在可见文本")
	}
	click(t, tt, "验证并保存")
	if len(sent) != 1 || sent[0].Key != "test-only" || a.key.Peek() != "" {
		t.Fatal("未提交密钥或未清空输入框")
	}
	b := deploy.Inventory([]deploy.Binding{{State: "Started", SiteID: 1, Site: "Main", Info: "*:443:www.example.org", IP: "*", Port: 443, Host: "www.example.org", Flags: 1, Hash: strings.Repeat("A", 40), Expires: "2027-04-02"}})[0]
	a.state.Set(&agent.Snapshot{ID: "test-id", Online: true, RulesLoaded: true, Status: "已连接 ANSSL", Allowed: map[string]string{b.Ref: b.Hash, "store": ""}, Sites: []deploy.Binding{b}, Certs: []openapi.Certificate{{Key: "cert_demo", Domain: "*.example.org", Algorithm: "ECDSA"}}, Rules: []openapi.Rule{{ClientID: "test-id", CertKey: "cert_demo", Revision: "42-123", Auto: true, Targets: []openapi.Target{{Kind: "store", Enabled: true}}}}})
	version := strings.Repeat("12ab", 16)
	a.state.Peek().Certs[0].Version.Chain = version
	click(t, tt, "云端证书")
	click(t, tt, "选择部署目标")
	if path := os.Getenv("ANSSL_TEST_SCREENSHOT"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err = png.Encode(f, tt.Image()); err != nil {
			t.Fatal(err)
		}
	}
	click(t, tt, "本机部署")
	preview := a.pending.Peek()
	if preview == nil || !hasControl(tt, "原指纹") || !hasControl(tt, "目标链") || !hasControl(tt, "证书库") {
		t.Fatal("确认部署时缺少原绑定或目标链信息")
	}
	click(t, tt, "取消")
	if len(sent) != 1 {
		t.Fatal("取消操作仍写入")
	}
	click(t, tt, "本机部署")
	click(t, tt, "确认部署")
	if len(sent) != 2 || sent[1].Action != "deploy" || sent[1].Hash != b.Hash || sent[1].Target.Ref != b.Ref ||
		sent[1].Certificate.Key != "cert_demo" || sent[1].Certificate.Version.Chain != version {
		t.Fatalf("未选择正确的 IIS 绑定 %v", sent[1:])
	}
	click(t, tt, "关联规则")
	click(t, tt, "关联规则")
	if len(sent) != 3 || sent[2].Rule.Revision != "42-123" || len(sent[2].Rule.Targets) != 2 || len(a.state.Peek().Rules[0].Targets) != 1 {
		t.Fatal("云端编辑丢失原始目标或版本")
	}
	if issues := append(tt.Untracked(), tt.StaticEffects()...); len(issues) > 0 {
		t.Errorf("非响应式读取 %v", issues)
	}
}
