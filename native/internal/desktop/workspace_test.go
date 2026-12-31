package desktop

import (
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fixtureApp 用保留域名模拟多证书、长主机名、已暂停和未授权等典型情况，绝不连接真实账号。
func fixtureApp() *app {
	a := newApp()
	a.tray = true
	a.submit = func(agent.Request) {}
	a.page.Set(certificatesPage)
	a.updated.Set(time.Date(2026, 12, 15, 11, 26, 42, 0, time.Local))
	sites := deploy.Inventory([]deploy.Binding{
		{State: "Started", SiteID: 1, Site: "客户门户", Info: "*:443:portal.example.org", IP: "*", Host: "portal.example.org", Flags: 1, Port: 443, Hash: strings.Repeat("A13F", 10), Expires: "2027-01-16"},
		{State: "Started", SiteID: 2, Site: "订单中心", Info: "*:443:orders.example.org", IP: "*", Host: "orders.example.org", Flags: 1, Port: 443, Hash: strings.Repeat("FEB2", 10), Expires: "2027-02-18"},
		{State: "Started", SiteID: 3, Site: "静态资源", Info: "*:443:cdn.example.net", IP: "*", Host: "cdn.example.net", Flags: 1, Port: 443, Hash: strings.Repeat("19CA", 10), Expires: "2027-02-11"},
	})
	snap := &agent.Snapshot{ID: "anssl-win-01ab1234-5ab6-4789-8ab2-111315171921", Online: true, Status: "已连接 ANSSL", Sites: sites, Allowed: map[string]string{"store": "", sites[0].Ref: sites[0].Hash}, RulesLoaded: true,
		Events: []string{"12-15 11:26:42   本机 · cert_sample_001 · store · 部署成功", "12-15 10:18:00   云端任务 sample-task · cert_sample_001 · iis-00001234 · 绑定已变化，请刷新后重试", "12-15 10:16:33   已授权云端部署 · store", "12-14 19:38:12   已验证并保存 Access Key"}}
	for i := range 71 {
		domain := fmt.Sprintf("service-%02d.example.org", i)
		names := []string{"*.example.org", "cdn.example.net", "api.example.com", "console.example.org", "auth.example.com", "mail.example.net", "www.example.com", "billing.example.org", "assets.example.com", "gateway.example.net", "very-long-certificate-name.tenant-regional-service.example.org"}
		if i < len(names) {
			domain = names[i]
		}
		c := openapi.Certificate{CA: "Example CA", NotBefore: time.Now().AddDate(0, 0, -8).Format(time.RFC3339), Key: fmt.Sprintf("cert_sample_%03d", i+1), Domain: domain, Domains: []string{domain}, Algorithm: []string{"EC384", "EC256", "RSA2048"}[i%3], NotAfter: time.Now().AddDate(0, 0, 90-i*2%85).Format(time.RFC3339)}
		if i%4 == 0 {
			c.Domains = append(c.Domains, fmt.Sprintf("assets-%02d.example.org", i))
		}
		if i == 3 {
			c.NotAfter = time.Now().AddDate(0, 0, 8).Format(time.RFC3339)
		}
		snap.Certs = append(snap.Certs, c)
		if i == 0 || i == 2 || i == 5 || i == 8 {
			target := openapi.Target{Kind: "store", Enabled: true}
			if i == 0 {
				target = openapi.Target{Kind: "iis", Ref: sites[0].Ref, Enabled: true}
			}
			snap.Rules = append(snap.Rules, openapi.Rule{ClientID: snap.ID, CertKey: c.Key, Auto: i != 2, Revision: "r1", Targets: []openapi.Target{target}})
		}
	}
	a.state.Set(snap)
	return a
}

// captureView 只在显式指定本机预览目录时保存模拟界面，常规测试不写图片。
func captureView(t *testing.T, tt *ui.Tester, name string) {
	t.Helper()
	tt.Advance(350 * time.Millisecond)
	if issues := append(tt.Untracked(), tt.StaticEffects()...); len(issues) > 0 {
		t.Errorf("%s 非响应式读取 %v", name, issues)
	}
	dir := os.Getenv("ANSSL_PREVIEW_DIR")
	if dir == "" {
		return
	}
	f, err := os.Create(filepath.Join(dir, name+".png"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = png.Encode(f, tt.Image()); err != nil {
		t.Fatal(err)
	}
}

// TestWorkspaceLayout 保证最小窗口的主要操作可达，切换主题和页面时保留证书选择与键盘操作。
func TestWorkspaceLayout(t *testing.T) {
	a := fixtureApp()
	a.state.Peek().Certs[0].Version.Chain = strings.Repeat("1234567890abcdef", 4)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	captureView(t, tt, "certificates")
	tt.SetDark(true)
	captureView(t, tt, "dark")
	tt.SetDark(false)
	tt.Resize(900, 580)
	captureView(t, tt, "compact")
	click(t, tt, "查看 *.example.org")
	captureView(t, tt, "details")
	tt.Key(0, ui.KeyEscape)
	click(t, tt, "选择部署目标")
	captureView(t, tt, "targets-compact")
	tt.Resize(1080, 730)
	captureView(t, tt, "targets")
	click(t, tt, "本机部署")
	captureView(t, tt, "confirm")
	tt.Key(0, ui.KeyEscape)
	if a.pending.Peek() != nil {
		t.Fatal("Esc 未取消确认")
	}
	click(t, tt, rulesPage)
	captureView(t, tt, "rules")
	click(t, tt, eventsPage)
	captureView(t, tt, "history")
	click(t, tt, settingsPage)
	captureView(t, tt, "settings")
	a.state.Set(&agent.Snapshot{ReadOnly: true})
	captureView(t, tt, "welcome")
}

// TestStoreOnlyRefresh 模拟只有证书库授权的机器，新增证书插到首行时不能串用原首行的关联状态。
func TestStoreOnlyRefresh(t *testing.T) {
	a := fixtureApp()
	a.submit = func(r agent.Request) { t.Fatalf("浏览操作意外触发请求 %q", r.Action) }
	snap := *a.state.Peek()
	snap.Sites = nil
	snap.Allowed = map[string]string{"store": ""}
	snap.ReadOnly = true
	snap.Rules = []openapi.Rule{{ClientID: snap.ID, CertKey: snap.Certs[0].Key, Auto: true,
		Targets: []openapi.Target{{Kind: "store", Enabled: true}}}}
	a.state.Set(&snap)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	if !hasControl(tt, "共 71 张证书") || !hasControl(tt, "需管理员") {
		t.Fatal("查看模式未识别已有的证书库规则")
	}
	// 在用户检索期间切换到新快照，确保输入框、结果计数和详情绑定保持一致。
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("ec384")
	next := snap
	next.Certs = append([]openapi.Certificate{{Key: "cert_new", Domain: "new.example.org", Algorithm: "EC384", NotAfter: snap.Certs[0].NotAfter}}, snap.Certs...)
	a.state.Set(&next)
	tt.Resize(900, 580)
	if !hasControl(tt, "匹配 25 / 72 张证书") {
		t.Fatalf("增量刷新后搜索结果不正确 %q", tt.Texts())
	}
	tt.Key(0, ui.KeyEscape)
	tt.Resize(1920, 1000)
	if !hasControl(tt, "共 72 张证书") || !hasControl(tt, "查看 new.example.org") {
		t.Fatal("放大窗口并清除检索后未恢复完整列表")
	}
	tt.Resize(1080, 730)
	captureView(t, tt, "store-viewer")
	click(t, tt, "部署状态")
	click(t, tt, linked)
	if !hasControl(tt, "匹配 1 / 72 张证书") || hasControl(tt, "查看 new.example.org") {
		t.Fatal("已关联筛选没有按证书标识保留原关联")
	}
	click(t, tt, "查看 "+snap.Certs[0].Domain)
	if c := a.detail.Peek(); c == nil || c.Key != snap.Rules[0].CertKey {
		t.Fatal("证书详情指向了刷新后错误的行")
	}
	click(t, tt, "关闭详情")
	click(t, tt, "选择部署目标")
	if !hasControl(tt, "部署需要管理员权限") || hasControl(tt, "本机部署") {
		t.Fatal("查看模式不应允许部署到证书库")
	}
	click(t, tt, settingsPage)
	if !hasControl(tt, "OpenAPI 已连接") || !hasControl(tt, "WebSocket 任务通道") || !hasControl(tt, "在线") {
		t.Fatal("连接设置未独立显示两个通道的状态")
	}
}
