package desktop

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// visibleBox 在窗口逻辑坐标中核对控件，避免仅检查控件存在而漏掉布局裁切。
func visibleBox(t *testing.T, tt *ui.Tester, label string, width, height float32) ui.Rect {
	t.Helper()
	r, ok := tt.Find(label)
	if !ok || r.X < 0 || r.Y < 0 || r.W <= 0 || r.H <= 0 || r.X+r.W > width || r.Y+r.H > height {
		t.Fatalf("%q 超出 %.0f × %.0f 的窗口或未显示，位置 %v", label, width, height, r)
	}
	return r
}

// TestResponsiveMenu 检查自动折叠、手动切换和键盘焦点，窗口布局变化不能丢失页面查询。
func TestResponsiveMenu(t *testing.T) {
	a := fixtureApp()
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "搜索证书")
	tt.Type("cdn")
	full := visibleBox(t, tt, "搜索证书", 1080, 730)
	brand := visibleBox(t, tt, "ANSSL", 1080, 730)
	if err := tt.Focus("收起菜单"); err != nil {
		t.Fatal(err)
	}
	tt.Key(0, ui.KeyEnter)
	tt.Resize(1080, 680)
	narrow := visibleBox(t, tt, "搜索证书", 1080, 680)
	if narrow.W <= full.W || !hasControl(tt, "展开菜单") || a.query.Peek() != "cdn" {
		t.Fatal("手动收起后未保留筛选或释放列表空间")
	}
	for _, page := range []string{targetsPage, rulesPage, eventsPage, settingsPage, certificatesPage} {
		click(t, tt, page)
		if a.page.Peek() != page {
			t.Fatalf("图标菜单不能切换到 %s", page)
		}
	}
	tt.Resize(900, 580)
	click(t, tt, "展开菜单")
	tt.SetScale(1.5)
	visibleBox(t, tt, "收起菜单", 900, 580)
	if title := visibleBox(t, tt, "ANSSL", 900, 580); title.W+1 < brand.W {
		t.Fatal("手动展开菜单后品牌名被裁切")
	}
	visibleBox(t, tt, "搜索证书", 900, 580)
	visibleBox(t, tt, "选择部署目标", 900, 580)
	captureView(t, tt, "menu-expanded-small")
	click(t, tt, "选择部署目标")
	visibleBox(t, tt, "本机部署", 900, 580)
	click(t, tt, "更换证书")
	tt.Resize(1080, 730)
	tt.Resize(900, 580)
	if !hasControl(tt, "展开菜单") || a.query.Peek() != "cdn" {
		t.Fatal("窄窗口没有自动收起或未保留查询")
	}
	click(t, tt, "云端在线")
	if a.page.Peek() != settingsPage {
		t.Fatal("状态图标未打开连接设置")
	}
}

// TestStoreDialog 用独立的模拟快照验证无 IIS 机器上的部署确认和各种取消方式。
func TestStoreDialog(t *testing.T) {
	a := fixtureApp()
	snap := *a.state.Peek()
	snap.Sites = nil
	snap.Allowed = map[string]string{"store": ""}
	snap.Rules = snap.Rules[2:3]
	cert := openapi.Certificate{Key: "cert_latest", Domain: "portal-west.example.org", Algorithm: "EC384", NotAfter: "2027-03-15"}
	snap.Certs = append([]openapi.Certificate{cert}, snap.Certs...)
	a.state.Set(&snap)
	a.submit = func(r agent.Request) { t.Fatalf("取消时意外提交 %q", r.Action) }
	a.choose(cert.Key, "store")
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "本机部署")
	captureView(t, tt, "store-confirm")
	if !tt.Focused("取消") || !hasControl(tt, `计算机证书库（LocalMachine\My）`) || !hasControl(tt, cert.Domain) {
		t.Fatal("确认弹窗未正确显示证书库目标或初始焦点不安全")
	}
	tt.Key(0, ui.KeyF5)
	tt.Key(0, ui.KeyEnter)
	if a.pending.Peek() != nil {
		t.Fatal("初始回车未取消")
	}
	click(t, tt, "本机部署")
	click(t, tt, "关闭确认框")
	click(t, tt, "本机部署")
	tt.ClickAt(ui.Point{X: 44, Y: 112})
	if a.pending.Peek() != nil || a.page.Peek() != targetsPage {
		t.Fatal("遮罩点击应关闭弹窗且不能切换到下层菜单")
	}
	click(t, tt, "撤销授权")
	tt.SetDark(true)
	captureView(t, tt, "revoke-dark")
	if p := a.pending.Peek(); p == nil || p.request.Action != "deny" || len(p.fields) != 2 || p.fields[1].label != "授权范围" || strings.Contains(p.fields[1].value, cert.Domain) {
		t.Fatal("撤销目标授权时不应把范围限定到所选证书")
	}
	click(t, tt, "取消")
}

// TestDialogOverflow 验证长站点、域名和大量 SAN 在不同缩放比例下都不会把操作按钮推出窗口。
func TestDialogOverflow(t *testing.T) {
	a := fixtureApp()
	snap := a.state.Peek()
	cert := &snap.Certs[0]
	cert.Domain = strings.Repeat("regional-customer-certificate.", 5) + "example.org"
	for i := range 50 {
		cert.Domains = append(cert.Domains, fmt.Sprintf("app-%02d.example.org", i))
	}
	snap.Sites[0].Site = strings.Repeat("生产环境站点", 35)
	a.choose(cert.Key, snap.Sites[0].Ref)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "本机部署")
	tt.Resize(900, 580)
	for _, scale := range []float32{1, 1.25, 1.5, 2} {
		tt.SetScale(scale)
		visibleBox(t, tt, "关闭确认框", 900, 580)
		button := visibleBox(t, tt, "确认部署", 900, 580)
		note := visibleBox(t, tt, a.pending.Peek().text, 900, 580)
		if note.Y+note.H >= button.Y-16 {
			t.Fatal("操作影响被底部按钮遮挡")
		}
		visibleBox(t, tt, "取消", 900, 580)
	}
	tt.SetScale(1)
	captureView(t, tt, "long-confirm")
	tt.Scroll(ui.Point{X: 440, Y: 265}, 0, 3000)
	tt.Advance(400 * time.Millisecond)
	address := visibleBox(t, tt, "全部 IP 地址，端口 443", 900, 580)
	if address.Y+address.H > visibleBox(t, tt, "确认部署", 900, 580).Y-16 {
		t.Fatal("滚动后无法查看完整的监听地址")
	}
	click(t, tt, "取消")
	click(t, tt, "证书详情")
	first := visibleBox(t, tt, "关闭详情", 900, 580)
	last := visibleBox(t, tt, "选择部署目标", 900, 580)
	tt.Scroll(ui.Point{X: 440, Y: 265}, 0, 3000)
	tt.Advance(400 * time.Millisecond)
	if visibleBox(t, tt, "关闭详情", 900, 580) != first || visibleBox(t, tt, "选择部署目标", 900, 580) != last {
		t.Fatal("滚动时弹窗标题和操作栏发生位移")
	}
	visibleBox(t, tt, "app-49.example.org", 900, 580)
	captureView(t, tt, "long-details")
	click(t, tt, "关闭详情")
	if a.detail.Peek() != nil || a.selected.Peek() != cert.Key {
		t.Fatal("关闭详情应保留目标页上的证书选择")
	}
}
