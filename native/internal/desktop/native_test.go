package desktop

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fileFixture 构造带一条本机续签规则及多个历史版本的用户目录。
func fileFixture() *app {
	a := localFixture()
	s := a.state.Peek()
	s.Sites, s.Allowed = nil, nil
	s.Directory = "/Users/example/Library/Application Support/ANSSL Desktop/certificates"
	s.Status = "OpenAPI 已连接"
	s.Local = &deploy.LocalInventory{Items: s.Local.Items, Links: map[string]string{}}
	for i := range s.Local.Items {
		s.Local.Items[i].ID.Store = deploy.FileStore
	}
	s.Local.Items[0].Active = true
	first := s.Local.Items[0]
	s.Installed = []agent.Receipt{{ID: first.ID, CertKey: s.Certs[0].Key, At: time.Now()}}
	job := agent.FileRule{Key: s.Certs[0].Key, Domain: first.Name, Hash: first.ID.Hash, Auto: true, Revision: "r1"}
	s.FileRules = []agent.FileRule{job}
	s.Local.Links[deploy.LiveName(job.Key)] = job.Hash
	s.Rules = []openapi.Rule{{ClientID: s.ID, CertKey: job.Key, Auto: true, Revision: job.Revision, Targets: []openapi.Target{{Kind: "files", Enabled: true}}}}
	return a
}

// mockUpdates 以可同步的插件替身验证交互，测试不联系 GitHub 也不读写真实更新偏好。
func mockUpdates(a *app) *int {
	checks := 0
	info := ui.NewSignal(updateInfo{enabled: true, auto: true})
	a.updates = &updateControls{
		info:  info,
		check: func() { checks++ },
		automatic: func(on bool) {
			next := info.Peek()
			next.auto = on
			info.Set(next)
		},
	}
	return &checks
}

// TestNativeUpdateSettings 覆盖首发版、检查入口、自动检查偏好及系统包不可自更新状态。
func TestNativeUpdateSettings(t *testing.T) {
	a := fileFixture()
	a.page.Set(settingsPage)
	checks := mockUpdates(a)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	captureView(t, tt, "mac-settings")
	visibleBox(t, tt, "检查更新", 1080, 730)
	if hasControl(tt, "WebSocket 任务通道") || !hasControl(tt, "ANSSL  ·  v"+version) {
		t.Fatal("版本或者当前系统的设置错误", tt.Texts())
	}
	click(t, tt, "检查更新")
	click(t, tt, "每天检查更新")
	tt.Advance(50 * time.Millisecond)
	if *checks != 1 || a.updates.info.Peek().auto {
		t.Fatal("更新器的手动检查或自动检查开关没有生效")
	}
	a.updates.info.Set(updateInfo{enabled: true, auto: true, available: "0.1.1"})
	tt.SetDark(true)
	tt.Resize(900, 580)
	captureView(t, tt, "native-dark")
	visibleBox(t, tt, "每天检查更新", 900, 580)
	if !hasControl(tt, "发现新版本  v0.1.1") {
		t.Fatal("没有展示新版本")
	}
	a.updates.info.Set(updateInfo{})
	tt.Advance(50 * time.Millisecond)
	if hasControl(tt, "检查更新") || hasControl(tt, "每天检查更新") || !hasControl(tt, "当前构建或安装位置不支持应用内更新") {
		t.Fatal("不可更新的位置仍提供自动检查")
	}
	a.updates.info.Set(updateInfo{hint: updateInstallHint("linux", false)})
	tt.Advance(50 * time.Millisecond)
	visibleBox(t, tt, updateInstallHint("linux", false), 900, 580)
}

// TestUpdateGuidance 检查首次发布、网络、签名及目录权限的提示，避免暴露底层请求和路径。
func TestUpdateGuidance(t *testing.T) {
	for _, item := range []struct {
		err  error  // err 模拟插件传来的错误。
		want string // want 是期望给用户的处理建议。
	}{
		{errors.New("mygo: checking for updates: no release is published in example/repo tagged native-v"), "尚未发布"},
		{errors.New("GET https://example.org/?private: 429 Too Many Requests"), "限制"},
		{&net.DNSError{Name: "private.example.org"}, "网络"},
		{errors.New("invalid signature2"), "签名"},
		{fmt.Errorf("private: %w", fs.ErrPermission), "写入"},
		{errors.New("private"), "重试"},
	} {
		if text := updateErrorDetail(item.err); !strings.Contains(text, item.want) || strings.Contains(text, "private") {
			t.Errorf("更新提示不正确 %q", text)
		}
	}
	for platform, want := range map[string]string{"linux": "包管理器", "windows": "安装程序", "darwin": "ANSSL.app"} {
		if !strings.Contains(updateInstallHint(platform, false), want) || !strings.Contains(updateInstallHint(platform, true), "开发构建") {
			t.Errorf("%s 缺少安装说明", platform)
		}
	}
}

// TestFileViews 通过最小尺寸窗口核对本机规则、部署确认和目录清单，不依赖任何文件管理器。
func TestFileViews(t *testing.T) {
	a := fileFixture()
	a.page.Set(rulesPage)
	s := a.state.Peek()
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	captureView(t, tt, "files-rules")
	click(t, tt, "暂停自动部署")
	if pending := a.pending.Peek(); pending == nil || pending.request.Action != "pauseFile" || pending.request.Rule.Revision != "r1" {
		t.Fatal("暂停未绑定具体规则版本")
	}
	tt.Key(0, ui.KeyEscape)
	click(t, tt, "管理目标")
	captureView(t, tt, "files-targets")
	visibleBox(t, tt, "本机部署", 900, 580)
	if a.targetRef.Peek() != "files" || hasControl(tt, "计算机证书库") || !hasControl(tt, "解除关联") {
		t.Fatal("管理目标误入 Windows 部署流程", tt.Texts())
	}
	click(t, tt, "本机部署")
	if pending := a.pending.Peek(); pending == nil || pending.request.Action != "publish" || pending.request.Hash != s.Local.Items[0].ID.Hash || !strings.Contains(pending.text, "未加密") {
		t.Fatal("部署前未锁定当前版本或未说明密钥格式")
	}
	captureView(t, tt, "files-confirm")
	tt.Key(0, ui.KeyEscape)
	a.navigate(localPage)
	captureView(t, tt, "linux-local")
	if hasControl(tt, "IIS 管理器") || !hasControl(tt, "打开证书目录") || !hasControl(tt, "正在引用") {
		t.Fatal("平台部署状态未反映在本机清单")
	}
	click(t, tt, "查看本机证书 "+s.Local.Items[0].Name)
	captureView(t, tt, "files-detail")
	tt.Key(0, ui.KeyEscape)
	a.choose(s.Certs[1].Key, "")
	tt.Advance(100 * time.Millisecond)
	if !hasControl(tt, "部署并开启自动更新") || hasControl(tt, "解除关联") {
		t.Fatal("更换证书后保留了旧目标的按钮")
	}
}

// TestConvertedCertificateLocation 转换后的目标按库名和指纹精确置顶，保留同域名的其他版本。未回读时必须给出提示。
func TestConvertedCertificateLocation(t *testing.T) {
	a := localFixture()
	a.page.Set(convertPage)
	a.localQuery.Set("old query")
	a.localFilter.Set(localExpired)
	s := a.state.Peek()
	item := s.Local.Items[3]
	preview := item
	preview.ID.Hash = strings.ToLower(item.ID.Hash)
	preview.ID.Store = strings.ToLower(item.ID.Store)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	r := agent.Request{Action: "import", Import: &agent.ImportPlan{Info: preview}}
	out := perform(t.Context(), func(context.Context, agent.Request) agent.Snapshot { return *s }, r, s)
	a.applyOutcome(out, time.Now())
	captureView(t, tt, "after-conversion")
	if a.page.Peek() != localPage || a.localQuery.Peek() != "" || a.localFilter.Peek() != allLocal || a.justImported.Peek() != identityKey(item.ID) || out.problem != "" {
		t.Fatal("从转换页返回后保留了旧搜索或错误定位", out.problem)
	}
	click(t, tt, "详情")
	if detail := a.localDetail.Peek(); detail == nil || !detail.cert.ID.Equal(item.ID) {
		t.Fatal("没有置顶实际导入的同域名副本")
	}
	tt.Key(0, ui.KeyEscape)
	a.navigate(convertPage)
	if a.justImported.Peek() != "" {
		t.Fatal("离开本机页后应移除临时标记")
	}
	out = perform(t.Context(), func(context.Context, agent.Request) agent.Snapshot {
		return agent.Snapshot{Local: &deploy.LocalInventory{}}
	}, r, s)
	if out.problem == "" {
		t.Fatal("缺少导入后未回读到证书的提示")
	}
	public := item
	public.HasKey = false
	out = perform(t.Context(), func(context.Context, agent.Request) agent.Snapshot {
		return agent.Snapshot{Local: &deploy.LocalInventory{Items: []deploy.LocalCertificate{public}}}
	}, r, s)
	if out.success != "" || !strings.Contains(out.problem, "私钥") {
		t.Fatal("仅回读到公有证书时未提示核对私钥状态")
	}
	out = perform(t.Context(), func(_ context.Context, req agent.Request) agent.Snapshot {
		if req.Action == "import" {
			return agent.Snapshot{StoreWarning: "记录未保存"}
		}
		return *s
	}, r, s)
	a.applyOutcome(out, time.Now())
	if a.page.Peek() != localPage || a.message.Peek() != "记录未保存" || out.imported != identityKey(item.ID) {
		t.Fatal("历史写入失败不应影响已安装证书的定位")
	}
}

// TestLocalImportScroll 在长清单底部导入公开证书，再补充同一副本的私钥，两次都应看见目标行。
func TestLocalImportScroll(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	s := a.state.Peek()
	s.Local.Items[0].HasKey = false
	for i := range 75 {
		other := s.Local.Items[0]
		other.Name = fmt.Sprintf("server-%02d.example.org", i)
		other.ID.Hash = fmt.Sprintf("%040X", i+1)
		s.Local.Items = append(s.Local.Items, other)
	}
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	for _, withKey := range []bool{false, true} {
		tt.Scroll(ui.Point{X: 440, Y: 265}, 0, 8000)
		tt.Advance(500 * time.Millisecond)
		idle := *a.state.Peek()
		a.applyOutcome(outcome{state: &idle}, time.Now())
		tt.Frame()
		visibleBox(t, tt, "查看本机证书 server-74.example.org", 900, 580)
		next := *a.state.Peek()
		inv := *next.Local
		inv.Items = append([]deploy.LocalCertificate(nil), inv.Items...)
		inv.Items[0].HasKey = withKey
		next.Local = &inv
		item := inv.Items[0]
		a.applyOutcome(outcome{state: &next, imported: identityKey(item.ID)}, time.Now())
		tt.Advance(100 * time.Millisecond)
		visibleBox(t, tt, "刚导入", 900, 580)
		click(t, tt, "查看本机证书 "+item.Name)
		if detail := a.localDetail.Peek(); detail == nil || detail.cert.HasKey != withKey || !detail.cert.ID.Equal(item.ID) {
			t.Fatal("详情没有显示本次导入的证书和私钥状态")
		}
		tt.Key(0, ui.KeyEscape)
	}
}

// TestUpdateFileNames 保证 Windows 便携版和 Linux 包始终能更新用户实际启动的文件。
func TestUpdateFileNames(t *testing.T) {
	for _, item := range []struct {
		system string // system 是构建平台。
		name   string // name 是实际启动的文件名。
		ok     bool   // ok 表示与更新包中的可执行文件名兼容。
	}{
		{"windows", "ANSSL.exe", true},
		{"windows", "anssl.EXE", true},
		{"windows", "ANSSL-0.1.0-x64.exe", false},
		{"linux", "anssl-native", true},
		{"linux", "anssl-copy", false},
		{"darwin", "ANSSL", true},
	} {
		if (updateLocationHint(item.system, item.name) == "") != item.ok {
			t.Errorf("%s 下的 %s 更新入口不正确", item.system, item.name)
		}
	}
}
