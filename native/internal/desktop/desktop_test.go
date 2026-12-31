package desktop

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"strings"
	"testing"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/apptest"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// TestMain 用 MyGo 模拟桌面运行生命周期测试，不能触碰真实托盘和登录项。
func TestMain(m *testing.M) { os.Exit(apptest.Run(m)) }

// TestBrandImage 验证桌面版使用高清图标，盾牌不能透出桌面壁纸，圆形图标四角需保留透明。
func TestBrandImage(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(trayIcon))
	if err != nil || brandError != nil {
		t.Fatalf("ANSSL 品牌图标无效: %v, %v", err, brandError)
	}
	if img.Bounds().Dx() != 1024 || img.Bounds().Dy() != 1024 {
		t.Fatal("应用图标应为 1024 × 1024", img.Bounds())
	}
	r, g, b, a := img.At(512, 315).RGBA()
	_, _, _, corner := img.At(0, 0).RGBA()
	if r != 0xffff || g != 0xffff || b != 0xffff || a != 0xffff || corner != 0 {
		t.Fatal("请保留盾牌的白色衬底和图标四角的透明区域")
	}
}

// TestTrayLifecycle 在模拟桌面创建正式窗口，验证隐藏、唤醒、显式退出及输入清理。
func TestTrayLifecycle(t *testing.T) {
	apptest.Reset()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	mygo.App.WhenReady(func() {
		defer close(done)
		a := newApp()
		d := &desktop{model: a, worker: agent.New(nil, agent.Config{}, nil, "test", false)}
		d.ready(ctx, false)
		defer func() {
			cancel()
			d.window.Destroy()
			if d.tray != nil {
				d.tray.Destroy()
			}
			d.jobs.Wait()
		}()
		if d.tray == nil || !a.tray || !d.tray.Visible() {
			t.Error("未建立托盘图标")
			return
		}
		d.show()
		a.key.Set("sample-only")
		a.pending.Set(&confirmation{text: "测试"})
		d.window.Close()
		if d.window.IsDestroyed() || d.window.IsVisible() || a.key.Peek() != "" || a.pending.Peek() != nil || ctx.Err() != nil {
			t.Error("关闭窗口应只隐藏并丢弃未确认的操作")
			return
		}
		d.show()
		d.show()
		if !d.window.IsVisible() || len(apptest.Windows()) != 1 {
			t.Error("重复打开没有复用原窗口")
		}
		d.quitting = true
		d.window.Close()
		if !d.window.IsDestroyed() {
			t.Error("退出时仍被托盘拦截")
		}
	})
	<-done
}

// TestStartupModes 避免登录后尚未配置、缺少权限或没有托盘时窗口不可见。
func TestStartupModes(t *testing.T) {
	configured := &agent.Snapshot{ID: "test-device"}
	if !startHidden(true, true, configured) || startHidden(false, true, configured) || startHidden(true, false, configured) || startHidden(true, true, &agent.Snapshot{}) {
		t.Fatal("错误的登录启动模式")
	}
	configured.ReadOnly = true
	configured.Allowed = map[string]string{"store": ""}
	if startHidden(true, true, configured) {
		t.Fatal("缺少已授权任务所需权限时不应静默隐藏")
	}
	called := 0
	wait := func(pid uint32) error {
		called++
		if pid != 789123 {
			t.Fatal("等待了错误的进程")
		}
		return nil
	}
	for _, args := range [][]string{{"--service"}, {"--install-service"}, {"--remove-service"}, {"--wait-for=0"}, {"--wait-for=-1"}, {"--wait-for=1", "extra"}} {
		if waitForPrevious(args, wait) == nil {
			t.Errorf("接受了无效参数 %q", args)
		}
	}
	if waitForPrevious(nil, wait) != nil || waitForPrevious([]string{"--wait-for=789123"}, wait) != nil || called != 1 {
		t.Fatal("未正确处理启动交接")
	}
}

// TestViewerSettings 验证登录选项只由点击改变，失败时保留上一次状态，查看模式不允许部署。
func TestViewerSettings(t *testing.T) {
	a := newApp()
	a.tray = true
	a.state.Set(&agent.Snapshot{ReadOnly: true, ID: "test-device", Status: "已连接 ANSSL", Online: true, Certs: []openapi.Certificate{{Key: "cert_example", Domain: "example.org"}}})
	restarts := 0
	a.restart = func() { restarts++ }
	calls := 0
	a.setLogin = func(enabled bool) error {
		calls++
		if calls == 2 {
			return errors.New("blocked")
		}
		return mygo.App.SetOpenAtLogin(enabled)
	}
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	if path := os.Getenv("ANSSL_TEST_SETTINGS_SCREENSHOT"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := png.Encode(f, tt.Image()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 0 || strings.Contains(strings.Join(tt.Texts(), ""), "安装或启动服务") {
		t.Fatal("仍然依赖服务或修改了默认登录项")
	}
	click(t, tt, "开启登录启动")
	if !mygo.App.OpenAtLogin() || !a.login.Peek() {
		t.Fatal("没有开启登录启动")
	}
	click(t, tt, "关闭登录启动")
	if !a.login.Peek() || a.message.Peek() == "" {
		t.Fatal("登录启动项写入失败却显示成功")
	}
	click(t, tt, "关闭登录启动")
	if a.login.Peek() || mygo.App.OpenAtLogin() {
		t.Fatal("没有关闭登录启动")
	}
	click(t, tt, "云端证书")
	click(t, tt, "选择部署目标")
	if strings.Contains(strings.Join(tt.Texts(), ""), "本机部署") {
		t.Fatal("查看模式显示了部署操作")
	}
	click(t, tt, "以管理员身份重启")
	if restarts != 1 {
		t.Fatal("未发起用户点击的管理员重启")
	}
	if issues := append(tt.Untracked(), tt.StaticEffects()...); len(issues) > 0 {
		t.Errorf("非响应式读取 %v", issues)
	}
}

// TestInProcessResult 拒绝错误密钥时保持原有列表，成功后独立呈现 IIS 刷新错误。
func TestInProcessResult(t *testing.T) {
	before := &agent.Snapshot{ID: "original", Certs: []openapi.Certificate{{Key: "cert_original"}}}
	calls := 0
	handle := func(_ context.Context, r agent.Request) agent.Snapshot {
		calls++
		if r.Action == "refresh" {
			return agent.Snapshot{ID: "new", Error: "IIS 刷新失败"}
		}
		if r.Key == "bad" {
			return agent.Snapshot{Error: "验证失败"}
		}
		return agent.Snapshot{ID: "new"}
	}
	out := perform(t.Context(), handle, agent.Request{Action: "connect", Key: "bad"}, before)
	if out.connected || out.problem != "验证失败" || out.state != before || calls != 1 {
		t.Fatal("密钥验证失败却改变了账号或额外发起请求")
	}
	out = perform(t.Context(), handle, agent.Request{Action: "connect", Key: "sample-only"}, before)
	if !out.connected || out.success == "" || !strings.Contains(out.problem, "IIS 刷新失败") || out.state.ID != "new" || calls != 3 {
		t.Fatal("刷新失败掩盖了密钥验证结果")
	}
	// 证书库部署只核实机器副本。只有 IIS 流程完成实际握手后才能报告 HTTPS 已生效。
	for kind, expected := range map[string]string{"store": "证书和私钥", "iis": "本机 HTTPS"} {
		r := agent.Request{Action: "deploy", Target: openapi.Target{Kind: kind}}
		out = perform(t.Context(), handle, r, before)
		if !strings.Contains(out.success, expected) || !strings.Contains(out.problem, "IIS 刷新失败") {
			t.Fatal("部署结果与选择的目标不一致", kind, out.success, out.problem)
		}
		r.Key = "bad"
		if out = perform(t.Context(), handle, r, before); out.success != "" || !strings.Contains(out.problem, "验证失败") {
			t.Fatal("部署失败时错误报告成功")
		}
	}
}
