package desktop

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// TestStartupSettings 模拟开关、取消、失败、重试与关闭。所有系统操作由内存替身处理。
func TestStartupSettings(t *testing.T) {
	a := fixtureApp()
	a.page.Set(settingsPage)
	calls := 0
	a.submit = func(r agent.Request) {
		before := a.state.Peek()
		out := perform(t.Context(), func(_ context.Context, req agent.Request) agent.Snapshot {
			calls++
			if req.Action == "enableStartup" {
				if calls == 1 {
					return agent.Snapshot{Error: "模拟安装失败"}
				}
				return agent.Snapshot{StartupEnabled: true}
			}
			if req.Action != "disableStartup" {
				t.Fatalf("不应发起额外请求 %q", req.Action)
			}
			return agent.Snapshot{}
		}, r, before)
		a.applyOutcome(out, time.Now())
	}
	tt := ui.NewTester(a.view, 1080, 820)
	defer tt.Close()
	click(t, tt, "启用开机自动部署")
	if a.pending.Peek() == nil || calls != 0 {
		t.Fatal("点击开关未确认即修改服务")
	}
	tt.Key(0, ui.KeyEscape)
	click(t, tt, "启用开机自动部署")
	click(t, tt, "开启自动部署服务")
	if a.state.Peek().StartupEnabled || a.message.Peek() == "" || calls != 1 {
		t.Fatal("安装失败后没有恢复系统状态")
	}
	click(t, tt, "启用开机自动部署")
	click(t, tt, "开启自动部署服务")
	if !a.state.Peek().StartupEnabled || len(a.state.Peek().Certs) == 0 || a.login.Peek() || calls != 2 {
		t.Fatal("开机服务影响了登录项或既有证书列表")
	}
	captureView(t, tt, "startup")
	click(t, tt, "停用开机自动部署")
	click(t, tt, "关闭自动部署服务")
	if a.state.Peek().StartupEnabled || calls != 3 {
		t.Fatal("未正确关闭开机服务")
	}
	if issues := append(tt.Untracked(), tt.StaticEffects()...); len(issues) != 0 {
		t.Errorf("非响应式读取 %v", issues)
	}
}

// TestStartupViewer 登录后普通窗口只提示管理员接管，不能修改后台凭据或创建第二个设备。
func TestStartupViewer(t *testing.T) {
	a := newApp()
	s := &agent.Snapshot{ReadOnly: true, StartupEnabled: true}
	a.state.Set(s)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	if !startHidden(true, true, s) || hasControl(tt, "验证并保存") || !strings.Contains(strings.Join(tt.Texts(), ""), "已配置开机自动部署") {
		t.Fatal("未正确识别已有开机服务")
	}
	_ = tt.Click("停用开机自动部署")
	if a.pending.Peek() != nil {
		t.Fatal("普通窗口可以请求移除服务")
	}
}
