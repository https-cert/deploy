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

// TestDeviceChannelStatus 在任务通道仍在线时切换设备开关，不能把联网误报为可接单。
func TestDeviceChannelStatus(t *testing.T) {
	a := fixtureApp()
	a.page.Set(settingsPage)
	s := *a.state.Peek()
	s.Runtime = agent.RuntimeStatus{Owner: "管理员窗口", Connected: true, DeviceKnown: true, DeviceDisabled: true, LastContact: time.Now()}
	s.DeviceDisabled = true
	a.state.Set(&s)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	if !hasControl(tt, "云端已停用设备") || hasControl(tt, "已连接，可以接收云端消息。") || hasControl(tt, "立即重连") {
		t.Fatal("云端停用时显示可接单或要求重连")
	}
	captureView(t, tt, "device-disabled")
	enabled := s
	enabled.Runtime.DeviceDisabled, enabled.DeviceDisabled = false, false
	a.state.Set(&enabled)
	if hasControl(tt, "云端已停用设备") || !hasControl(tt, "云端在线") {
		t.Fatal("云端重新启用后仍显示停用")
	}
	offline := enabled
	offline.Runtime.Connected = false
	a.state.Set(&offline)
	if !hasControl(tt, "立即重连") || hasControl(tt, "云端在线") {
		t.Fatal("最后一次通信过期后仍显示在线")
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

// TestStartupRecoveryView 模拟配置损坏、重试失败、取消重置，以及恢复后重新开放连接设置。
func TestStartupRecoveryView(t *testing.T) {
	a := newApp()
	snap := &agent.Snapshot{StartupEnabled: true, StartupRecovery: true}
	a.state.Set(snap)
	if startHidden(true, true, snap) {
		t.Fatal("恢复页面被隐藏")
	}
	reset := 0
	a.submit = func(r agent.Request) {
		out := perform(t.Context(), func(_ context.Context, req agent.Request) agent.Snapshot {
			switch req.Action {
			case "retryStartup":
				return agent.Snapshot{StartupEnabled: true, StartupRecovery: true, Error: "重试失败"}
			case "resetStartup":
				reset++
				return agent.Snapshot{}
			default:
				t.Fatalf("恢复页面发出了无关请求 %s", req.Action)
				return agent.Snapshot{}
			}
		}, r, a.state.Peek())
		a.applyOutcome(out, time.Now())
	}
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	captureView(t, tt, "service-recovery")
	_ = tt.Click(certificatesPage)
	if a.page.Peek() != settingsPage || hasControl(tt, "验证并保存") {
		t.Fatal("损坏配置时仍可编辑账号")
	}
	click(t, tt, "重新检测配置")
	if a.message.Peek() == "" || !a.state.Peek().StartupRecovery {
		t.Fatal("故障提示丢失")
	}
	click(t, tt, "备份并关闭服务")
	tt.Key(0, ui.KeyEscape)
	if reset != 0 || a.pending.Peek() != nil {
		t.Fatal("取消导致配置被重置")
	}
	click(t, tt, "备份并关闭服务")
	click(t, tt, "确认备份并关闭")
	if reset != 1 || a.state.Peek().StartupEnabled || !hasControl(tt, "验证并保存") {
		t.Fatal("未恢复账号配置界面")
	}
	captureView(t, tt, "service-reset")
}

// TestServiceRepairView 修复服务需要确认，失败时界面保留原版本和已载入的证书。
func TestServiceRepairView(t *testing.T) {
	a := fixtureApp()
	a.page.Set(settingsPage)
	snap := *a.state.Peek()
	snap.StartupEnabled = true
	snap.StartupProblem = "后台服务未运行，请以管理员身份修复。"
	snap.StartupVersion = "0.0.9"
	a.state.Set(&snap)
	calls := 0
	a.submit = func(r agent.Request) {
		out := perform(t.Context(), func(_ context.Context, req agent.Request) agent.Snapshot {
			if req.Action != "repairStartup" {
				t.Fatal(req.Action)
			}
			calls++
			if calls == 1 {
				return agent.Snapshot{StartupEnabled: true, StartupProblem: snap.StartupProblem, StartupVersion: snap.StartupVersion, Error: "模拟修复失败"}
			}
			return agent.Snapshot{StartupEnabled: true, StartupVersion: "0.1.0"}
		}, r, a.state.Peek())
		a.applyOutcome(out, time.Now())
	}
	tt := ui.NewTester(a.view, 1080, 860)
	defer tt.Close()
	captureView(t, tt, "service-repair")
	click(t, tt, "修复服务")
	if calls != 0 {
		t.Fatal("未确认即修复")
	}
	click(t, tt, "确认修复服务")
	if a.message.Peek() == "" || a.state.Peek().StartupVersion != "0.0.9" {
		t.Fatal("错误覆盖服务状态")
	}
	click(t, tt, "修复服务")
	click(t, tt, "确认修复服务")
	if got := a.state.Peek(); calls != 2 || got.StartupProblem != "" || got.StartupVersion != "0.1.0" || len(got.Certs) == 0 {
		t.Fatal("服务修复后状态不正确")
	}
	captureView(t, tt, "service-updated")
}

// TestDiagnosticPreview 在最小窗口中检查预览、取消与显式导出，避免无账号时隐藏诊断入口。
func TestDiagnosticPreview(t *testing.T) {
	a := newApp()
	preview := &agent.DiagnosticReport{}
	a.diagnose = func() { a.report.Set(preview) }
	saved := 0
	a.saveReport = func(got *agent.DiagnosticReport) {
		if got != preview {
			t.Fatal("导出对象与预览不一致")
		}
		saved++
	}
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "检查环境")
	if !a.modalOpen() || !hasControl(tt, "保存诊断包") {
		t.Fatal("未打开诊断预览")
	}
	tt.Key(0, ui.KeyEscape)
	if a.modalOpen() || saved != 0 {
		t.Fatal("取消时仍保存报告")
	}
	click(t, tt, "检查环境")
	click(t, tt, "保存诊断包")
	if saved != 1 {
		t.Fatal("导出次数不正确")
	}
}
