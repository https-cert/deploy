package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestStartupSwitch 确认权限、配置、写锁和回滚均在执行器侧校验，窗口状态不能授予权限。
func TestStartupSwitch(t *testing.T) {
	cfg := Config{ID: "test", Key: "sample-only", Allowed: map[string]string{"site": "original"}}
	tests := []struct {
		name      string // name 标明需要验证的边界。
		admin     bool   // admin 来自测试执行器的权限，不由请求提供。
		empty     bool   // empty 模拟未连接的用户。
		busy      bool   // busy 模拟正在部署的后台任务。
		initial   bool   // initial 是已登记的系统状态。
		enable    bool   // enable 是请求值。
		fail      bool   // fail 模拟系统调用失败。
		applied   bool   // applied 代表平台已完成登记或移除。
		wantCall  bool   // wantCall 表示允许接触系统服务。
		wantError bool   // wantError 检查窗口是否收到明确错误。
	}{
		{name: "普通用户", enable: true, wantError: true},
		{name: "未连接", admin: true, empty: true, enable: true, wantError: true},
		{name: "正在写入", admin: true, busy: true, enable: true, wantError: true},
		{name: "重复开启", admin: true, initial: true, enable: true},
		{name: "首次开启", admin: true, enable: true, applied: true, wantCall: true},
		{name: "安装失败", admin: true, enable: true, fail: true, wantCall: true, wantError: true},
		{name: "移除失败", admin: true, initial: true, fail: true, wantCall: true, wantError: true},
		{name: "移除完成", admin: true, initial: true, applied: true, wantCall: true},
		{name: "移除后清理失败", admin: true, initial: true, applied: true, fail: true, wantCall: true, wantError: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := cfg
			if tc.empty {
				input = Config{}
			}
			a := New(nil, input, nil, "test", tc.admin)
			called := false
			a.Startup = &Startup{ServiceState: ServiceState{Enabled: tc.initial}, Change: func(_ context.Context, on bool, current Config) (bool, error) {
				if called || on != tc.enable || current.Key != cfg.Key || current.Allowed["site"] != "original" {
					t.Fatal("服务参数与确认时配置不匹配")
				}
				called = true
				current.Allowed["site"] = "changed"
				var err error
				if tc.fail {
					err = errors.New("模拟系统错误")
				}
				if tc.applied {
					return on, err
				}
				return tc.initial, err
			}}
			if tc.busy {
				a.write.Lock()
				defer a.write.Unlock()
			}
			action := "disableStartup"
			if tc.enable {
				action = "enableStartup"
			}
			s := a.Handle(t.Context(), Request{Action: action})
			want := tc.initial
			if tc.applied {
				want = tc.enable
			}
			if called != tc.wantCall || (s.Error != "") != tc.wantError || s.StartupEnabled != want || !tc.empty && s.Allowed["site"] != "original" {
				t.Fatalf("开关状态错误，调用 %v，生效 %v，错误 %q", called, s.StartupEnabled, s.Error)
			}
		})
	}
}

// TestStartupMaintenance 确保服务状态轮询和修复不变更账号，并验证受限恢复模式的退出条件。
func TestStartupMaintenance(t *testing.T) {
	a, _ := testAgent()
	state := ServiceState{Enabled: true, Version: "0.1.0"}
	checks, repairs := 0, 0
	a.Startup = &Startup{ServiceState: state, Check: func() (ServiceState, error) {
		checks++
		return state, nil
	}, Repair: func(context.Context) error {
		repairs++
		state.Problem = ""
		state.Version = "0.2.0"
		return nil
	}}
	state.Problem = "服务已退出"
	a.PollStartup()
	status := a.Handle(t.Context(), Request{Action: "status"})
	if checks != 1 || status.StartupProblem == "" || status.StartupVersion != "0.1.0" {
		t.Fatal("未检测到服务异常")
	}
	a.write.Lock()
	a.PollStartup()
	r := a.Handle(t.Context(), Request{Action: "repairStartup"})
	a.write.Unlock()
	if repairs != 0 || checks != 1 || r.Error == "" {
		t.Fatal("维护与部署并发")
	}
	r = a.Handle(t.Context(), Request{Action: "repairStartup"})
	if repairs != 1 || r.Error != "" || r.ID != status.ID || r.StartupProblem != "" || r.StartupVersion != "0.2.0" {
		t.Fatal("服务未成功恢复")
	}
	a.elevated = false
	if s := a.Handle(t.Context(), Request{Action: "repairStartup"}); s.Error == "" || repairs != 1 {
		t.Fatal("普通窗口可修复服务")
	}
}

// TestStartupObservationLost 查询失败或外部移除服务后，撤销上轮进程和通信状态，恢复查询后再显示。
func TestStartupObservationLost(t *testing.T) {
	a := New(nil, Config{}, nil, "test", false)
	now := time.Now()
	running := ServiceState{Enabled: true, Running: true, Version: "0.1.0",
		Runtime: RuntimeStatus{Owner: "Windows 服务", Sampled: now, LastContact: now, Connected: true}}
	state := running
	var failure error
	a.Startup = &Startup{ServiceState: running, Check: func() (ServiceState, error) { return state, failure }}
	for _, err := range []error{errors.New("暂时无法访问服务管理器"), nil} {
		state, failure = ServiceState{}, err
		a.PollStartup()
		s := a.Handle(t.Context(), Request{Action: "status"})
		if !s.StartupEnabled || s.ServiceRunning || s.Runtime.Owner != "" || s.StartupProblem == "" {
			t.Fatalf("已无法核实服务，仍显示上次的运行状态 %#v", s.Runtime)
		}
		state, failure = running, nil
		a.PollStartup()
		s = a.Handle(t.Context(), Request{Action: "status"})
		if !s.ServiceRunning || !s.Runtime.Connected || s.StartupProblem != "" {
			t.Fatal("服务查询恢复后仍展示错误")
		}
	}
}

// TestRecoveryMode 配置损坏时禁止覆盖、验证新账号或静默移除服务。恢复后拒绝过期重置请求。
func TestRecoveryMode(t *testing.T) {
	worker := New(nil, Config{}, nil, "test", true)
	resets := 0
	worker.Startup = &Startup{
		ServiceState: ServiceState{Enabled: true}, Recovery: true,
		Load:  func() (Config, error) { return Config{}, errors.New("仍不可读") },
		Reset: func(context.Context) (bool, error) { resets++; return true, errors.New("备份失败") },
	}
	for _, action := range []string{"disableStartup", "enableStartup", "connect", "repairStartup", "import", "retryStartup", "resetStartup"} {
		s := worker.Handle(t.Context(), Request{Action: action})
		if !s.StartupEnabled || !s.StartupRecovery || s.Error == "" {
			t.Fatal("恢复模式被提前解除", action)
		}
	}
	worker.Startup.Load = func() (Config, error) {
		return Config{ID: "restored", Key: "test", Allowed: map[string]string{"store": ""}}, nil
	}
	s := worker.Handle(t.Context(), Request{Action: "retryStartup"})
	if s.Error != "" || s.ID != "restored" || s.StartupRecovery || len(s.Allowed) != 1 {
		t.Fatal("未重新载入服务身份和授权")
	}
	if s := worker.Handle(t.Context(), Request{Action: "resetStartup"}); s.Error == "" || resets != 1 {
		t.Fatal("过期确认触发重置")
	}
}
