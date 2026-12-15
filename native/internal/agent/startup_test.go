package agent

import (
	"context"
	"errors"
	"testing"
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
			a.Startup = &Startup{Enabled: tc.initial, Change: func(_ context.Context, on bool, current Config) (bool, error) {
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
