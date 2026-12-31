package management

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// localMachine 模拟只读证书库，未实现的写入方法会在误调用时使测试失败。
type localMachine struct {
	deploy.Machine                           // Machine 不应执行真正的导入或绑定。
	list           []deploy.LocalCertificate // list 是本次测试的证书清单。
}

// Inspect 只返回本机证书，不依赖测试主机的操作系统。
func (m localMachine) Inspect(context.Context) deploy.LocalInventory {
	return deploy.LocalInventory{Items: m.list}
}

// References 让第二个副本处于已引用状态，验证部分失败也保留整批结果。
func (m localMachine) References(context.Context) ([]deploy.Identity, []deploy.Identity, error) {
	return []deploy.Identity{m.list[1].ID}, nil, nil
}

// TestCommandInput 保证非法输入在打开用户配置前失败，不回显原文或访问凭据。
func TestCommandInput(t *testing.T) {
	for _, c := range []struct {
		args []string // args 为管理子命令及误传的附加参数。
		raw  string   // raw 涵盖损坏、重复、未知和超限输入。
	}{
		{nil, ""}, {[]string{"deploy", "secret"}, ""},
		{[]string{"connect"}, `{"accessKey":"secret","accessKey":"duplicate"}`},
		{[]string{"connect"}, `{"accessKey":"secret","unknown":false}`},
		{[]string{"connect"}, `{"accessKey":"secret","AccessKey":"other"}`},
		{[]string{"connect"}, `{"access_key":"secret","accessKey":"other"}`},
		{[]string{"batch-remove"}, `{"items":[{"Store":"My","store":"WebHosting","Hash":"secret"}]}`},
		{[]string{"endpoint-preview"}, `{"service":{"kind":"winrm"},"authorization":"secret"}`},
		{[]string{"endpoint-authorize"}, `{"service":{"kind":"http-sys"},"confirmation":"secret"}`},
		{[]string{"endpoint-apply"}, `{"authorization":"secret","service":{"kind":"ftps"}}`},
		{[]string{"endpoint-revoke"}, `{"authorization":"secret","confirmation":"other"}`},
		{[]string{"grant"}, `{"target":"store","accessKey":"secret"}`},
		{[]string{"grant"}, `{"target":"iis-1","current":"secret"}`},
		{[]string{"deploy-local"}, `{"target":"store"}`},
		{[]string{"close"}, `{"operation":"a"}`},
		{[]string{"window"}, `{"window":{"enabled":true,"start":10,"end":10}}`},
		{[]string{"export"}, `{"path":"secret.zip"}`},
		{[]string{"batch-remove"}, `{"items":[]}`},
		{[]string{"connect"}, strings.Repeat("secret", 24000)},
	} {
		var out bytes.Buffer
		code := dispatch(t.Context(), "test", c.args, strings.NewReader(c.raw), &out, func(string, bool) (*agent.Agent, error) {
			t.Fatalf("无效命令 %v 在参数检查阶段打开了配置", c.args)
			return nil, os.ErrPermission
		})
		if code != badInput || strings.Contains(out.String(), "secret") || !jsontext.Value(out.Bytes()).IsValid() {
			t.Fatalf("命令 %v 未安全拒绝参数", c.args)
		}
	}
}

// TestHealthStatus 同时核对服务运行、接单方通信与设备开关，过期不能沿用上次正常结果。
func TestHealthStatus(t *testing.T) {
	for _, c := range []struct {
		name     string        // name 说明影响健康状态的条件。
		offline  bool          // offline 模拟服务在运行但通道离线。
		disabled bool          // disabled 表示云端显式停用。
		unknown  bool          // unknown 表示尚未与支持设备开关的服务协商。
		stale    bool          // stale 表示上次采样超时。
		contact  time.Duration // contact 模拟最后一次真实通信与采样之间的时差。
		missing  bool          // missing 模拟旧版只记录联网标记的状态。
		want     int           // want 为脚本应获取的退出码。
	}{
		{name: "正常", want: success},
		{name: "断线", offline: true, want: unhealthy},
		{name: "停用", disabled: true, want: unhealthy},
		{name: "未知", unknown: true, want: unhealthy},
		{name: "过期", stale: true, want: unhealthy},
		{name: "联网标记已过心跳期限", contact: -time.Minute, want: unhealthy},
		{name: "上次通信在未来", contact: time.Minute, want: unhealthy},
		{name: "没有通信记录", missing: true, want: unhealthy},
	} {
		t.Run(c.name, func(t *testing.T) {
			sample := time.Now()
			if c.stale {
				sample = sample.Add(-time.Minute)
			}
			runtime := agent.RuntimeStatus{Owner: "Windows 服务", Sampled: sample, Connected: !c.offline, DeviceKnown: !c.unknown, DeviceDisabled: c.disabled}
			if !c.missing {
				runtime.LastContact = sample.Add(c.contact)
			}
			released := false
			// open 模拟已提升的观察者，不能把查询进程显示成接单方。
			open := func(version string, observer bool) (*agent.Agent, error) {
				if !observer {
					t.Fatal("只读命令接管服务")
				}
				a := agent.New(nil, agent.Config{Key: "secret", ID: "private-device"}, nil, version, true)
				a.Observer = observer
				a.Startup = &agent.Startup{ServiceState: agent.ServiceState{Enabled: true, Running: true, Runtime: runtime}, Close: func() { released = true }}
				return a, nil
			}
			var out bytes.Buffer
			got := dispatch(t.Context(), "test", []string{"health"}, nil, &out, open)
			var reply response
			if got != c.want || !released || json.Unmarshal(out.Bytes(), &reply) != nil || reply.Code != got || strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "private-device") {
				t.Fatal(got, out.String())
			}
			if c.stale && strings.Contains(out.String(), "Windows 服务") {
				t.Fatal("过期的接单方不能沿用")
			}
		})
	}
}

// TestCommandExitCodes 确保错误来源可供调度程序区分，底层报错不能作为原文泄露。
func TestCommandExitCodes(t *testing.T) {
	for err, want := range map[error]int{os.ErrPermission: permission, errors.ErrUnsupported: unsupported, errors.New("secret"): failed} {
		var out bytes.Buffer
		code := dispatch(t.Context(), "test", []string{"migrate"}, nil, &out, func(string, bool) (*agent.Agent, error) { return nil, err })
		if code != want || strings.Contains(out.String(), "secret") {
			t.Fatal(code, out.String())
		}
	}
}

// TestBatchCommand 检查选择顺序、重复项、过时选择和实际引用造成的部分成功。
func TestBatchCommand(t *testing.T) {
	first := deploy.Identity{Store: "My", Hash: strings.Repeat("A", 40)}
	second := deploy.Identity{Store: "WebHosting", Hash: first.Hash}
	machine := localMachine{list: []deploy.LocalCertificate{
		{ID: first, Name: "one", Website: true, DER: []byte("secret")},
		{ID: second, Name: "two", Website: true, DER: []byte("secret")},
	}}
	// open 仅提供读取保护记录所需的锁，额外断言只读检查没有写入。
	open := func(version string, observer bool) (*agent.Agent, error) {
		a := agent.New(machine, agent.Config{LocalOnly: true}, nil, version, true)
		a.Observer = observer
		a.Journal = &agent.JournalStore{Owner: "test", Lock: func() (func(), error) { return func() {}, nil }, Read: func() (agent.JournalData, error) { return agent.JournalData{}, nil },
			Write: func(agent.JournalData) error { t.Fatal("只读检查不得修改恢复记录"); return nil }}
		return a, nil
	}
	var out bytes.Buffer
	if code := dispatch(t.Context(), "test", []string{"inventory"}, nil, &out, open); code != success || strings.Contains(out.String(), "c2VjcmV0") {
		t.Fatal(code, out.String())
	}
	for _, c := range []struct {
		items []deploy.Identity // items 使用清单上的完整副本身份，大小写可不同。
		want  int               // want 标记能否完成逐项检查。
	}{
		{[]deploy.Identity{first}, success},
		{[]deploy.Identity{second, first}, partial},
		{[]deploy.Identity{first, {Store: "my", Hash: strings.ToLower(first.Hash)}}, badInput},
		{[]deploy.Identity{{Store: "My", Hash: strings.Repeat("0", 40)}}, badInput},
	} {
		out.Reset()
		raw, err := json.Marshal(map[string]any{"items": c.items})
		if err != nil {
			t.Fatal(err)
		}
		code := dispatch(t.Context(), "test", []string{"batch-check"}, bytes.NewReader(raw), &out, open)
		if code != c.want || code == partial && strings.Count(out.String(), `"Done"`) != 2 {
			t.Fatal(code, out.String())
		}
	}
}
