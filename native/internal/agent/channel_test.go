package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// inventoryMachine 仅提供资源发现，任何系统写入都应使测试失败。
type inventoryMachine struct {
	deploy.Machine                // Machine 的未实现操作在被误调用时立即失败。
	site           deploy.Binding // site 为测试中的当前 IIS 绑定。
}

// List 返回独立快照。
func (m *inventoryMachine) List(context.Context) ([]deploy.Binding, error) {
	return []deploy.Binding{m.site}, nil
}

// Inspect 用内存模拟可读的计算机证书库及 IIS 管理组件。
func (m *inventoryMachine) Inspect(context.Context) deploy.LocalInventory {
	return deploy.LocalInventory{IIS: true, Administration: true}
}

// Verify 对只读请求仅接受当前站点原指纹，不允许测试任务携带新材料。
func (m *inventoryMachine) Verify(_ context.Context, b deploy.Binding, der []byte) error {
	if len(der) > 0 || b.Hash != m.site.Hash {
		return errors.New("意外的部署核验")
	}
	return nil
}

// testAgent 装配不会访问 Windows 或外部网络的测试执行器。
func testAgent() (*Agent, *inventoryMachine) {
	m := &inventoryMachine{site: deploy.Inventory([]deploy.Binding{{State: "Started", SiteID: 5, Site: "Demo", IP: "*", Info: "*:443:example.org", Host: "example.org", Flags: 1, Port: 443, Hash: strings.Repeat("A", 40)}})[0]}
	a := New(m, Config{ID: "test-device", Key: "test-credential"}, func(Config) error { return nil }, "test", true)
	a.Journal = new(memoryJournal).store("tester")
	return a, m
}

// TestLocalConsent 验证新增目标默认不可用、授权绑定指纹、撤销和本地保存失败的行为。
func TestLocalConsent(t *testing.T) {
	a, m := testAgent()
	ctx := t.Context()
	s := &pb.DeploymentSelector{Provider: local, DeploymentType: iis, TargetRef: m.site.Ref}
	if a.discover(ctx, s, true).Resources[0].Availability != pb.DeploymentResourceAvailability_DEPLOYMENT_RESOURCE_AVAILABILITY_DISABLED {
		t.Fatal("默认授权了 IIS")
	}
	r := Request{Action: "allow", Target: openapi.Target{Kind: "iis", Ref: m.site.Ref}, Hash: m.site.Hash}
	if state := a.Handle(ctx, r); state.Error != "" || state.Allowed[m.site.Ref] != m.site.Hash {
		t.Fatal("授权失败")
	}
	c, _ := a.snapshot()
	if err := a.perform(ctx, c, s, nil); err != nil {
		t.Fatal(err)
	}
	m.site.Hash = strings.Repeat("B", 40)
	if err := a.perform(ctx, c, s, nil); err == nil {
		t.Fatal("绑定改变后仍可部署")
	}
	if state := a.Handle(ctx, r); state.Error == "" {
		t.Fatal("使用旧界面指纹获得了授权")
	}
	r.Action = "deny"
	a.Save = func(Config) error { return errors.New("private") }
	if state := a.Handle(ctx, r); state.Error == "" || len(state.Allowed) != 1 {
		t.Fatal("保存失败却变更了授权")
	}
	a.Save = func(Config) error { return nil }
	state := a.Handle(ctx, r)
	if len(state.Allowed) != 0 {
		t.Fatal("撤销授权失败")
	}
	raw, err := json.Marshal(state)
	if err != nil || strings.Contains(string(raw), c.Key) || strings.Contains(string(raw), "private") {
		t.Fatal("快照包含密钥或内部错误")
	}
}

// TestWindowsProtocol 固定当前 ANSSL 的能力编号及真实 JSON 信封行为，兼容附加字段，拒绝只有 generation 的任务。
func TestWindowsProtocol(t *testing.T) {
	if iis != 27 || store != 28 || local != 1 {
		t.Fatal("当前客户端能力编号已变化，需与部署服务联调")
	}
	fields := new(pb.DeploymentExecuteRequest).ProtoReflect().Descriptor().Fields()
	for n, name := range map[protoreflect.FieldNumber]protoreflect.Name{7: "cert_key", 8: "certificate_fingerprint", 9: "task_id"} {
		if field := fields.ByNumber(n); field == nil || field.Name() != name || field.Kind() != protoreflect.StringKind {
			t.Fatalf("执行请求字段 %d 不兼容", n)
		}
	}
	a, m, _, _ := testDeployment("", true)
	c, _ := a.snapshot()
	for _, withVersion := range []bool{false, true} {
		extra := ""
		if withVersion {
			extra = fmt.Sprintf(`,"certKey":"demo","certificateFingerprint":"%s","taskId":"18"`, strings.Repeat("f", 64))
		}
		payload := fmt.Sprintf(`{"clientId":%q,"requestId":"probe","executeRequest":{"selector":{"provider":"PROVIDER_ANSSL_CLI","deploymentType":27,"targetRef":%q},"generation":7%s}}`, c.ID, m.site.Ref, extra)
		var msg pb.DeploymentResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(payload), &msg); err != nil {
			t.Fatal(err)
		}
		reply := a.respond(t.Context(), c, &msg)
		result := reply.GetExecuteResponse().GetResult()
		if result == nil || reply.RequestId != "probe" || (result.Status == pb.DeploymentExecutionResult_STATUS_SUCCESS) != withVersion {
			t.Fatalf("协议结果错误 %v", reply)
		}
		if !withVersion && (m.downloads != 0 || len(m.calls) != 0) {
			t.Fatal("无证书版本任务触发下载或写入")
		}
	}
}

// TestExecuteEnvelope 拒绝无版本、带内联材料、无本机许可及过期会话的远程任务。
func TestExecuteEnvelope(t *testing.T) {
	a, _ := testAgent()
	ctx := t.Context()
	selector := &pb.DeploymentSelector{Provider: local, DeploymentType: store}
	msg := &pb.DeploymentResponse{RequestId: "job", Data: &pb.DeploymentResponse_ExecuteRequest{ExecuteRequest: &pb.DeploymentExecuteRequest{Selector: selector, TaskId: "1", CertKey: "cert_sample", CertificateFingerprint: strings.Repeat("1", 64)}}}
	c, _ := a.snapshot()
	if code := a.respond(ctx, c, msg).GetExecuteResponse().Result.Status; code != pb.DeploymentExecutionResult_STATUS_FAILED {
		t.Fatal("未授权远程导入")
	}
	a.Handle(ctx, Request{Action: "allow", Target: openapi.Target{Kind: "store"}})
	req := msg.GetExecuteRequest()
	req.Key = "never-echo"
	reply := a.respond(ctx, c, msg)
	if reply.RequestId != "job" || reply.GetExecuteResponse().Result.Status != pb.DeploymentExecutionResult_STATUS_FAILED || strings.Contains(reply.String(), req.Key) {
		t.Fatal("不应回显内联密钥")
	}
	req.Key = ""
	req.CertificateFingerprint = ""
	if a.respond(ctx, c, msg).GetExecuteResponse().Result.Status != pb.DeploymentExecutionResult_STATUS_FAILED {
		t.Fatal("缺少证书版本仍投递")
	}
	c.Key = "old-key"
	if a.respond(ctx, c, msg) != nil {
		t.Fatal("响应了过期会话")
	}
}

// TestSession 在回环 WebSocket 上验证注册确认、资源发现、请求关联及断线清理。
func TestSession(t *testing.T) {
	a, _ := testAgent()
	c, _ := a.snapshot()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+c.Key || r.URL.Query().Get("clientId") != c.ID || strings.Contains(r.URL.String(), c.Key) {
			done <- errors.New("握手身份错误")
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			done <- err
			return
		}
		defer conn.CloseNow()
		read := func() (*pb.DeploymentRequest, error) {
			_, body, e := conn.Read(ctx)
			if e != nil {
				return nil, e
			}
			req := new(pb.DeploymentRequest)
			if e = protojson.Unmarshal(body, req); e != nil || req.ClientId != c.ID || strings.Contains(string(body), c.Key) {
				return nil, errors.New("无效请求")
			}
			return req, nil
		}
		req, err := read()
		if err != nil || req.GetRegister().GetProtocolVersion() != 2 || len(req.GetRegister().GetCapabilities()) != 2 {
			done <- fmt.Errorf("注册失败 %v", err)
			return
		}
		for _, body := range []string{`{"clientId":"test-device","register":{"protocolVersion":2}}`, `{"clientId":"test-device","requestId":"abc","discoverRequest":{"selector":{"provider":"PROVIDER_ANSSL_CLI","deploymentType":27},"includeResources":true}}`} {
			if err = conn.Write(ctx, websocket.MessageText, []byte(body)); err != nil {
				done <- err
				return
			}
		}
		req, err = read()
		if err != nil || req.GetRequestId() != "abc" || len(req.GetDiscoverResponse().GetCapability().GetResources()) != 1 {
			done <- fmt.Errorf("发现失败 %v", err)
			return
		}
		_, s := a.snapshot()
		if !s.Online {
			done <- errors.New("注册后未显示在线")
			return
		}
		done <- nil
	}))
	defer server.Close()
	_ = a.session(ctx, c, "ws"+strings.TrimPrefix(server.URL, "http"))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, s := a.snapshot(); s.Online {
		t.Fatal("断线后未更新状态")
	}
}

// TestViewerMode 即使已保存管理员授权，普通进程也不能启动 IIS 操作或下载私钥。
func TestViewerMode(t *testing.T) {
	ctx := t.Context()
	cfg := Config{ID: "test-device", Key: "test-only", Allowed: map[string]string{"store": ""}}
	a := New(nil, cfg, nil, "test", false)
	if state := a.Handle(ctx, Request{Action: "status"}); !state.ReadOnly || state.ID != cfg.ID {
		t.Fatal("未进入查看模式")
	}
	for _, action := range []string{"allow", "deny", "save", "deploy"} {
		state := a.Handle(ctx, Request{Action: action, Target: openapi.Target{Kind: "store"}, CertKey: "cert_example"})
		if state.Error != errAdmin.Error() || len(state.Allowed) != 1 {
			t.Fatalf("%s 未被权限校验拦截", action)
		}
	}
	for _, cap := range a.registration().Capabilities {
		s := &pb.DeploymentSelector{Provider: local, DeploymentType: cap.DeploymentType}
		if cap.SupportsManualExecute || cap.SupportsTest || a.discover(ctx, s, true).ResourceStatus != pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_PERMISSION_DENIED {
			t.Fatal("向云端报告了可用的部署权限")
		}
		if err := a.perform(ctx, cfg, s, nil); !errors.Is(err, errAdmin) {
			t.Fatal("云端测试未检查权限")
		}
		if err := a.perform(ctx, cfg, s, &pb.DeploymentExecuteRequest{}); !errors.Is(err, errAdmin) {
			t.Fatal("云端任务未检查权限")
		}
	}
	empty := New(nil, Config{}, nil, "test", false)
	if result := empty.Handle(ctx, Request{Action: "refresh"}); result.Error != "" || !result.ReadOnly {
		t.Fatal("普通用户无法打开未配置界面")
	}
}

// TestShutdownWithoutCredentials 检查退出时未配置密钥的连接循环也能立即结束。
func TestShutdownWithoutCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := New(nil, Config{}, nil, "test", false)
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("桌面退出后仍在等待配置")
	}
}

// TestRefreshPreferences 验证普通权限可独立保存偏好，错误或无效输入不改变之前的配置。
func TestRefreshPreferences(t *testing.T) {
	cfg := Config{ID: "test", Key: "sample-only", Allowed: map[string]string{"store": ""}, RefreshMinutes: 999}
	saved := 0
	a := New(nil, cfg, func(next Config) error {
		saved++
		if saved > 1 {
			return errors.New("模拟写入失败")
		}
		if next.Key != cfg.Key || len(next.Allowed) != 1 || next.RefreshMinutes != 15 {
			t.Fatal("保存偏好破坏既有配置")
		}
		return nil
	}, "test", false)
	if s := a.Handle(t.Context(), Request{Action: "status"}); s.RefreshMinutes != 0 {
		t.Fatal("不应使用不合法的刷新间隔")
	}
	for _, m := range []int{15, 1, -1, 30} {
		s := a.Handle(t.Context(), Request{Action: "preferences", RefreshMinutes: m})
		if s.RefreshMinutes != 15 || (s.Error == "") != (m == 15) || len(s.Allowed) != 1 {
			t.Fatalf("间隔 %d 未正确校验或回滚", m)
		}
	}
	if saved != 2 {
		t.Fatalf("意外的保存次数 %d", saved)
	}
	for range 3 {
		a.Handle(t.Context(), Request{Action: "reconnect"})
	}
	if len(a.reload) != 1 {
		t.Fatal("离线重连请求应该合并")
	}
	<-a.reload
	a.setStatus(true, "online")
	a.Handle(t.Context(), Request{Action: "reconnect"})
	if len(a.reload) != 0 {
		t.Fatal("在线状态下不应中断已有通道")
	}
}

// TestUnlinkOnly 解除单个目标时不要求给其他旧目标重新授权，也不能同时修改开关、版本或其他关联。
func TestUnlinkOnly(t *testing.T) {
	initial := openapi.Rule{ClientID: "device", CertKey: "cert_1", Revision: "revision", Auto: false, Targets: []openapi.Target{{Kind: "iis", Ref: "iis-old", Enabled: true}, {Kind: "store", Enabled: false}, {Kind: "iis", Ref: "iis-other", Enabled: true}}}
	for i := range initial.Targets {
		next := initial
		next.Targets = append([]openapi.Target{}, initial.Targets[:i]...)
		next.Targets = append(next.Targets, initial.Targets[i+1:]...)
		if !onlyRemovedTarget(&initial, next) {
			t.Fatal("未识别合法的单项移除")
		}
		next.Auto = true
		if onlyRemovedTarget(&initial, next) {
			t.Fatal("解除关联时额外开启自动部署")
		}
		next.Auto = false
		next.Revision = "new"
		if onlyRemovedTarget(&initial, next) {
			t.Fatal("未拒绝规则版本变更")
		}
		next.Revision = initial.Revision
		next.Targets[0].Enabled = !next.Targets[0].Enabled
		if onlyRemovedTarget(&initial, next) {
			t.Fatal("错误地接受了其他目标变更")
		}
	}
}

// TestReceiptHistory 同一指纹按证书库区分，重新部署会更新记录，撤销授权不会擦除安装信息。
func TestReceiptHistory(t *testing.T) {
	a, _ := testAgent()
	c, _ := a.snapshot()
	c.Allowed["store"] = ""
	first := deploy.Identity{Store: "My", Hash: strings.Repeat("A", 40)}
	last := deploy.Identity{Store: "my", Hash: strings.ToLower(first.Hash)}
	at := time.Now().UTC()
	c.remember(first, "cert_old", at)
	c.remember(deploy.Identity{Store: "WebHosting", Hash: first.Hash}, "cert_web", at)
	c.remember(last, "cert_new", at.Add(time.Minute))
	if err := a.commit(c, ""); err != nil {
		t.Fatal(err)
	}
	s := a.Handle(t.Context(), Request{Action: "deny", Target: openapi.Target{Kind: "store"}})
	if s.Error != "" || len(s.Allowed) != 0 || len(s.Installed) != 2 || !s.Installed[0].ID.Equal(first) || s.Installed[0].CertKey != "cert_new" || s.Installed[1].CertKey != "cert_web" {
		t.Fatal("授权、同一证书的部署记录或跨库副本混淆")
	}
	s.Installed[0].CertKey = "changed"
	c, _ = a.snapshot()
	if c.Installed[0].CertKey != "cert_new" {
		t.Fatal("显示用快照修改了持久化状态")
	}
	c.Installed = make([]Receipt, 1000)
	c.remember(first, "cert_latest", at)
	if len(c.Installed) != 1000 || c.Installed[0].CertKey != "cert_latest" {
		t.Fatal("未限制本机记录的保留上限")
	}
}

// TestDisableOnly 降低部署范围时不能夹带新增、启用其他位置或修改多个目标。
func TestDisableOnly(t *testing.T) {
	before := openapi.Rule{ClientID: "device", CertKey: "cert_1", Revision: "rev", Auto: true, Targets: []openapi.Target{{Kind: "store", Enabled: true}, {Kind: "iis", Ref: "iis-1", Enabled: true}}}
	next := before
	next.Targets = append([]openapi.Target(nil), before.Targets...)
	next.Targets[1].Enabled = false
	if !onlyDisabledTarget(&before, next) || onlyDisabledTarget(nil, next) || onlyDisabledTarget(&next, before) || onlyDisabledTarget(&before, before) {
		t.Fatal("未准确识别单目标停用")
	}
	next.Targets[0].Enabled = false
	if onlyDisabledTarget(&before, next) {
		t.Fatal("允许同时修改两个目标")
	}
	next.Targets[0].Enabled = true
	next.Targets[1].Ref = "iis-2"
	if onlyDisabledTarget(&before, next) {
		t.Fatal("允许悄悄替换目标")
	}
}

// offlineMachine 在未登录时提供固定的本机公开信息，并记录站点读取次数。
type offlineMachine struct {
	inventoryMachine     // inventoryMachine 不接受写入。
	reads            int // reads 记录只有管理员才允许执行的 IIS 查询。
}

// Inspect 模拟 Windows 本地公开证书查询。
func (m *offlineMachine) Inspect(context.Context) deploy.LocalInventory {
	return deploy.LocalInventory{Administration: true, Items: []deploy.LocalCertificate{{Name: "offline.example.org"}}}
}

// List 只记录站点读取调用，不依赖真实 IIS。
func (m *offlineMachine) List(context.Context) ([]deploy.Binding, error) {
	m.reads++
	return nil, nil
}

// TestOfflineInventory 未登录也可查看公开清单，普通用户不访问 IIS 管理组件。
func TestOfflineInventory(t *testing.T) {
	for _, admin := range []bool{false, true} {
		m := &offlineMachine{}
		a := New(m, Config{}, nil, "test", admin)
		s := a.Handle(t.Context(), Request{Action: "local"})
		if s.Error != "" || s.Local == nil || len(s.Local.Items) != 1 || s.Local.Items[0].Name != "offline.example.org" || (m.reads == 1) != admin {
			t.Fatalf("本机清单与角色不符，管理员 %v", admin)
		}
	}
}
