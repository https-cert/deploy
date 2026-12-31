package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/https-cert/deploy/native/internal/deploy"
	pb "github.com/https-cert/deploy/pb/deployPB"
	"google.golang.org/protobuf/encoding/protojson"
)

// blockedInventory 模拟已接收且尚在访问 IIS 的任务。
type blockedInventory struct {
	*inventoryMachine               // inventoryMachine 提供测试站点。
	entered           chan struct{} // entered 保证只在任务真正开始后才请求接管。
	finish            chan struct{} // finish 由服务端在收到忙碌响应后放行。
	once              sync.Once     // once 防止错误接纳第二个请求导致测试进程崩溃。
}

// List 等待管理员发起交接后完成查询，提前取消会导致资源发现失败。
func (m *blockedInventory) List(ctx context.Context) ([]deploy.Binding, error) {
	m.once.Do(func() { close(m.entered) })
	select {
	case <-m.finish:
		return m.inventoryMachine.List(ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// blockedSwitch 在新指纹已切换、实际握手尚未执行时接收交接请求。
type blockedSwitch struct {
	*recoveryMachine               // recoveryMachine 记录导入、切换、回滚及验证次数。
	entered          chan struct{} // entered 通知通道测试已走到最容易中断的阶段。
	finish           chan struct{} // finish 允许原任务继续验证。
}

// Switch 仅在首次成功换证后暂停，允许故障路径正常回滚。
func (m *blockedSwitch) Switch(ctx context.Context, b deploy.Binding, hash string) error {
	if err := m.recoveryMachine.Switch(ctx, b, hash); err != nil {
		return err
	}
	select {
	case <-m.entered:
		return nil
	default:
		close(m.entered)
	}
	select {
	case <-m.finish:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestDeploymentHandoff 核对接管时的真实消息顺序及落盘状态，避免只检查只读发现流程。
func TestDeploymentHandoff(t *testing.T) {
	for _, mode := range []string{"normal", "offline"} {
		t.Run(mode, func(t *testing.T) {
			a, machine, journal, msg := testDeployment(mode, true)
			m := &blockedSwitch{recoveryMachine: machine, entered: make(chan struct{}), finish: make(chan struct{})}
			a.Machine = m
			msg.ClientId = a.config.ID
			raw, err := protojson.Marshal(msg)
			if err != nil {
				t.Fatal(err)
			}
			reply := handoffRequest(t, a, string(raw), m.entered, m.finish)
			result := reply.GetExecuteResponse().GetResult()
			c, state := a.snapshot()
			if result == nil || len(c.Results) != 1 || m.downloads != 1 {
				t.Fatal("交接后任务缺失或重复执行", result, c.Results, m.downloads)
			}
			if mode == "offline" {
				if !result.GetRetryable() || c.Results[0].State != Unconfirmed || len(journal.rows) != 1 || len(state.Protected) != 2 || !slices.Equal(m.calls, []string{"import", "switch", "new", "switch", "old"}) {
					t.Fatal("回滚尚未确认时丢失证书保护", result, c.Results, m.calls)
				}
				return
			}
			if result.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || c.Results[0].State != Applied || len(c.Tasks) != 1 || len(journal.rows) != 0 || !slices.Equal(m.calls, []string{"import", "switch", "new"}) {
				t.Fatal("交接时换证未完成或发生重复写入", result, c.Results, m.calls)
			}
		})
	}
}

// TestChannelHandoff 通过回环 WebSocket 检查接管时拒接新任务、发回原结果和主动断开连接的顺序。
func TestChannelHandoff(t *testing.T) {
	a, inventory := testAgent()
	m := &blockedInventory{inventoryMachine: inventory, entered: make(chan struct{}), finish: make(chan struct{})}
	a.Machine = m
	req := handoffRequest(t, a, `{"clientId":"test-device","requestId":"first","discoverRequest":{"selector":{"provider":"PROVIDER_ANSSL_CLI","deploymentType":27},"includeResources":true}}`, m.entered, m.finish)
	if len(req.GetDiscoverResponse().GetCapability().GetResources()) != 1 {
		t.Fatal("在途查询没有正常上报", req)
	}
}

// handoffRequest 让两类在途任务经过同一 WebSocket 会话，等待原通道退出后再读取最终状态。
func handoffRequest(t *testing.T, a *Agent, body string, entered <-chan struct{}, finish chan<- struct{}) *pb.DeploymentRequest {
	t.Helper()
	handoff := make(chan struct{})
	a.Handoff = handoff
	// 测试看门狗只在卡住时取消，保留客户端实际的 70 秒预算及切换前的 30 秒检查。
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	watch := time.AfterFunc(5*time.Second, cancel)
	defer watch.Stop()
	conns := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		select {
		case conns <- conn:
		case <-ctx.Done():
			conn.CloseNow()
		}
	}))
	defer server.Close()
	stopped := make(chan struct{})
	go func() { defer close(stopped); a.runChannel(ctx, "ws"+strings.TrimPrefix(server.URL, "http")) }()
	var conn *websocket.Conn
	select {
	case conn = <-conns:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer conn.CloseNow()
	// read 核对真实序列化的响应，任务完成后立即关闭连接不能吞掉最后一次上报。
	read := func() *pb.DeploymentRequest {
		t.Helper()
		_, body, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req := new(pb.DeploymentRequest)
		if err := protojson.Unmarshal(body, req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	// send 只发测试信封，不使用外部服务或真实账号。
	send := func(body string) {
		t.Helper()
		if err := conn.Write(ctx, websocket.MessageText, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if read().GetRegister() == nil {
		t.Fatal("通道未注册")
	}
	send(`{"clientId":"test-device","register":{"protocolVersion":2}}`)
	send(body)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(handoff)
	for {
		a.mu.Lock()
		draining := a.draining
		a.mu.Unlock()
		if draining {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("未进入接管状态")
		case <-stopped:
			t.Fatal("在途任务被取消")
		case <-time.After(time.Millisecond):
		}
	}
	send(`{"clientId":"test-device","requestId":"next","executeRequest":{"selector":{"provider":"PROVIDER_ANSSL_CLI","deploymentType":27}}}`)
	req := read()
	if result := req.GetExecuteResponse().GetResult(); req.RequestId != "next" || result.GetFailureKind() != pb.FailureKind_FAILURE_KIND_BUSY || !result.GetRetryable() {
		t.Fatal("接管期间未通知重试", req)
	}
	close(finish)
	req = read()
	if req.RequestId != "first" {
		t.Fatal("在途任务没有正常上报", req)
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("通道未正常交出")
	}
	return req
}
