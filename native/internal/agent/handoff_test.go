package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// TestChannelHandoff 通过回环 WebSocket 检查接管时拒接新任务、发回原结果和主动断开连接的顺序。
func TestChannelHandoff(t *testing.T) {
	a, inventory := testAgent()
	m := &blockedInventory{inventoryMachine: inventory, entered: make(chan struct{}), finish: make(chan struct{})}
	a.Machine = m
	handoff := make(chan struct{})
	a.Handoff = handoff
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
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
	send(`{"clientId":"test-device","requestId":"first","discoverRequest":{"selector":{"provider":"PROVIDER_ANSSL_CLI","deploymentType":27},"includeResources":true}}`)
	select {
	case <-m.entered:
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
	close(m.finish)
	req = read()
	if req.RequestId != "first" || len(req.GetDiscoverResponse().GetCapability().GetResources()) != 1 {
		t.Fatal("在途任务没有正常上报", req)
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("通道未正常交出")
	}
}
