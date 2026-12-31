package agent

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
)

// testReports 模拟已认证的设备查询和回执，测试不依赖外部服务。
type testReports struct {
	device      openapi.DeviceStatus // device 控制旧服务、停用与能力协商。
	decision    string               // decision 是下次收件决策，空值模拟丢失响应。
	afterReport func()               // afterReport 在响应返回前模拟设备配置发生变化。
	reports     []openapi.TaskReport // reports 只应包含已落盘的原始任务版本。
}

// Device 返回模拟设备当前开关。
func (api *testReports) Device(context.Context, string) (openapi.DeviceStatus, error) {
	return api.device, nil
}

// Report 先记录发送再模拟中断，以覆盖服务端已收到但客户端未获应答的路径。
func (api *testReports) Report(_ context.Context, _ string, r openapi.TaskReport) (string, error) {
	api.reports = append(api.reports, r)
	if api.afterReport != nil {
		api.afterReport()
	}
	if api.decision == "" {
		return "", errors.New("响应丢失")
	}
	return api.decision, nil
}

// TestReportAfterRecovery 模拟任务首次未确认、恢复时重新上线、响应丢失、重复送达与重启。
func TestReportAfterRecovery(t *testing.T) {
	a, m, j, msg := testDeployment("offline", true)
	session, _ := a.snapshot()
	if !slices.Contains(a.registration().Features, openapi.ReceiptFeature) {
		t.Fatal("管理员未声明补报")
	}
	reply := a.respond(t.Context(), session, msg)
	req := msg.GetExecuteRequest()
	a.receiptReply(session, req, reply)
	if got := reply.GetExecuteResponse().GetResult().GetProviderRequestId(); got != "anssl-win/v1/18/pending" {
		t.Fatalf("首次待核验遗漏回执 %q", got)
	}
	progress := new(reportProgress)
	api := &testReports{device: openapi.DeviceStatus{ID: session.ID, Enabled: new(true)}, decision: "accepted"}
	a.syncReports(t.Context(), session, api, progress)
	api.device.Protocol = openapi.ReceiptFeature
	api.device.Enabled = new(false)
	a.syncReports(t.Context(), session, api, progress)
	_, s := a.snapshot()
	if len(api.reports) != 0 || !s.DeviceDisabled || !s.Runtime.DeviceDisabled || !s.Runtime.DeviceKnown {
		t.Fatal("未协商或已停用仍提交结果")
	}
	if a.runtimeLocked(time.Now().Add(3 * time.Minute)).DeviceKnown {
		t.Fatal("设备开关已过期")
	}
	api.device.Enabled = new(true)
	a.syncReports(t.Context(), session, api, progress)
	a.syncReports(t.Context(), session, api, progress)
	if len(api.reports) != 1 || api.reports[0].State != "pending" || api.reports[0].Digest != req.CertificateFingerprint {
		t.Fatal(api.reports)
	}
	// 模拟重启。原设备重新核对已经生效的站点，核验只读。
	cfg, _ := a.snapshot()
	a = New(m, cfg, func(Config) error { return nil }, "test", true)
	a.Journal = j.store("admin")
	m.mode = ""
	m.site.Hash, m.site.BoundHash = strings.Repeat("B", 40), strings.Repeat("B", 40)
	m.calls = nil
	a.retryRecords(t.Context())
	if !slices.Equal(m.calls, []string{"new"}) || len(j.rows) != 0 {
		t.Fatal("恢复期间重复写入", m.calls)
	}
	api.decision = ""
	a.syncReports(t.Context(), session, api, progress)
	api.decision = "retry"
	a.syncReports(t.Context(), session, api, progress)
	if len(a.currentReports(session)) != 1 {
		t.Fatal("响应不明时丢弃了原任务")
	}
	api.decision = "duplicate"
	a.syncReports(t.Context(), session, api, progress)
	a.syncReports(t.Context(), session, api, progress)
	cfg, _ = a.snapshot()
	if len(api.reports) != 4 || api.reports[1].State != "applied" || api.reports[1] != api.reports[3] || len(cfg.Tasks) != 1 || !cfg.Tasks[0].Reported || m.downloads != 1 {
		t.Fatal("重连未按原任务补报或重复下载", api.reports)
	}
}

// TestReportScope 保证其他凭据、尚未保存的结果和错误的任务版本不会对外发送。
func TestReportScope(t *testing.T) {
	a, _, _, msg := testDeployment("offline", true)
	session, _ := a.snapshot()
	reply := a.respond(t.Context(), session, msg)
	req := msg.GetExecuteRequest()
	req.TaskId = "19"
	a.receiptReply(session, req, reply)
	if reply.GetExecuteResponse().GetResult().GetProviderRequestId() != "" {
		t.Fatal("使用了其他任务的回执")
	}
	other := session
	other.AccountScope = "different"
	if len(a.currentReports(other)) > 0 {
		t.Fatal("跨账号提交任务")
	}
	a.unsaved = true
	if len(a.currentReports(session)) > 0 {
		t.Fatal("落盘前提交结果")
	}
	a.elevated = false
	if slices.Contains(a.registration().Features, openapi.ReceiptFeature) {
		t.Fatal("查看模式不能领取补报")
	}
}

// TestReportAccountHandoff 保证第一份回执在途时切换身份不会继续发送剩余结果。
func TestReportAccountHandoff(t *testing.T) {
	a, _, _, msg := testDeployment("offline", true)
	session, _ := a.snapshot()
	a.respond(t.Context(), session, msg)
	if len(a.openReceipts) != 1 {
		t.Fatal("缺少初始恢复记录")
	}
	second := a.openReceipts[0]
	second.Result.TaskID = "19"
	a.openReceipts = append(a.openReceipts, second)
	api := &testReports{
		device:   openapi.DeviceStatus{ID: session.ID, Enabled: new(true), Protocol: openapi.ReceiptFeature},
		decision: "accepted",
		afterReport: func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.config.AccountScope = "different"
		},
	}
	a.syncReports(t.Context(), session, api, new(reportProgress))
	if len(api.reports) != 1 || api.reports[0].TaskID != "18" {
		t.Fatal("交接时未停止本批回执", api.reports)
	}
}

// TestReportRotation 验证超过单批上限时，同一批任务反复重试或首个响应丢失不会阻塞后续任务。
func TestReportRotation(t *testing.T) {
	for _, decision := range []string{"retry", ""} {
		t.Run(cmp.Or(decision, "lost"), func(t *testing.T) {
			a, _, _, msg := testDeployment("offline", true)
			session, _ := a.snapshot()
			a.respond(t.Context(), session, msg)
			first := a.openReceipts[0]
			for i := 19; i <= 36; i++ {
				receipt := first
				receipt.Result.TaskID = strconv.Itoa(i)
				a.openReceipts = append(a.openReceipts, receipt)
			}
			api := &testReports{device: openapi.DeviceStatus{ID: session.ID, Enabled: new(true), Protocol: openapi.ReceiptFeature}, decision: decision}
			progress := new(reportProgress)
			a.syncReports(t.Context(), session, api, progress)
			count := len(api.reports)
			if count > 16 || count == 0 {
				t.Fatal("首次发送数量异常", count)
			}
			a.syncReports(t.Context(), session, api, progress)
			if len(api.reports) <= count || api.reports[0].TaskID == api.reports[count].TaskID {
				t.Fatal("重复从第一项开始，后续任务无法补报")
			}
			api.decision = "accepted"
			for range 4 {
				a.syncReports(t.Context(), session, api, progress)
			}
			if len(api.reports) != count*2+19 {
				t.Fatal("补报有丢失或重复", len(api.reports))
			}
		})
	}
}

// TestHandoffReceipt 模拟最后一次下发时发生服务交接，已接单任务的回执仍应随原响应返回。
func TestHandoffReceipt(t *testing.T) {
	for _, tc := range []struct {
		mode  string // mode 代表握手异常、已回滚或外部改绑。
		state string // state 必须来自当前任务持久化的结果。
	}{
		{"offline", "pending"},
		{"restore", "rolled_back"},
		{"foreign", "manual"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			a, _, _, msg := testDeployment(tc.mode, true)
			session, _ := a.snapshot()
			if !a.acceptRequest() {
				t.Fatal("测试任务未被接收")
			}
			defer a.inflight.Done()
			a.draining = true
			reply := a.respond(t.Context(), session, msg)
			a.receiptReply(session, msg.GetExecuteRequest(), reply)
			if got := reply.GetExecuteResponse().GetResult().GetProviderRequestId(); got != "anssl-win/v1/18/"+tc.state {
				t.Fatal("交接时丢失在途结果", got)
			}
			if len(a.currentReports(session)) != 0 || a.acceptRequest() {
				t.Fatal("交接期间仍在后台补报或接收新任务")
			}
		})
	}
}
