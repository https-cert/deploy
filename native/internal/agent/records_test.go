package agent

import (
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
)

// recoveryMachine 只操作内存中的绑定和任务，不读取操作系统证书或真实凭据。
type recoveryMachine struct {
	*inventoryMachine          // inventoryMachine 提供每次核验的独立快照。
	mode              string   // mode 决定模拟哪种部署故障。
	calls             []string // calls 只记录对系统有影响的动作和真实验证次数。
	downloads         int      // downloads 验证重投不会重新获取材料。
}

// Import 只记录导入，真实信任链验证由回环 TLS 测试覆盖。
func (m *recoveryMachine) Import(context.Context, string, *deploy.Bundle) error {
	m.calls = append(m.calls, "import")
	return nil
}

// Switch 模拟空指纹、正常切换和恢复，验证旧快照必须仍与现状匹配。
func (m *recoveryMachine) Switch(_ context.Context, b deploy.Binding, hash string) error {
	m.calls = append(m.calls, "switch")
	if m.site.Hash != b.Hash {
		return errors.New("绑定已改变")
	}
	if m.mode == "empty" || m.mode == "known-empty" && b.Hash != "" {
		m.site.Hash, m.site.BoundHash, m.site.KeyState = "", "", "empty"
		if m.mode == "known-empty" {
			// HTTP.sys 丢失整个注册时，IIS 也可能无法再提供原来的库名。
			m.site.Store = ""
			return deploy.ErrCommitAttempt
		}
		return errors.New("模拟结果不明")
	}
	m.site.Store = b.Store
	m.site.Hash, m.site.BoundHash, m.site.KeyState = hash, hash, "ready"
	return nil
}

// TestMissingIISRegistration 只在本次提交留下唯一空绑定时使用原库，不能覆盖明确的外部改动。
func TestMissingIISRegistration(t *testing.T) {
	a, m, j, _ := testDeployment("known-empty", false)
	m.site.Store, m.site.Flags = "WebHosting", 5
	m.site = deploy.Inventory([]deploy.Binding{m.site})[0]
	before := m.site
	req := Request{Action: "deploy", Target: openapi.Target{Kind: "iis", Ref: before.Ref}, Hash: before.Hash, CertKey: "demo"}
	s := a.Handle(t.Context(), req)
	if s.Error == "" || len(s.Results) != 1 || s.Results[0].State != Restored || !deploy.SameBinding(before, m.site) || m.site.Hash != before.Hash {
		t.Fatal("原证书库和 SSL 标志未恢复", s.Error, m.site)
	}
	if len(j.rows) != 0 || !slices.Equal(m.calls, []string{"import", "switch", "switch", "old"}) {
		t.Fatal("恢复期间重复切换或没有核对原证书", m.calls)
	}
}

// Verify 区分旧证书核验和新证书握手，模拟验证结束时外部管理员换证。
func (m *recoveryMachine) Verify(_ context.Context, b deploy.Binding, der []byte) error {
	if len(der) == 0 {
		m.calls = append(m.calls, "old")
		if m.mode == "offline" {
			return errors.New("旧站点握手失败")
		}
		return nil
	}
	m.calls = append(m.calls, "new")
	if m.mode == "foreign" {
		m.site.Hash = strings.Repeat("C", 40)
		m.site.BoundHash = m.site.Hash
	}
	if m.mode == "offline" || m.mode == "restore" {
		return errors.New("新证书握手失败")
	}
	if b.Hash != strings.Repeat("B", 40) || string(der) != "public-leaf" {
		return errors.New("核对材料不一致")
	}
	return nil
}

// testDeployment 为三种入口使用同一模拟站点，注入已通过材料校验的临时叶证书。
func testDeployment(mode string, grant bool) (*Agent, *recoveryMachine, *memoryJournal, *pb.DeploymentResponse) {
	a, inv := testAgent()
	m := &recoveryMachine{inventoryMachine: inv, mode: mode}
	a.Machine = m
	j := new(memoryJournal)
	a.Journal = j.store("admin")
	if grant {
		a.config.Allowed[m.site.Ref] = m.site.Hash
	}
	a.prepareBundle = func(context.Context, string, openapi.Certificate, string) (*deploy.Bundle, error) {
		m.downloads++
		return &deploy.Bundle{Leaf: &x509.Certificate{Raw: []byte("public-leaf"), DNSNames: []string{m.site.Host}}, Hash: strings.Repeat("B", 40)}, nil
	}
	selector := &pb.DeploymentSelector{Provider: local, DeploymentType: iis, TargetRef: m.site.Ref}
	req := &pb.DeploymentExecuteRequest{Selector: selector, TaskId: "18", CertKey: "demo", CertificateFingerprint: strings.Repeat("f", 64)}
	return a, m, j, &pb.DeploymentResponse{RequestId: "first", Data: &pb.DeploymentResponse_ExecuteRequest{ExecuteRequest: req}}
}

// TestConfirmedDeployment 验证桌面确认的版本能到达下载层，版本变化不会产生机器写入或自动授权。
func TestConfirmedDeployment(t *testing.T) {
	a, m, j, _ := testDeployment("", false)
	pick := openapi.Certificate{Key: "demo", Domain: m.site.Host, Status: "normal", Version: openapi.PublicVersion{Chain: strings.Repeat("ab", 32)}}
	r := Request{Action: "deploy", Target: openapi.Target{Kind: "iis", Ref: m.site.Ref}, Hash: m.site.Hash, CertKey: "other", Certificate: pick}
	if s := a.Handle(t.Context(), r); s.Error == "" || m.downloads != 0 {
		t.Fatal("应在下载前拒绝标识不一致的确认请求")
	}
	r.CertKey = pick.Key
	changed := errors.New("所选证书在确认后已续签")
	// 版本来自本地界面，不能通过云端任务参数跳过详情复核。
	a.prepareBundle = func(_ context.Context, _ string, got openapi.Certificate, digest string) (*deploy.Bundle, error) {
		m.downloads++
		if got.Key != pick.Key || got.Domain != pick.Domain || got.Version != pick.Version || digest != "" {
			t.Fatal("未传递确认时的证书版本", got, digest)
		}
		return nil, changed
	}
	s := a.Handle(t.Context(), r)
	if !strings.Contains(s.Error, changed.Error()) || m.downloads != 1 || len(m.calls) != 0 || len(j.rows) != 0 || len(s.Allowed) != 0 {
		t.Fatal("版本变化后未在写入前停止", s.Error, m.calls)
	}
}

// TestDeploymentRecovery 覆盖重启丢失指纹、回滚握手失败、外部改绑和正常云端任务。
func TestDeploymentRecovery(t *testing.T) {
	for _, tc := range []struct {
		name   string          // name 是用户可理解的现场。
		mode   string          // mode 指定模拟机器的故障。
		grant  bool            // grant 决定是否存在本机授权。
		remote bool            // remote 决定云端或手动入口。
		want   DeploymentState // want 是应该保存的结构化状态。
		calls  []string        // calls 严格约束写入次数。
	}{
		{"手动单次丢失", "empty", false, false, Unconfirmed, []string{"import", "switch"}},
		{"手动已授权丢失", "empty", true, false, Unconfirmed, []string{"import", "switch"}},
		{"云端结果不明", "empty", true, true, Unconfirmed, []string{"import", "switch"}},
		{"可归属的本次空指纹", "known-empty", true, true, Restored, []string{"import", "switch", "switch", "old"}},
		{"旧站点未恢复", "offline", true, true, Unconfirmed, []string{"import", "switch", "new", "switch", "old"}},
		{"回滚成功", "restore", true, true, Restored, []string{"import", "switch", "new", "switch", "old"}},
		{"握手时外部改绑", "foreign", true, true, Manual, []string{"import", "switch", "new"}},
		{"正常云端对照", "", true, true, Applied, []string{"import", "switch", "new"}},
		{"单次成功不授权", "", false, false, Applied, []string{"import", "switch", "new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, m, j, msg := testDeployment(tc.mode, tc.grant)
			ref, old := m.site.Ref, m.site.Hash
			c, _ := a.snapshot()
			if tc.remote {
				res := a.respond(t.Context(), c, msg).GetExecuteResponse().GetResult()
				if (res.Status == pb.DeploymentExecutionResult_STATUS_SUCCESS) != (tc.want == Applied) || res.GetRetryable() != (tc.want == Unconfirmed) {
					t.Fatal("回报状态不符", res)
				}
			} else {
				s := a.Handle(t.Context(), Request{Action: "deploy", Target: openapi.Target{Kind: "iis", Ref: ref}, Hash: old, CertKey: "demo"})
				if (s.Error == "") != (tc.want == Applied) {
					t.Fatal("本机状态不符", s.Error)
				}
			}
			c, s := a.snapshot()
			if len(c.Results) == 0 || c.Results[0].State != tc.want || !slices.Equal(m.calls, tc.calls) {
				t.Fatal("操作未按预期结束", c.Results, m.calls)
			}
			if (len(j.rows) > 0) != (tc.want == Unconfirmed || tc.want == Manual) || len(s.Protected) != 2*len(j.rows) {
				t.Fatal("证书保护丢失")
			}
			expected := old
			if tc.want == Applied {
				expected = m.site.Hash
			}
			if !tc.grant {
				expected = ""
			}
			if c.Allowed[ref] != expected {
				t.Fatal("授权被错误推进")
			}
			worker := New(m, c, a.Save, "test", true)
			worker.Journal = j.store("admin")
			worker.prepareBundle = a.prepareBundle
			msg.RequestId = "another"
			if tc.mode == "empty" || tc.mode == "foreign" {
				for range 3 {
					worker.retryRecords(t.Context())
				}
				if len(j.rows) != 1 || !slices.Equal(m.calls, tc.calls) {
					t.Fatal("重启后擅自恢复绑定或解除保护")
				}
				if tc.mode == "empty" && m.site.Hash != "" || tc.mode == "foreign" && m.site.Hash != strings.Repeat("C", 40) {
					t.Fatal("外部现场被覆盖")
				}
			}
			if tc.remote && tc.mode != "offline" {
				res := worker.respond(t.Context(), c, msg).GetExecuteResponse().GetResult()
				if (res.Status == pb.DeploymentExecutionResult_STATUS_SUCCESS) != (tc.want == Applied) || !slices.Equal(m.calls, tc.calls) || m.downloads != 1 {
					t.Fatal("重投执行了额外操作", res, m.calls)
				}
				msg.GetExecuteRequest().CertificateFingerprint = strings.Repeat("d", 64)
				if err := worker.perform(t.Context(), c, msg.GetExecuteRequest().Selector, msg.GetExecuteRequest()); !errors.Is(err, errTaskConflict) {
					t.Fatal("相同任务接受了新的证书材料", err)
				}
			}
		})
	}
}

// TestRecordSaveFailures 模拟预写和最终落盘失败，分别检查零写入、后台补记与重启恢复。
func TestRecordSaveFailures(t *testing.T) {
	for _, stage := range []string{"prepare", "commit", "restart", "cleanup"} {
		t.Run(stage, func(t *testing.T) {
			a, m, j, msg := testDeployment("", true)
			before, _ := a.snapshot()
			disk := before
			full := errors.New("模拟磁盘空间不足")
			if stage == "prepare" {
				j.writeErr = full
			}
			// save 使用 JSON 往返隔离磁盘和内存，允许注入配置保存后丢失机器锁的情况。
			save := func(c Config) error {
				data, err := json.Marshal(c)
				if err != nil {
					return err
				}
				disk = Config{}
				return json.Unmarshal(data, &disk)
			}
			a.Save = func(c Config) error {
				switch stage {
				case "commit", "restart":
					return full
				case "cleanup":
					j.writeErr = full
				}
				return save(c)
			}
			res := a.respond(t.Context(), before, msg).GetExecuteResponse().Result
			if stage == "prepare" {
				if len(m.calls) > 0 || res.Status == pb.DeploymentExecutionResult_STATUS_SUCCESS || len(j.rows) > 0 {
					t.Fatal("预写失败仍操作系统", m.calls)
				}
				return
			}
			if res.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || !strings.Contains(res.Message, "已生效") || len(j.rows) != 1 {
				t.Fatal("保存失败丢失已生效事实或保护", res)
			}
			if data, err := json.Marshal(j.rows); err != nil || strings.Contains(string(data), before.Key) || strings.Contains(string(data), "PrivateKey") {
				t.Fatal("恢复记录包含敏感内容")
			}
			j.writeErr = nil
			a.Save = save
			if stage != "commit" {
				a = New(m, disk, save, "test", true)
				a.Journal = j.store("admin")
			}
			a.retryRecords(t.Context())
			if len(j.rows) != 0 || len(disk.Tasks) != 1 || disk.Allowed[m.site.Ref] != m.site.Hash || len(disk.Installed) != 1 {
				t.Fatal("恢复后未补记")
			}
			if res = a.respond(t.Context(), disk, msg).GetExecuteResponse().Result; res.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || m.downloads != 1 {
				t.Fatal("重投重复写入")
			}
		})
	}
}

// TestJournalRevokeAndRetry 验证旧指纹必须握手，撤销或换账号后原记录只可由原管理员人工处理。
func TestJournalRevokeAndRetry(t *testing.T) {
	for _, scenario := range []string{"old", "new", "revoke", "scope", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			a, m, j, msg := testDeployment("offline", true)
			before, _ := a.snapshot()
			_ = a.respond(t.Context(), before, msg)
			if len(j.rows) != 1 {
				t.Fatal("未记录待核验操作")
			}
			m.calls = nil
			m.mode = ""
			target := openapi.Target{Kind: "iis", Ref: m.site.Ref}
			switch scenario {
			case "revoke":
				if got := a.Handle(t.Context(), Request{Action: "deny", Target: target}); got.Error != "" {
					t.Fatal(got.Error)
				}
				if got := a.Handle(t.Context(), Request{Action: "allow", Target: target, Hash: m.site.Hash}); got.Error == "" {
					t.Fatal("重新授权消除了保护")
				}
			case "scope":
				a.config.AccountScope = "other"
				a.config.Allowed = map[string]string{}
			case "new":
				m.site.Hash = strings.Repeat("B", 40)
				m.site.BoundHash = m.site.Hash
			case "retry":
				m.mode = "offline"
			}
			a.retryRecords(t.Context())
			c, s := a.snapshot()
			switch scenario {
			case "old":
				if !slices.Equal(m.calls, []string{"old"}) || len(j.rows) != 0 || c.Results[0].State != Restored {
					t.Fatal("未验证原 HTTPS", m.calls)
				}
			case "new":
				if !slices.Equal(m.calls, []string{"new"}) || len(j.rows) != 0 || c.Results[0].State != Applied || c.Allowed[m.site.Ref] != m.site.Hash {
					t.Fatal("未核实新结果")
				}
			case "retry":
				prior := maps.Clone(j.rows)
				a.retryRecords(t.Context())
				if len(prior) != 1 || len(j.rows) != 1 || len(m.calls) != 1 || s.Pending[0].NextCheck.Before(time.Now()) {
					t.Fatal("退避未生效")
				}
			default:
				if len(c.Allowed) != 0 || len(s.Protected) != 2 || len(j.rows) != 1 || len(m.calls) != 0 {
					t.Fatal("撤权后自动写入或提前清理")
				}
				row := s.Pending[0]
				if got := a.Handle(t.Context(), Request{Action: "closeDeployment", OperationID: row.ID, Hash: row.Next}); got.Error != "" || len(j.rows) != 0 || len(got.Allowed) > 0 {
					t.Fatal("人工确认未完成", got.Error)
				}
			}
		})
	}
}

// TestRecoveryOwnership 新任务不得复用上一个任务的回滚结果，下载期间被替换的原版本也不能直接覆盖。
func TestRecoveryOwnership(t *testing.T) {
	a, m, j, msg := testDeployment("offline", true)
	c, _ := a.snapshot()
	_ = a.respond(t.Context(), c, msg)
	if len(j.rows) != 1 {
		t.Fatal("未能建立上一笔待核验任务")
	}
	m.mode = ""
	m.calls = nil
	msg.GetExecuteRequest().TaskId = "19"
	reply := a.respond(t.Context(), c, msg).GetExecuteResponse().Result
	if !reply.GetRetryable() || reply.FailureKind != pb.FailureKind_FAILURE_KIND_BUSY || len(j.rows) != 0 || !slices.Equal(m.calls, []string{"old"}) {
		t.Fatal("新任务收到旧任务终态或重复写入", reply, m.calls)
	}
	first := a.prepareBundle
	a.prepareBundle = func(ctx context.Context, key string, cert openapi.Certificate, digest string) (*deploy.Bundle, error) {
		m.site.Hash = strings.Repeat("D", 40)
		a.config.Allowed[m.site.Ref] = m.site.Hash
		return first(ctx, key, cert, digest)
	}
	reply = a.respond(t.Context(), c, msg).GetExecuteResponse().Result
	if reply.GetRetryable() || reply.Status != pb.DeploymentExecutionResult_STATUS_FAILED || len(m.calls) != 1 || len(j.rows) != 0 {
		t.Fatal("下载期间的新版本被覆盖", reply, m.calls)
	}
}

// TestPendingSaveOwnership 上一任务已生效但配置无法保存时，新任务只能收到可重试的忙碌状态。
func TestPendingSaveOwnership(t *testing.T) {
	a, m, j, msg := testDeployment("", true)
	a.Save = func(Config) error { return errors.New("磁盘已满") }
	c, _ := a.snapshot()
	first := a.respond(t.Context(), c, msg).GetExecuteResponse().Result
	if first.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || len(j.rows) != 1 {
		t.Fatal("原任务尚未建立待保存结果", first)
	}
	msg.GetExecuteRequest().TaskId = "19"
	c, _ = a.snapshot()
	next := a.respond(t.Context(), c, msg).GetExecuteResponse().Result
	if next.Status != pb.DeploymentExecutionResult_STATUS_FAILED || !next.GetRetryable() || next.FailureKind != pb.FailureKind_FAILURE_KIND_BUSY || m.downloads != 1 || len(j.rows) != 1 {
		t.Fatal("旧任务待保存状态错误地成为新任务成功回执", next)
	}
}

// TestReauthorizedWhileDownloading 相同指纹的撤销再授权也会使旧下载失效。
func TestReauthorizedWhileDownloading(t *testing.T) {
	a, m, j, msg := testDeployment("", true)
	c, _ := a.snapshot()
	prepare := a.prepareBundle
	a.prepareBundle = func(ctx context.Context, key string, cert openapi.Certificate, digest string) (*deploy.Bundle, error) {
		for _, action := range []string{"deny", "allow"} {
			r := Request{Action: action, Target: openapi.Target{Kind: "iis", Ref: m.site.Ref}, Hash: m.site.Hash}
			if s := a.Handle(ctx, r); s.Error != "" {
				t.Fatal(s.Error)
			}
		}
		return prepare(ctx, key, cert, digest)
	}
	res := a.respond(t.Context(), c, msg).GetExecuteResponse().Result
	if res.Status != pb.DeploymentExecutionResult_STATUS_FAILED || len(m.calls) != 0 || len(j.rows) != 0 {
		t.Fatal("旧下载跨越了重新授权", res)
	}
}

// TestManualCleanupRetry 人工处理后若最后一步清理失败，重启应仅重试清理且保留撤权结论。
func TestManualCleanupRetry(t *testing.T) {
	a, m, j, msg := testDeployment("foreign", true)
	c, _ := a.snapshot()
	_ = a.respond(t.Context(), c, msg)
	_, s := a.snapshot()
	if len(s.Pending) != 1 {
		t.Fatal("缺少冲突记录")
	}
	p := s.Pending[0]
	j.writeErr = errors.New("磁盘空间不足")
	result := a.Handle(t.Context(), Request{Action: "closeDeployment", OperationID: p.ID, Hash: p.Next})
	if result.Error == "" || len(j.rows) != 1 || len(result.Allowed) != 0 || result.Results[0].State != Closed {
		t.Fatal("清理失败时结论或保护丢失", result.Error)
	}
	j.writeErr = nil
	c, _ = a.snapshot()
	restarted := New(m, c, a.Save, "test", true)
	restarted.Journal = j.store("admin")
	m.calls = nil
	restarted.retryRecords(t.Context())
	if len(j.rows) != 0 || len(m.calls) != 0 || len(restarted.config.Allowed) != 0 || len(restarted.config.Tasks) != 1 {
		t.Fatal("重启后再次写入站点或留下无法关闭的保护")
	}
}

// storeRecovery 模拟证书库属性已经存在、机器私钥或目标中间链仍不可用的阶段。
type storeRecovery struct {
	*recoveryMachine       // recoveryMachine 记录意外的重复导入与切换。
	failure          error // failure 控制只读核验结果。
	checks           int   // checks 记录实际复查次数。
}

// CheckStored 确认整机恢复记录仍带有精确证书和目标链摘要。
func (m *storeRecovery) CheckStored(_ context.Context, id deploy.Identity, leaf []byte, issuers []string) error {
	m.checks++
	if id.Store != "My" || len(id.Hash) != 40 || string(leaf) != "leaf" || !slices.Equal(issuers, []string{"issuer"}) {
		return errors.New("核验材料缺失")
	}
	return m.failure
}

// TestStoredRecovery 纯证书库任务在确认私钥与中间链前始终保留现场，不得重放导入。
func TestStoredRecovery(t *testing.T) {
	a, m, j, _ := testDeployment("", true)
	store := &storeRecovery{recoveryMachine: m, failure: errors.New("中间证书未就绪")}
	a.Machine = store
	p := DeploymentJournal{ID: "ongoing", Owner: "admin", Device: a.config.ID, Scope: a.config.AccountScope, Ref: "store", Next: deploy.Identity{Store: "My", Hash: strings.Repeat("A", 40)}, Leaf: []byte("leaf"), Issuers: []string{"issuer"}, CertKey: "demo", At: time.Now()}
	j.rows = map[string]DeploymentJournal{p.ID: p}
	a.retryRecords(t.Context())
	if store.checks != 1 || len(j.rows) != 1 || len(a.config.Installed) != 0 || len(m.calls) != 0 {
		t.Fatal("链不完整时错误补记成功")
	}
	store.failure = nil
	if err := a.review(t.Context(), Request{Action: "reviewDeployment", OperationID: p.ID}); err != nil {
		t.Fatal(err)
	}
	if store.checks != 2 || len(j.rows) != 0 || len(a.config.Installed) != 1 || len(m.calls) != 0 {
		t.Fatal("复查未按原版本补记结果")
	}
}
