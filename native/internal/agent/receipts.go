package agent

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
)

// reportClient 在认证后的同一会话中读取设备开关并提交持久化结果。
type reportClient interface {
	// Device 核对设备和服务端实际支持的补报协议。
	Device(context.Context, string) (openapi.DeviceStatus, error)
	// Report 使用有界请求，断线或响应未知时保留回执。
	Report(context.Context, string, openapi.TaskReport) (string, error)
}

// report 将本机状态投影为公开字段，保留原账号和设备约束。
func (t TaskReceipt) report(c Config) (openapi.TaskReport, bool) {
	r := t.Result
	if t.Device != c.ID || c.Key == "" || t.Scope != c.AccountScope || r.TaskID == "" || r.Ref == "" || len(t.Digest) != 64 || !openapi.ValidKey(r.CertKey) {
		return openapi.TaskReport{}, false
	}
	switch r.Code {
	case "pending", "manual", "applied", "rolled_back", "closed", "failed":
		return openapi.TaskReport{TaskID: r.TaskID, Ref: r.Ref, Key: r.CertKey, Digest: t.Digest, State: r.Code}, true
	}
	return openapi.TaskReport{}, false
}

// pendingReports 从整机记录重建未完结的回执，程序崩溃后不依赖上一次会话的内存。
func (tx *journalTxn) pendingReports(c Config) []TaskReceipt {
	var out []TaskReceipt
	for _, p := range tx.rows {
		if p.Owner != tx.a.Journal.Owner || p.TaskID == "" || p.Device != c.ID || p.Scope != c.AccountScope || c.recorded(p.ID) {
			continue
		}
		state := Unconfirmed
		if p.Attempts >= maxChecks || !p.active(tx.a.Journal.Owner, c) {
			state = Manual
		}
		out = append(out, TaskReceipt{Scope: p.Scope, Device: p.Device, Digest: p.Digest, Result: p.result(state, nil)})
	}
	return out
}

// currentReports 只向已确认的会话公开本账号结果，不持有整机锁进行网络操作。
func (a *Agent) currentReports(session Config) []openapi.TaskReport {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.draining {
		return nil
	}
	return a.sessionReportsLocked(session)
}

// sessionReportsLocked 核对接单时的账号。进入交接后仅原请求使用这份结果，后台补报由接管方继续。
func (a *Agent) sessionReportsLocked(session Config) []openapi.TaskReport {
	c := a.config
	if !a.elevated || c.ID != session.ID || c.Key != session.Key || c.AccountScope != session.AccountScope || a.unsaved {
		return nil
	}
	byTask := map[string]bool{}
	var out []openapi.TaskReport
	// 已落盘的终态优先于尚未清理的整机记录。
	for _, list := range [][]TaskReceipt{c.Tasks, a.openReceipts} {
		for _, t := range list {
			r, ok := t.report(c)
			if !ok || byTask[r.TaskID] {
				continue
			}
			byTask[r.TaskID] = true
			if !t.Reported {
				out = append(out, r)
			}
		}
	}
	return out
}

// receiptReply 只为本任务已持久化的同一证书版本返回提供方回执编号，旧服务继续读原始 ACK。
func (a *Agent) receiptReply(session Config, req *pb.DeploymentExecuteRequest, reply *pb.DeploymentRequest) {
	result := reply.GetExecuteResponse().GetResult()
	if result == nil || req == nil || result.Status == pb.DeploymentExecutionResult_STATUS_SUCCESS {
		return
	}
	ref := req.GetSelector().GetTargetRef()
	if req.GetSelector().GetDeploymentType() == store && ref == "" {
		ref = "store"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.sessionReportsLocked(session) {
		if r.TaskID == req.TaskId && r.Ref == ref && r.Key == req.CertKey && r.Digest == req.CertificateFingerprint && r.State != "applied" {
			result.ProviderRequestId = "anssl-win/v1/" + r.TaskID + "/" + r.State
			return
		}
	}
}

// markReported 确认自云端收到的精确结果，在途期间变化的状态留给下次提交。
func (a *Agent) markReported(session Config, done map[openapi.TaskReport]bool) {
	if len(done) == 0 || !a.write.TryLock() {
		return
	}
	defer a.write.Unlock()
	c, _ := a.snapshot()
	if session.Key != c.Key || session.ID != c.ID || session.AccountScope != c.AccountScope {
		return
	}
	changed := false
	for i, t := range c.Tasks {
		if r, ok := t.report(c); ok && !t.Reported && done[r] {
			c.Tasks[i].Reported = true
			changed = true
		}
	}
	if changed {
		_ = a.commit(c, "")
	}
}

// reportProgress 只在本次连接内使用。重连后仍以持久化的终态和待恢复记录为准。
type reportProgress struct {
	after     string                      // after 为上一次尝试提交的任务号，丢失响应时也要推进。
	confirmed map[openapi.TaskReport]bool // confirmed 记录已确认的非终态，状态变化后重新发送。
}

// syncReports 按一次账号配置查询接单开关，最多处理十六份回执，遵循 OpenAPI 的限流提示。
func (a *Agent) syncReports(ctx context.Context, session Config, api reportClient, progress *reportProgress) time.Duration {
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	device, err := api.Device(work, session.ID)
	if err != nil || device.ID != session.ID || device.Enabled == nil {
		return reportDelay(err)
	}
	if !a.rememberDevice(session, *device.Enabled) {
		return time.Minute
	}
	if !*device.Enabled || device.Protocol != openapi.ReceiptFeature {
		return time.Minute
	}
	current := a.currentReports(session)
	if progress.confirmed == nil {
		progress.confirmed = make(map[openapi.TaskReport]bool)
	}
	for r := range progress.confirmed {
		if !slices.Contains(current, r) {
			delete(progress.confirmed, r)
		}
	}
	// 按任务号稳定轮转，避免队首的长时间重试阻断更早的终态或未核验项。
	slices.SortFunc(current, func(left, right openapi.TaskReport) int { return cmp.Compare(left.TaskID, right.TaskID) })
	start := slices.IndexFunc(current, func(r openapi.TaskReport) bool { return r.TaskID > progress.after })
	if start < 0 {
		start = 0
	}
	done := make(map[openapi.TaskReport]bool)
	defer a.markReported(session, done)
	delay := time.Minute
	count := 0
	for i := range current {
		r := current[(start+i)%len(current)]
		if progress.confirmed[r] {
			continue
		}
		if work.Err() != nil || count >= 16 {
			break
		}
		// 前一份回执在途时可能已交接、切换账号或完成本机复查。
		if count > 0 && !slices.Contains(a.currentReports(session), r) {
			break
		}
		progress.after = r.TaskID
		decision, err := api.Report(work, session.ID, r)
		count++
		if err != nil {
			return reportDelay(err)
		}
		switch decision {
		case "accepted", "duplicate", "superseded", "expired", "rejected":
			if r.State == "pending" || r.State == "manual" {
				progress.confirmed[r] = true
			} else {
				done[r] = true
			}
		case "retry":
			delay = 15 * time.Second
		}
	}
	return delay
}

// reportDelay 在失联和限流期间避免挤占部署材料的下载配额。
func reportDelay(err error) time.Duration {
	if e, ok := err.(*openapi.Error); ok && e.Code == 429 {
		return max(e.RetryAfter, time.Minute)
	}
	return time.Minute
}

// monitorReceipts 任务通道已确认双方能力后启用。每次重连立即补发，期间变化的记录按分钟复核。
func (a *Agent) monitorReceipts(ctx context.Context, session Config, api reportClient) {
	progress := new(reportProgress)
	for ctx.Err() == nil {
		delay := a.syncReports(ctx, session, api, progress)
		select {
		case <-ctx.Done():
			return
		case <-a.Handoff:
			return
		case <-time.After(delay):
		}
	}
}
