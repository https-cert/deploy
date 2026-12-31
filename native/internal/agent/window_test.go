package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // 测试覆盖没有系统时区库的 Windows 构建机。

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
)

// TestMaintenanceTimes 用本机民用时间核对跨日、左闭右开以及夏令时缺失的整点。
func TestMaintenanceTimes(t *testing.T) {
	w := MaintenanceWindow{Enabled: true, Start: 22, End: 3}
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.FixedZone("local", 8*3600))
	for hour := range 24 {
		at := now.Add(time.Duration(hour) * time.Hour)
		if w.Open(at) != (hour >= 22 || hour < 3) {
			t.Errorf("跨日错误 %v", at)
		}
	}
	if next := w.NextOpen(now.Add(5*time.Hour + time.Second)); !next.Equal(now.Add(22 * time.Hour)) {
		t.Fatal(next)
	}
	w.Start = 3
	if w.Valid() || w.Open(now) || w.gate(now) == nil || !w.NextOpen(now).IsZero() {
		t.Fatal("无效时段给出了部署许可")
	}
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	w.Start = 2
	before := time.Date(2026, 3, 8, 1, 50, 0, 0, zone)
	if !w.NextOpen(before).Equal(time.Date(2026, 3, 9, 2, 0, 0, 0, zone)) {
		t.Fatal("跳过的本机小时被误认为有效时段")
	}
}

// TestMaintenanceDispatch 窗口外拒绝新任务及下载期间过期的任务，随后重试成功、重投复用。
func TestMaintenanceDispatch(t *testing.T) {
	a, m, j, msg := testDeployment("", true)
	session, _ := a.snapshot()
	ctx := t.Context()
	h := time.Now().Hour()
	closed := MaintenanceWindow{Enabled: true, Start: (h + 6) % 24, End: (h + 8) % 24}
	save := func(w MaintenanceWindow) {
		t.Helper()
		if s := a.Handle(ctx, Request{Action: "maintenance", Window: w}); s.Error != "" || s.Window != w {
			t.Fatal("未能更新执行时段", s.Error, s.Window)
		}
	}
	save(closed)
	checkBlocked := func() {
		t.Helper()
		res := a.respond(ctx, session, msg).GetExecuteResponse().GetResult()
		if !res.GetRetryable() || res.FailureKind != pb.FailureKind_FAILURE_KIND_BUSY || !strings.Contains(res.Message, "维护时段") || len(j.rows) != 0 || len(m.calls) != 0 || len(a.config.Tasks) != 0 {
			t.Fatalf("时段外执行了任务或保存了终态 %v", res)
		}
	}
	checkBlocked()
	if m.downloads != 0 {
		t.Fatal("时段外下载了证书")
	}
	save(MaintenanceWindow{})
	original := a.prepareBundle
	a.prepareBundle = func(ctx context.Context, key string, cert openapi.Certificate, digest string) (*deploy.Bundle, error) {
		save(closed)
		return original(ctx, key, cert, digest)
	}
	checkBlocked()
	if m.downloads != 1 {
		t.Fatal("未覆盖下载期间变更时段")
	}
	a.prepareBundle = original
	save(MaintenanceWindow{})
	if r := a.respond(ctx, session, msg).GetExecuteResponse().GetResult(); r.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS {
		t.Fatal(r)
	}
	save(closed)
	fresh, _ := a.snapshot()
	if r := a.respond(ctx, fresh, msg).GetExecuteResponse().GetResult(); r.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || m.downloads != 2 {
		t.Fatal("时段外无法复用已完成回执", r)
	}
	if err := a.setWindow(MaintenanceWindow{Enabled: true, Start: 24, End: 3}); err == nil || a.config.Window != closed {
		t.Fatal("接受了无效设置")
	}
	a.elevated = false
	if err := a.setWindow(MaintenanceWindow{}); !errors.Is(err, errAdmin) {
		t.Fatal(err)
	}
}

// TestMaintenanceAudit 对已授权且赶不上下一次维护时段的证书提前提醒，未授权的站点不推测自动部署时间。
func TestMaintenanceAudit(t *testing.T) {
	_, m := testAgent()
	b := m.site
	now := time.Date(2026, 6, 9, 12, 0, 0, 0, time.UTC)
	s := Snapshot{Window: MaintenanceWindow{Enabled: true, Start: 1, End: 4}, Allowed: map[string]string{b.Ref: b.Hash}}
	inv := deploy.LocalInventory{Items: []deploy.LocalCertificate{{ID: deploy.Identity{Store: b.Store, Hash: b.Hash}, NotAfter: now.Add(2 * time.Hour), HasKey: true}}}
	for _, granted := range []bool{true, false} {
		r := AuditReport{Sites: []SiteAudit{{Binding: b}}}
		r.assess(inv, map[string]deploy.Binding{b.Ref: b}, AuditReport{}, s, now)
		if strings.Contains(r.Sites[0].Issue, "维护时段") != granted {
			t.Fatal(r.Sites[0].Issue)
		}
		delete(s.Allowed, b.Ref)
	}
}
