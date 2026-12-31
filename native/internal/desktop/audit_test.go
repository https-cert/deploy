package desktop

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// TestSiteAuditPage 区分同一云端标识的多版部署、同一副本多处引用和单个目标授权。
func TestSiteAuditPage(t *testing.T) {
	a := fixtureApp()
	snap := a.state.Peek()
	snap.Audit.At = time.Now()
	snap.RulesLoaded = true
	rule := openapi.Rule{ClientID: snap.ID, CertKey: snap.Certs[0].Key}
	snap.Sites[2].Hash = snap.Sites[0].Hash
	for _, b := range snap.Sites {
		snap.Audit.Sites = append(snap.Audit.Sites, agent.SiteAudit{Binding: b, Local: "已安装，已关联私钥", NotAfter: time.Now().AddDate(0, 1, 0), Presented: b.Hash})
		rule.Targets = append(rule.Targets, openapi.Target{Kind: "iis", Ref: b.Ref, Enabled: true})
	}
	snap.Audit.Sites[1].TLSProblem = "信任链校验失败"
	snap.Audit.Sites[1].Issue = "信任链校验失败"
	snap.Audit.WarningCount = 1
	snap.Rules = []openapi.Rule{rule}
	if len(auditRows(snap, "", "共用证书")) != 2 || len(auditRows(snap, "", "版本不同")) != 3 {
		t.Fatal("相同证书和相同云端标识混淆")
	}
	snap.Online = false
	if len(auditRows(snap, "", "版本不同")) != 0 || auditRows(snap, "", "")[0].key != "" {
		t.Fatal("使用离线规则判定版本")
	}
	snap.Online = true
	var submitted agent.Request
	a.submit = func(r agent.Request) { submitted = r }
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, auditPage)
	captureView(t, tt, "audit")
	click(t, tt, "开启每小时巡检")
	if submitted.Action != "monitoring" || !submitted.Monitoring.Hourly {
		t.Fatal(submitted)
	}
	tt.Resize(900, 580)
	tt.SetDark(true)
	captureView(t, tt, "audit-small")
	tt.Key(0, ui.KeyF5)
	if submitted.Action != "audit" {
		t.Fatal("F5 未启动本机巡检")
	}
	click(t, tt, "搜索巡检结果")
	tt.Type("orders")
	click(t, tt, "查看目标 "+snap.Sites[1].Info)
	if a.targetRef.Peek() != snap.Sites[1].Ref || a.selected.Peek() != rule.CertKey || a.page.Peek() != targetsPage {
		t.Fatal("未定位到原绑定")
	}
}

// TestAuditResultOffline 本机巡检只更新巡检列，不调用其他云端接口或清空原规则。
func TestAuditResultOffline(t *testing.T) {
	prev := fixtureApp().state.Peek()
	// handle 模拟独立巡检，不返回云端数据。
	handle := func(_ context.Context, r agent.Request) agent.Snapshot {
		if r.Action != "audit" {
			t.Fatal(r.Action)
		}
		return agent.Snapshot{Audit: agent.AuditReport{At: time.Now()}}
	}
	out := perform(t.Context(), handle, agent.Request{Action: "audit"}, prev)
	if out.refreshed || out.state.Audit.At.IsZero() || !prev.Audit.At.IsZero() || len(out.state.Certs) != len(prev.Certs) || out.state.RulesLoaded != prev.RulesLoaded {
		t.Fatal("巡检修改了账号或原快照")
	}
}

// TestHistoryRollbackDialog 验证过期的历史副本不可回退，选定的有效版本需确认精确的绑定和操作。
func TestHistoryRollbackDialog(t *testing.T) {
	a := localFixture()
	snap := a.state.Peek()
	b := snap.Sites[1]
	cert := snap.Local.Items[3]
	if !strings.Contains(installedProblem(snap, b, cert, time.Now()), "已过期") {
		t.Fatal("允许回退过期版本")
	}
	snap.Local.Items[3].NotAfter = time.Now().Add(time.Hour)
	snap.Allowed[b.Ref] = b.Hash
	snap.Events = []string{"12-15 11:26:42   本机 · 已生效"}
	snap.Results = []agent.DeploymentResult{{ID: "operation", State: agent.Applied, Previous: cert.ID, Next: deploy.Identity{Store: b.Store, Hash: b.Hash}, Ref: b.Ref, Site: b.Site}}
	var request agent.Request
	a.submit = func(r agent.Request) { request = r }
	a.page.Set(eventsPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "回退到 "+cert.ID.Hash)
	if p := a.pending.Peek(); p == nil || !strings.Contains(p.text, "撤销") || p.request.Hash != b.Hash {
		t.Fatal("回退预览缺少原授权或指纹")
	}
	captureView(t, tt, "history-rollback")
	tt.Key(0, ui.KeyEscape)
	if request.Action != "" {
		t.Fatal("取消后仍执行")
	}
	click(t, tt, "回退到 "+cert.ID.Hash)
	click(t, tt, "确认回退证书")
	if request.Action != "deployInstalled" || request.OperationID != "operation" || !request.Installed.ID.Equal(cert.ID) || request.Target.Ref != b.Ref {
		t.Fatal(request)
	}
}
