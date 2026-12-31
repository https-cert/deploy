package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// TestOfflineSiteAudit 覆盖离线巡检、短期证书、外部续签、静默、恢复和提醒去重。
func TestOfflineSiteAudit(t *testing.T) {
	a, machine, _, _ := localSample(t)
	_, inventory := testAgent()
	site := inventory.site
	machine.sites = []deploy.Binding{site}
	now := time.Now()
	cert := deploy.LocalCertificate{ID: deploy.Identity{Store: "my", Hash: site.Hash}, HasKey: true, NotBefore: now.Add(-20 * time.Hour), NotAfter: now.Add(4 * time.Hour)}
	machine.info.Items = []deploy.LocalCertificate{cert}
	var notices []string
	var probes int
	// 用当前内存绑定模拟握手，断言巡检始终不需要账号或云端证书下载。
	a.probeTLS = func(_ context.Context, b deploy.Binding) (deploy.TLSObservation, error) {
		probes++
		return deploy.TLSObservation{Hash: b.Hash}, nil
	}
	a.NotifyAudit = func(summary string, warning bool) {
		if strings.Contains(summary, site.Site) || strings.Contains(summary, site.Hash) || strings.Contains(summary, site.Host) {
			t.Error("事件包含站点或指纹")
		}
		notices = append(notices, summary)
	}
	ctx := t.Context()
	if a.runAudit(ctx, true) != nil || probes != 0 {
		t.Fatal("未开启就运行了巡检")
	}
	if s := a.Handle(ctx, Request{Action: "monitoring", Monitoring: Monitoring{Hourly: true}}); s.Error != "" || !s.Monitoring.Hourly {
		t.Fatal(s.Error)
	}
	if a.runAudit(ctx, true) != nil || a.runAudit(ctx, true) != nil || probes != 1 {
		t.Fatal("定时检查重复触发")
	}
	// check 在每次模拟现场变化后手动巡检，始终要求有完整的独立行。
	check := func() SiteAudit {
		t.Helper()
		s := a.Handle(ctx, Request{Action: "audit"})
		if s.Error != "" || s.Audit.Problem != "" || len(s.Audit.Sites) != 1 {
			t.Fatal(s.Error, s.Audit)
		}
		return s.Audit.Sites[0]
	}
	if row := check(); row.Issue != "即将到期" || row.Presented != cert.ID.Hash || len(notices) != 1 {
		t.Fatal(row, notices)
	}
	machine.info.Items[0].NotAfter = now.Add(4 * 24 * time.Hour)
	if check().Issue != "" || len(notices) != 2 || !strings.Contains(notices[1], "已恢复") {
		t.Fatal(notices)
	}
	machine.sites[0].Hash = strings.Repeat("B", 40)
	machine.info.Items[0].ID.Hash = machine.sites[0].Hash
	if row := check(); !row.External || len(notices) != 3 {
		t.Fatal(row, notices)
	}
	if row := check(); !row.External || len(notices) != 3 {
		t.Fatal("外部版本尚未确认，重复巡检误报恢复", row, notices)
	}
	a.Handle(ctx, Request{Action: "monitoring", Monitoring: Monitoring{Muted: true}})
	machine.info.Items = nil
	if row := check(); row.Local != "找不到绑定证书" || len(notices) != 3 || machine.adds+machine.removes != 0 {
		t.Fatal(row, notices)
	}
}

// TestAuditRechecksBinding 在握手时替换绑定，验证外部修改、失效信任和长期待处理可以同时显示。
func TestAuditRechecksBinding(t *testing.T) {
	a, machine, _, _ := localSample(t)
	_, inventory := testAgent()
	site := inventory.site
	machine.sites = []deploy.Binding{site}
	a.pending = []RecoveryItem{{Ref: site.Ref, Started: time.Now().Add(-time.Hour)}}
	a.probeTLS = func(_ context.Context, b deploy.Binding) (deploy.TLSObservation, error) {
		machine.sites[0].Hash = strings.Repeat("C", 40)
		return deploy.TLSObservation{Hash: b.Hash}, errors.New("信任失败")
	}
	r := a.Handle(t.Context(), Request{Action: "audit"}).Audit
	if r.WarningCount != 1 || len(r.Sites) != 1 {
		t.Fatal(r)
	}
	for _, part := range []string{"绑定发生变化", "信任失败", "仍待复查"} {
		if !strings.Contains(r.Sites[0].Issue, part) {
			t.Fatal(part, r)
		}
	}
	machine.failure = errors.New("hidden")
	if r := a.Handle(t.Context(), Request{Action: "audit"}).Audit; r.Problem == "" || strings.Contains(r.Notice, "已恢复") || strings.Contains(r.Problem, "hidden") {
		t.Fatal(r)
	}
	a.elevated = false
	for _, action := range []string{"audit", "monitoring"} {
		if state := a.Handle(t.Context(), Request{Action: action}); state.Error == "" || !state.Audit.At.IsZero() {
			t.Fatal(action, state)
		}
	}
}

// TestAuditCloudVersions 分别核对本机、握手送达和系统信任路径，仅缺少证据时保持未知。
func TestAuditCloudVersions(t *testing.T) {
	leaf, chain, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	v := openapi.PublicVersion{Leaf: leaf, Presented: chain, Chain: other}
	for _, tc := range []struct {
		label   string // label 是面向管理员的判断。
		local   string // local 来自证书库。
		peer    string // peer 是握手收到的叶证书。
		sent    string // sent 是实际握手链。
		trusted string // trusted 是系统可信路径。
		warning bool   // warning 仅在明确版本偏差时产生。
	}{
		{"本机叶证书与云端不同", other, leaf, chain, chain, true},
		{"送达版本未知", leaf, "", "", "", false},
		{"送达叶证书与云端不同", leaf, other, chain, chain, true},
		{"送达中间链与云端不同", leaf, leaf, other, chain, true},
		{"已送达，信任未确认", leaf, leaf, chain, "", false},
		{"送达一致，系统信任路径不同", leaf, leaf, chain, other, false},
		{"送达版本一致", strings.ToUpper(leaf), leaf, chain, chain, false},
	} {
		row := SiteAudit{LocalLeaf: tc.local, TLS: deploy.TLSObservation{Leaf: tc.peer, Presented: tc.sent, Verified: tc.trusted}}
		if label, warning := row.CompareVersion(v); label != tc.label || warning != tc.warning {
			t.Errorf("%s %t，预期 %s", label, warning, tc.label)
		}
	}
	v.Chain = strings.Repeat("z", 64)
	if label, warning := (SiteAudit{LocalLeaf: other}).CompareVersion(v); warning || !strings.Contains(label, "未知") {
		t.Fatal("错误摘要产生了误报", label)
	}
	previous := AuditReport{Sites: []SiteAudit{{Issue: "送达中间链与云端不同"}}}
	next := AuditReport{Sites: []SiteAudit{{}}, CloudProblem: "云端暂不可用"}
	if strings.Contains(auditNotice(previous, next), "已恢复") {
		t.Fatal("云端离线被视为版本已恢复")
	}
}
