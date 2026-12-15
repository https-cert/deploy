package desktop

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// TestCatalog 验证长列表按备用域名检索，日期跨月、重复域名和未知关联均按实际状态呈现。
func TestCatalog(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.Local)
	snap := &agent.Snapshot{Certs: []openapi.Certificate{
		{Key: "cert_a", Domain: "b.example.org", Algorithm: "RSA2048", Domains: []string{"B.EXAMPLE.ORG", "api.example.org"}, NotAfter: "2027-01-14"},
		{Key: "cert_b", Domain: "a.example.org", NotAfter: "2026-12-15"},
		{Key: "cert_c", Domain: "c.example.org", NotAfter: "2027-01-15"},
		{Key: "cert_d", Domain: "d.example.org", NotAfter: "unknown"},
	}, Rules: []openapi.Rule{{CertKey: "cert_b", Targets: []openapi.Target{{Kind: "store"}}}}}
	rows := indexCertificates(snap)
	if len(rows[0].names) != 2 {
		t.Fatal("未去重主域名")
	}
	tests := []struct {
		q      string // q 是输入的搜索关键词。
		filter string // filter 是当前筛选条件。
		order  string // order 是当前排序。
		known  bool   // known 表示规则是否加载成功。
		want   string // want 按顺序列出预期标识尾字母。
	}{
		{" API.EXAMPLE ", allCerts, defaultOrder, true, "a"}, {"rsa", allCerts, defaultOrder, true, "a"}, {"cert_d", allCerts, defaultOrder, true, "d"},
		{"", expiring, expireFirst, true, "ba"}, {"", unlinked, expireLast, true, "cad"}, {"", linked, defaultOrder, true, "b"},
		{"", unlinked, defaultOrder, false, ""}, {"", allCerts, domainOrder, true, "bacd"}, {"", allCerts, defaultOrder, false, "abcd"},
	}
	for _, tc := range tests {
		var got string
		for _, row := range filterCertificates(rows, tc.q, tc.filter, tc.order, tc.known, now) {
			got += strings.TrimPrefix(row.cert.Key, "cert_")
		}
		if got != tc.want {
			t.Errorf("筛选 %q 顺序 %s 预期 %s，实际 %s", tc.filter, tc.order, tc.want, got)
		}
	}
}

// TestSearchAndTargetFlow 通过真实控件验证搜索、返回定位、过滤隐藏和站点变更时的目标锁定。
func TestSearchAndTargetFlow(t *testing.T) {
	a := fixtureApp()
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("assets-00")
	click(t, tt, "选择部署目标")
	snap := a.state.Peek()
	chosen := snap.Sites[0].Ref
	if a.targetRef.Peek() != chosen || a.selected.Peek() != snap.Certs[0].Key {
		t.Fatal("未按 SAN 找到正确的主证书或目标")
	}
	click(t, tt, "搜索目标")
	tt.Type("orders")
	if hasControl(tt, "本机部署") || !hasControl(tt, "请选择目标") {
		t.Fatal("过滤后可能向不可见的旧站点误部署")
	}
	click(t, tt, "清除搜索")
	click(t, tt, "更换证书")
	if a.query.Peek() != "assets-00" {
		t.Fatal("返回列表后丢失筛选")
	}
	click(t, tt, "选择部署目标")
	next := *snap
	next.Sites = []deploy.Binding{snap.Sites[1]}
	a.state.Set(&next)
	if hasControl(tt, "本机部署") || !hasControl(tt, "未找到的 IIS 绑定") {
		t.Fatal("绑定消失后不应改选另一个目标")
	}
	captureView(t, tt, "removed")
	click(t, tt, "解除关联")
	p := a.pending.Peek()
	if p == nil || len(p.request.Rule.Targets) != 0 || p.request.Rule.Targets == nil || len(snap.Rules[0].Targets) != 1 {
		t.Fatal("移除最后目标时丢失原快照或未提交空数组")
	}
	click(t, tt, "取消")
	click(t, tt, certificatesPage)
	click(t, tt, "搜索证书")
	tt.Key(0, ui.KeyEscape)
	tt.Type("no-results")
	click(t, tt, "清除筛选")
	if a.query.Peek() != "" || !hasControl(tt, "*.example.org") {
		t.Fatal("未恢复原始搜索结果")
	}
}

// TestUserSettingsFlow 确认更换密钥有二次确认，定时刷新和重连不会重复向执行器写入。
func TestUserSettingsFlow(t *testing.T) {
	a := fixtureApp()
	a.page.Set(settingsPage)
	var calls []agent.Request
	a.submit = func(r agent.Request) { calls = append(calls, r) }
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "更换密钥")
	click(t, tt, "Access Key")
	tt.Type("sample-only")
	click(t, tt, "验证并保存")
	if a.key.Peek() != "" || a.pending.Peek() == nil || len(calls) != 0 || strings.Contains(strings.Join(tt.Texts(), ""), "sample-only") {
		t.Fatal("密钥未清空、意外显示或提前提交")
	}
	tt.Key(0, ui.KeyEscape)
	click(t, tt, "取消")
	click(t, tt, "刷新间隔")
	click(t, tt, "每 15 分钟")
	if len(calls) != 1 || calls[0].Action != "preferences" || calls[0].RefreshMinutes != 15 {
		t.Fatalf("错误的偏好写入次数 %d", len(calls))
	}
	next := *a.state.Peek()
	next.Online = false
	next.Status = "连接已断开"
	a.state.Set(&next)
	captureView(t, tt, "disconnected")
	click(t, tt, "立即重连")
	if len(calls) != 2 || calls[1].Action != "reconnect" {
		t.Fatal("刷新下拉框重复写入或未发出重连请求")
	}
	click(t, tt, "更换密钥")
	click(t, tt, "Access Key")
	tt.Type("sample-only")
	click(t, tt, certificatesPage)
	if a.key.Peek() != "" || a.editing.Peek() {
		t.Fatal("切换页面未清除密钥输入")
	}
}

// TestRefreshFailure 验证刷新失败仅保留同一凭据的只读快照，写入成功和后续刷新失败独立提示。
func TestRefreshFailure(t *testing.T) {
	a := fixtureApp()
	before := a.state.Peek()
	now := time.Now()
	oldTime := a.updated.Peek()
	handle := func(_ context.Context, r agent.Request) agent.Snapshot {
		if r.Action == "refresh" {
			return agent.Snapshot{ID: before.ID, CertError: "网络故障"}
		}
		return agent.Snapshot{ID: before.ID}
	}
	out := perform(t.Context(), handle, agent.Request{Action: "deploy"}, before)
	a.applyOutcome(out, now)
	if out.problem == "" || out.success == "" || len(out.state.Certs) != 71 || canEdit(out.state) || a.updated.Peek() != oldTime {
		t.Fatal("未保留只读结果或成功状态与错误提示混淆")
	}
	a.query.Set("before")
	a.selected.Set("cert_sample_001")
	a.filter.Set(linked)
	out = perform(t.Context(), handle, agent.Request{Action: "connect"}, before)
	a.applyOutcome(out, now)
	if len(out.state.Certs) > 0 || a.selected.Peek() != "" || a.query.Peek() != "" || !a.updated.Peek().IsZero() || a.filter.Peek() != allCerts {
		t.Fatal("更换密钥后复用了旧账号状态")
	}
	if refreshDue(before, now, now.Add(48*time.Hour)) {
		t.Fatal("默认不应定时访问网络")
	}
	next := *before
	next.RefreshMinutes = 15
	if refreshDue(&next, now, now.Add(14*time.Minute)) || !refreshDue(&next, now, now.Add(15*time.Minute)) {
		t.Fatal("定时刷新间隔无效")
	}
}

// TestRuleAndHistoryFlow 验证规则编辑保留版本和现有目标，失败记录可直接过滤。
func TestRuleAndHistoryFlow(t *testing.T) {
	a := fixtureApp()
	a.page.Set(rulesPage)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "搜索规则")
	tt.Type("客户门户")
	click(t, tt, "暂停自动部署")
	p := a.pending.Peek()
	r := a.state.Peek().Rules[0]
	if p == nil || p.request.Rule.Auto || !r.Auto || !slices.Equal(p.request.Rule.Targets, r.Targets) || p.request.Rule.Revision != r.Revision {
		t.Fatal("暂停改动了目标或丢失版本")
	}
	click(t, tt, "取消")
	click(t, tt, "管理目标")
	if a.targetRef.Peek() != r.Targets[0].Ref {
		t.Fatal("未定位已关联的目标")
	}
	click(t, tt, eventsPage)
	click(t, tt, "记录类型")
	click(t, tt, "部署失败")
	if !hasControl(tt, "云端任务") || hasControl(tt, "本机部署") {
		t.Fatal("过滤失败记录不正确")
	}
	if rows := eventRows(a.state.Peek().Events, "cert_sample_001", allEvents); len(rows) != 2 || !rows[1].failed {
		t.Fatal("证书标识未匹配对应记录")
	}
}

// hasControl 按控件标签或屏幕文字查找，避免把辅助说明的子串当作可执行控件。
func hasControl(tt *ui.Tester, label string) bool { _, ok := tt.Find(label); return ok }

// TestTargetSwitch 只修改所选目标的启用状态，整张证书的自动部署开关保持原值。
func TestTargetSwitch(t *testing.T) {
	a := fixtureApp()
	snap := a.state.Peek()
	r := &snap.Rules[0]
	r.Auto = false
	r.Targets = append(r.Targets, openapi.Target{Kind: "store", Enabled: true})
	a.choose(r.CertKey, r.Targets[0].Ref)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "停用目标")
	p := a.pending.Peek()
	if p == nil || p.request.Rule.Auto || p.request.Rule.Targets[0].Enabled || !p.request.Rule.Targets[1].Enabled || !r.Targets[0].Enabled {
		t.Fatal("修改单个目标污染了其余关联或原始配置")
	}
	click(t, tt, "取消")
	click(t, tt, "移除目标")
	p = a.pending.Peek()
	if p == nil || p.request.Previous == nil || len(p.request.Previous.Targets) != 2 || len(p.request.Rule.Targets) != 1 || p.request.Rule.Targets[0].Kind != "store" || p.request.Rule.Auto {
		t.Fatal("解除单个目标丢失了暂停状态或其他关联")
	}
}
