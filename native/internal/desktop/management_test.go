package desktop

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// localFixture 用两个同域名不同版本、两张旧版副本和零目标关联重现管理场景。
func localFixture() *app {
	a := fixtureApp()
	s := a.state.Peek()
	s.Certs[0].Domain = "portal-west.example.org"
	s.Certs[1].Domain = "portal-east.example.org"
	s.Certs[2].Domain = "orders.example.org"
	for i := range 3 {
		s.Certs[i].Domains = []string{s.Certs[i].Domain}
	}
	s.Rules = []openapi.Rule{
		{ClientID: s.ID, CertKey: s.Certs[0].Key, Revision: "1-100", Auto: true, Targets: []openapi.Target{{Kind: "store", Enabled: true}}},
		{ClientID: s.ID, CertKey: s.Certs[1].Key, Revision: "2-200", Auto: false, Targets: []openapi.Target{}},
	}
	delete(s.Allowed, "store")
	s.Local = &deploy.LocalInventory{IIS: true, Administration: true, Manager: true}
	now := time.Now().Truncate(time.Minute)
	for i, name := range []string{"portal-west.example.org", "portal-east.example.org", "orders.example.org", "orders.example.org", "cdn.example.net"} {
		id := deploy.Identity{Store: "My", Hash: strings.Repeat(string(rune('A'+i)), 40)}
		if i == 2 {
			id.Hash = s.Sites[1].Hash
		}
		if i == 4 {
			id.Store = "WebHosting"
		}
		s.Local.Items = append(s.Local.Items, deploy.LocalCertificate{ID: id, Name: name, Names: []string{name, "api.example.org"}, Issuer: "Example Trust CA", Algorithm: "EC384", NotBefore: now.AddDate(0, -2, 0), NotAfter: now.AddDate(0, 0, 87-i*30), HasKey: true, Website: true, DER: []byte{byte(i + 1)}})
		if i == 2 {
			s.Installed = []agent.Receipt{{ID: id, At: now, CertKey: s.Certs[2].Key}}
		}
	}
	return a
}

// TestRuleDiagnostics 逐项核对本机、云端、IIS 的失败原因，不能统称为未知状态。
func TestRuleDiagnostics(t *testing.T) {
	a := fixtureApp()
	s := a.state.Peek()
	r := s.Rules[0]
	check := func(label string) {
		t.Helper()
		state := reviewRule(s, r)
		if state.label != label || state.hint == "" {
			t.Fatalf("期望 %s，实际 %s %s", label, state.label, state.hint)
		}
	}
	check("已开启")
	s.DeviceDisabled = true
	check("设备已停用")
	s.DeviceDisabled = false
	s.ReadOnly = true
	check("需管理员")
	s.ReadOnly = false
	s.Online = false
	check("未同步")
	s.Online = true
	r.Auto = false
	check("已暂停")
	r.Auto = true
	r.Targets[0].Enabled = false
	check("目标已停用")
	r.Targets[0].Enabled = true
	site := s.Sites[0]
	s.Sites[0].Reason = "暂不支持"
	check("绑定不可用")
	s.Sites[0] = site
	s.Sites[0].Host = "other.example.net"
	check("域名不匹配")
	s.Sites[0] = site
	s.Allowed[site.Ref] = "changed"
	check("需重新授权")
	delete(s.Allowed, site.Ref)
	check("本机未授权")
	controls := s.Rules
	s.Rules = append(s.Rules, openapi.Rule{CertKey: s.Certs[1].Key, Auto: true, Targets: r.Targets})
	check("绑定已占用")
	s.Rules = controls
	s.Sites = nil
	check("未找到绑定")
	s.SiteError = "permission"
	check("IIS 读取失败")
	r.Targets = append([]openapi.Target{{Kind: "store", Enabled: true}}, r.Targets...)
	check("部分可用")
	if reviewRule(s, r).ref != site.Ref {
		t.Fatal("没有定位到有问题的已关联目标")
	}
	r.Targets = []openapi.Target{}
	check("待添加目标")
	r.Revision = ""
	check("未关联")
	if !strings.Contains(iisState(s), "读取失败") {
		t.Fatal("查询失败被当作没有 IIS")
	}
}

// TestDraftAndPermissionFlow 核对网页两条关联且其中一条暂缺目标时的计数、定位、授权和解除流程。
func TestDraftAndPermissionFlow(t *testing.T) {
	a := localFixture()
	snap := a.state.Peek()
	snap.Sites = nil
	snap.Allowed = nil
	snap.Local.IIS, snap.Local.Administration, snap.Local.Manager = false, false, false
	a.page.Set(rulesPage)
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	if !hasControl(tt, "待添加目标") || !hasControl(tt, "本机未授权") || !hasControl(tt, "共 2 张关联证书  ·  已配置目标 1  ·  待添加目标 1") {
		t.Fatal("未正确展示一条缺授权和一条空关联")
	}
	captureView(t, tt, "rule-repair")
	click(t, tt, "解除关联")
	if p := a.pending.Peek(); p == nil || p.request.Rule.Revision != "2-200" || p.request.Rule.Targets == nil || len(p.request.Rule.Targets) != 0 || p.request.Previous == nil {
		t.Fatal("未能准确定位零目标关联")
	}
	click(t, tt, "解除证书关联")
	if len(sent) != 1 || sent[0].Rule.CertKey != snap.Certs[1].Key {
		t.Fatal("解除操作影响了其他证书")
	}
	click(t, tt, "管理目标")
	if !a.managing.Peek() || !a.linkedOnly.Peek() || hasControl(tt, "本机部署") || !hasControl(tt, "本机授权") {
		t.Fatal("规则管理和本机部署混用")
	}
	captureView(t, tt, "manage-authorization")
	click(t, tt, "本机授权")
	if p := a.pending.Peek(); p == nil || p.request.Target.Kind != "store" || p.request.Action != "allow" {
		t.Fatal("授权请求不正确")
	}
	click(t, tt, "取消")
	click(t, tt, "返回规则")
	click(t, tt, "添加目标")
	if a.linkedOnly.Peek() || !a.managing.Peek() || a.selected.Peek() != snap.Certs[1].Key {
		t.Fatal("空关联没有进入添加目标流程")
	}
	click(t, tt, "返回规则")
	click(t, tt, "关联证书")
	click(t, tt, "选择部署目标")
	if !a.managing.Peek() || hasControl(tt, "本机部署") {
		t.Fatal("选择自动部署证书进入了手动部署")
	}
	click(t, tt, targetsPage)
	if a.managing.Peek() || a.linkedOnly.Peek() || !hasControl(tt, "本机部署") {
		t.Fatal("无法从规则向导切回手动部署")
	}
	if len(sent) != 1 {
		t.Fatal("浏览流程改变了本机授权")
	}
	rows := indexCertificates(snap)
	if got := len(filterCertificates(rows, "", linked, defaultOrder, true, time.Now())); got != 2 {
		t.Fatalf("关联筛选遗漏了空关联，实际 %d", got)
	}
}

// TestLocalPage 验证本机证书清单、指纹筛选、同域名旧版本与系统工具可达性，不调用真实机器接口。
func TestLocalPage(t *testing.T) {
	a := localFixture()
	s := a.state.Peek()
	s.Local.Items[2].DER = []byte("public-fixture")
	a.page.Set(localPage)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	captureView(t, tt, "local")
	click(t, tt, "查看本机证书 orders.example.org")
	if !hasControl(tt, "订单中心 · *:443:orders.example.org") || !hasControl(tt, "导出公开证书") {
		t.Fatal("详情没有定位到实际 IIS 绑定")
	}
	captureView(t, tt, "local-detail")
	var job convert.Job
	a.files.save = func(ext string) (string, error) { return filepath.Join(t.TempDir(), "sample"+ext), nil }
	a.files.run = func(j convert.Job, done func([32]byte, error)) { job = j; done([32]byte{1}, nil) }
	click(t, tt, "导出公开证书")
	if job.Mode != convert.ToPEM || string(job.PublicDER) != "public-fixture" || job.Key != "" || job.Source != "" || job.Password != "" {
		t.Fatal("本机证书导出不应读取任何文件或私钥")
	}
	tt.Key(0, ui.KeyEscape)
	if a.modalOpen() {
		t.Fatal("详情没有关闭")
	}
	click(t, tt, "本机筛选")
	click(t, tt, localInIIS)
	if !hasControl(tt, "1 个绑定") || hasControl(tt, "无直接绑定") {
		t.Fatal("同一域名的旧证书被当作在线版本")
	}
	click(t, tt, "搜索本机证书")
	tt.Type("fe:b2 fe:b2")
	if !hasControl(tt, "查看本机证书 orders.example.org") {
		t.Fatal("不能按 Windows 风格的指纹查询")
	}
	a.localFilter.Set(allLocal)
	a.localQuery.Set("")
	tt.Resize(900, 580)
	tt.SetDark(true)
	captureView(t, tt, "local-dark")
	click(t, tt, "查看本机证书 portal-west.example.org")
	if !hasControl(tt, "无本程序部署记录，来源未核实") {
		t.Fatal("旧版证书被误归到当前账号")
	}
	click(t, tt, "关闭本机详情")
	s.Sites[1].BoundHash = s.Sites[1].Hash
	s.Sites[1].Hash = ""
	if len(localResults(localIndex(s), "", localInIIS, time.Now())) != 1 {
		t.Fatal("缺少旧私钥时不应丢失引用信息")
	}
	s.Sites[1].Store = "WebHosting"
	if len(localResults(localIndex(s), "", localInIIS, time.Now())) != 0 {
		t.Fatal("不同存储的相同指纹发生错误关联")
	}
}

// TestLocalRuleLink 旧部署副本只能跳转到安装记录对应的规则，不能按名称串到其他证书。
func TestLocalRuleLink(t *testing.T) {
	a := localFixture()
	s := a.state.Peek()
	key := s.Installed[0].CertKey
	s.Allowed[s.Sites[1].Ref] = s.Sites[1].Hash
	s.Rules = append(s.Rules, openapi.Rule{CertKey: key, ClientID: s.ID, Revision: "r3", Auto: true, Targets: []openapi.Target{{Kind: "iis", Ref: s.Sites[1].Ref, Enabled: true}}})
	a.page.Set(localPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "查看本机证书 portal-west.example.org")
	if hasControl(tt, "管理云端规则") {
		t.Fatal("没有安装记录的同名证书出现了云端管理入口")
	}
	click(t, tt, "关闭本机详情")
	click(t, tt, "查看本机证书 orders.example.org")
	visibleBox(t, tt, "管理云端规则", 900, 580)
	captureView(t, tt, "local-rule-link")
	click(t, tt, "管理云端规则")
	if a.modalOpen() || !a.managing.Peek() || a.selected.Peek() != key || a.targetRef.Peek() != s.Sites[1].Ref {
		t.Fatal("未定位到安装记录对应的规则")
	}
}

// TestLocalRefresh 独立本机刷新不能访问账号或改写既有云端结果。
func TestLocalRefresh(t *testing.T) {
	before := fixtureApp().state.Peek()
	out := perform(t.Context(), func(_ context.Context, r agent.Request) agent.Snapshot {
		if r.Action != "local" {
			t.Fatalf("意外调用 %s", r.Action)
		}
		return agent.Snapshot{Local: &deploy.LocalInventory{Manager: true}}
	}, agent.Request{Action: "local"}, before)
	if out.refreshed || len(out.state.Rules) != len(before.Rules) || !out.state.Local.Manager || len(out.state.Certs) != len(before.Certs) {
		t.Fatal("本机刷新覆盖了云端数据")
	}
}

// TestConversionUI 模拟原生文件框、口令不一致、任务完成与换页清理，不访问真实私钥。
func TestConversionUI(t *testing.T) {
	a := newApp()
	a.page.Set(convertPage)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	f := a.files
	f.pick = func(label string, exts []string) (string, error) {
		if strings.Contains(label, "私钥") {
			return "example.key", nil
		}
		return "example.org.fullchain.pem", nil
	}
	f.save = func(ext string) (string, error) { return filepath.Join(t.TempDir(), "result"), nil }
	submitted := 0
	f.run = func(j convert.Job, done func([32]byte, error)) {
		submitted++
		if j.Mode != convert.ToPFX || !strings.HasSuffix(j.Output, ".pfx") || j.Key != "example.key" || j.Password != "example-only" {
			t.Fatal("转换输入与所选文件不符")
		}
		done([32]byte{1}, nil)
	}
	click(t, tt, "选择证书文件")
	click(t, tt, "选择私钥文件")
	click(t, tt, "PFX 密码")
	tt.Type("example-only")
	click(t, tt, "转换并另存为")
	if submitted != 0 || !strings.Contains(f.problem.Peek(), "不一致") {
		t.Fatal("密码不一致仍尝试写入")
	}
	click(t, tt, "确认密码")
	tt.Type("example-only")
	f.problem.Set("")
	if strings.Contains(strings.Join(tt.Texts(), ""), "example-only") {
		t.Fatal("可见文字中有口令")
	}
	captureView(t, tt, "converter")
	tt.Resize(900, 580)
	visibleBox(t, tt, "转换并另存为", 900, 580)
	click(t, tt, "转换并另存为")
	if submitted != 1 || f.password.Peek() != "" || f.repeat.Peek() != "" || f.result.Peek() == "" {
		t.Fatal("任务结束后未清空口令或缺少结果")
	}
	click(t, tt, "转换方式")
	click(t, tt, convert.FromPFX)
	if f.source.Peek() != "" || f.result.Peek() != "" || hasControl(tt, "选择私钥文件") {
		t.Fatal("切换格式后沿用了旧输入")
	}
	click(t, tt, "PFX 密码")
	tt.Type("temporary")
	click(t, tt, settingsPage)
	if f.password.Peek() != "" {
		t.Fatal("离开页面时未清空口令")
	}
}

// TestRuleFocusRefresh 从网页返回后只更新云端规则，失效或失败的结果不能再用于编辑。
func TestRuleFocusRefresh(t *testing.T) {
	a := localFixture()
	before := a.state.Peek()
	now := a.updated.Peek()
	fresh := agent.Snapshot{ID: before.ID, Status: before.Status, Online: true, RulesLoaded: true, Rules: before.Rules[1:], DeviceDisabled: true}
	handle := func(_ context.Context, req agent.Request) agent.Snapshot {
		if req.Action != "rules" {
			t.Fatal("规则刷新触发了其他请求")
		}
		return fresh
	}
	a.applyOutcome(perform(t.Context(), handle, agent.Request{Action: "rules"}, before), now.Add(time.Minute))
	got := a.state.Peek()
	if !got.DeviceDisabled || len(got.Rules) != 1 || got.Rules[0].CertKey != before.Certs[1].Key || got.Local != before.Local || len(got.Certs) != len(before.Certs) || !a.updated.Peek().Equal(now) {
		t.Fatal("同步不完整，或误改了其他数据的同步时间")
	}
	fresh = agent.Snapshot{ID: before.ID, Online: true, Error: "失败", RuleError: "失败"}
	out := perform(t.Context(), handle, agent.Request{Action: "rules"}, got)
	if canEdit(out.state) || out.problem == "" || len(out.state.Rules) != 0 || out.state.Local != before.Local {
		t.Fatal("同步失败后仍可编辑旧规则")
	}
}

// TestManageSelectedOnly 验证在已关联和候选目标之间往返，并在停用成功后返回正确的证书列表。
func TestManageSelectedOnly(t *testing.T) {
	a := fixtureApp()
	s := a.state.Peek()
	s.Rules = s.Rules[:1]
	r := s.Rules[0]
	a.page.Set(rulesPage)
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "管理目标")
	if !hasControl(tt, "已关联的位置  ·  1 个") || hasControl(tt, "计算机证书库") || hasControl(tt, "本机部署") || hasControl(tt, "解除关联") {
		t.Fatal("已关联视图混入未关联位置或重复操作")
	}
	click(t, tt, "添加目标")
	if a.linkedOnly.Peek() || a.targetRef.Peek() == r.Targets[0].Ref || !hasControl(tt, "仅看已关联") {
		t.Fatal("没有定位到新的候选位置")
	}
	click(t, tt, "仅看已关联")
	if a.targetRef.Peek() != r.Targets[0].Ref || !a.linkedOnly.Peek() {
		t.Fatal("返回后没有恢复原绑定")
	}
	click(t, tt, "停用目标")
	p := a.pending.Peek()
	if p == nil || p.request.Previous == nil || p.request.Rule.Targets[0].Enabled || !s.Rules[0].Targets[0].Enabled {
		t.Fatal("停用未保留修改前的版本")
	}
	var submitted agent.Request
	a.submit = func(req agent.Request) { submitted = req }
	click(t, tt, "停用目标")
	updated := *s
	updated.Rules = []openapi.Rule{submitted.Rule}
	a.applyOutcome(outcome{state: &updated, savedRule: submitted.Rule.CertKey}, time.Now())
	tt.Frame()
	if a.page.Peek() != rulesPage || a.managing.Peek() || !hasControl(tt, "目标已停用") {
		t.Fatalf("管理操作完成后没有回到更新后的规则列表 %s %v", a.page.Peek(), tt.Texts())
	}
}

// TestResumeGuidance 恢复前先引导修复阻塞目标，不能隐式授权或发送必定失败的保存请求。
func TestResumeGuidance(t *testing.T) {
	a := fixtureApp()
	s := a.state.Peek()
	s.Rules = s.Rules[:1]
	s.Rules[0].Auto = false
	ref := s.Rules[0].Targets[0].Ref
	delete(s.Allowed, ref)
	a.page.Set(rulesPage)
	a.submit = func(agent.Request) { t.Fatal("授权前不应发送保存请求") }
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	click(t, tt, "开启自动部署")
	if a.modalOpen() || a.targetRef.Peek() != ref || !hasControl(tt, "本机授权") || !strings.Contains(a.message.Peek(), "本机授权") {
		t.Fatal("未引导处理失效的本机许可")
	}
}
