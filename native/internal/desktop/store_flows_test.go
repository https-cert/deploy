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
)

// TestManualImportHistory 证书管理操作可按指纹查找，不能计入云端任务或部署失败。
func TestManualImportHistory(t *testing.T) {
	events := []string{
		"12-15 09:08:14   本机证书 · 移除本机证书 · My · 88B2CB",
		"12-15 09:07:12   本机证书 · 导入证书和私钥 · My · 88B2CB",
		"12-15 09:06:12   已授权云端部署 · store",
		"12-15 09:06:11   本机 · cert_sample_002 · store · 部署失败",
	}
	rows := eventRows(events, "88b2cb", "本机证书")
	if len(rows) != 2 || rows[0].failed || rows[1].failed || len(eventRows(events, "", "部署失败")) != 1 || len(eventRows(events, "", "本机配置")) != 1 {
		t.Fatal("证书管理与部署或配置记录混淆")
	}
}

// TestAccountWhileConverting 证书处理期间不提交新账号，也不会丢失用户刚输入的内容。
func TestAccountWhileConverting(t *testing.T) {
	a := localFixture()
	a.files.running.Set(true)
	a.key.Set("example")
	a.submit = func(agent.Request) { t.Fatal("转换期间切换了云端账号") }
	a.submitKey()
	if a.key.Peek() == "" || a.pending.Peek() != nil {
		t.Fatal("丢失密钥输入或错误地打开确认窗口")
	}
}

// TestCloudPickerFlow 覆盖来源切换、搜索、直接导入、取消、另存为和从保存结果继续导入。
func TestCloudPickerFlow(t *testing.T) {
	a := localFixture()
	a.page.Set(convertPage)
	f := a.files
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	selected := a.state.Peek().Certs[0]
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	click(t, tt, "ANSSL 云端")
	click(t, tt, "选择云端证书")
	captureView(t, tt, "cloud-picker")
	click(t, tt, "检索云端证书")
	tt.Type("portal-west")
	click(t, tt, "选择 "+selected.Domain+" "+selected.Key)
	if a.pickingCloud.Peek() || f.cloud.Peek() == nil || f.cloud.Peek().Key != selected.Key || hasControl(tt, "选择私钥文件") || len(sent) != 0 {
		t.Fatal("选择证书触发额外操作或错误复用本地文件")
	}
	captureView(t, tt, "cloud-converter")
	n := 0
	f.inspect = func(j convert.Job, done func(*agent.ImportPlan, error)) {
		n++
		if j.Mode != convert.CloudPFX || j.Cloud.Key != selected.Key || j.Key != "" || j.Password != "" || j.Output != "" {
			t.Fatal("直接导入需要密码、文件或丢失了证书来源")
		}
		done(&agent.ImportPlan{Info: a.state.Peek().Local.Items[0], CertKey: selected.Key}, nil)
	}
	click(t, tt, "转换并导入")
	if n != 1 || !hasControl(tt, "确认导入") || len(sent) != 0 {
		t.Fatal("没有先核对导入内容")
	}
	captureView(t, tt, "direct-import")
	tt.Key(0, ui.KeyEscape)
	if a.modalOpen() || len(sent) != 0 {
		t.Fatal("取消后执行了写操作")
	}
	f.save = func(_ string) (string, error) { return filepath.Join(t.TempDir(), "server"), nil }
	f.run = func(j convert.Job, done func([32]byte, error)) {
		if j.Mode != convert.CloudPFX || !strings.HasSuffix(j.Output, ".pfx") || j.Cloud.Key != selected.Key || j.Password != "test-only" {
			t.Fatal("另存为未使用选中的证书")
		}
		done([32]byte{1}, nil)
	}
	click(t, tt, "PFX 密码")
	tt.Type("test-only")
	click(t, tt, "确认密码")
	tt.Type("test-only")
	click(t, tt, "转换并另存为")
	if f.password.Peek() != "" || f.repeat.Peek() != "" {
		t.Fatal("另存后未清理用户密码")
	}
	click(t, tt, "导入此文件")
	if a.imports.source.Peek() != f.result.Peek() || a.imports.expected != f.digest || a.imports.password.Peek() != "" || a.imports.mode.Peek() != convert.ImportPFX {
		t.Fatal("继续导入时文件路径、摘要或密码不正确")
	}
	tt.Key(0, ui.KeyEscape)
	click(t, tt, "输出格式")
	click(t, tt, convert.CloudPEM)
	if f.cloud.Peek() == nil || f.cloud.Peek().Key != selected.Key || f.result.Peek() != "" || hasControl(tt, "PFX 密码") {
		t.Fatal("切换格式丢失选中的证书或残留旧格式字段")
	}
	click(t, tt, "本地文件")
	if f.cloud.Peek() != nil || f.mode.Peek() != convert.ToPFX || !hasControl(tt, "选择私钥文件") {
		t.Fatal("返回本地模式仍然使用云端输入")
	}
}

// TestManualFileFlow 小窗口下手动选择文件，取消不写入，确认后只写一次且定位到对应指纹。
func TestManualFileFlow(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	imp := a.imports
	imp.pick = func(_ string, _ []string) (string, error) { return "portal.example.org.p12", nil }
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	click(t, tt, "导入证书")
	click(t, tt, "选择证书文件")
	click(t, tt, "PFX 密码")
	tt.Type("test-pass")
	captureView(t, tt, "manual-import")
	tt.Key(0, ui.KeyEscape)
	if a.modalOpen() || imp.password.Peek() != "" || imp.source.Peek() != "" || len(sent) != 0 {
		t.Fatal("关闭窗口后保留密码或文件")
	}
	click(t, tt, "导入证书")
	click(t, tt, "文件类型")
	click(t, tt, convert.ImportPair)
	if !hasControl(tt, "选择私钥文件") || hasControl(tt, "PFX 密码") {
		t.Fatal("PEM 输入项不正确")
	}
	click(t, tt, "文件类型")
	click(t, tt, convert.ImportPublic)
	imp.pick = func(_ string, _ []string) (string, error) { return "portal.crt", nil }
	click(t, tt, "选择证书文件")
	item := a.state.Peek().Local.Items[0]
	item.HasKey = false
	imp.inspect = func(j convert.Job, done func(*agent.ImportPlan, error)) {
		if j.Mode != convert.ImportPublic || j.Key != "" || j.Password != "" || j.Source != "portal.crt" {
			t.Fatal("输入的公开证书错误")
		}
		done(&agent.ImportPlan{Info: item}, nil)
	}
	click(t, tt, "预览导入")
	if !hasControl(tt, "仅公开证书") || len(sent) != 0 || a.importOpen.Peek() {
		t.Fatal("预览未明确私钥状态或已提前提交")
	}
	visibleBox(t, tt, "确认导入", 900, 580)
	captureView(t, tt, "public-preview")
	click(t, tt, "确认导入")
	if len(sent) != 1 || sent[0].Action != "import" || sent[0].Import == nil || sent[0].Import.Info.HasKey {
		t.Fatal("确认导入写入的内容错误")
	}
	count := 0
	before := a.state.Peek()
	out := perform(t.Context(), func(_ context.Context, r agent.Request) agent.Snapshot {
		count++
		if r.Action != "local" && r.Action != "import" {
			t.Fatal("本地导入触发云端刷新")
		}
		return *before
	}, sent[0], before)
	a.localQuery.Set("old.example.test")
	a.localFilter.Set(localExpired)
	a.applyOutcome(out, time.Now())
	tt.Frame()
	if count != 2 || a.page.Peek() != localPage || a.localQuery.Peek() != "" || a.justImported.Peek() != identityKey(item.ID) || a.localFilter.Peek() != allLocal || out.success == "" {
		t.Fatal("导入完成后未清除搜索或未保留副本标识")
	}
	if !hasControl(tt, "查看本机证书 "+item.Name) || !hasControl(tt, "查看本机证书 orders.example.org") || !hasControl(tt, "刚导入") {
		t.Fatal("导入后没有同时展示新旧证书")
	}
	captureView(t, tt, "after-import")
}

// TestRemovalConfirmation 已绑定的条目禁止操作，未绑定的精确副本需核对末六位，Esc 不提交。
func TestRemovalConfirmation(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	var sent []agent.Request
	a.submit = func(r agent.Request) { sent = append(sent, r) }
	click(t, tt, "查看本机证书 orders.example.org")
	click(t, tt, "删除本机证书")
	if a.removing.Peek() != nil || !a.modalOpen() {
		t.Fatal("允许直接删除已绑定的证书")
	}
	click(t, tt, "关闭本机详情")
	click(t, tt, "查看本机证书 portal-west.example.org")
	click(t, tt, "删除本机证书")
	visibleBox(t, tt, "确认删除", 900, 580)
	visibleBox(t, tt, "指纹末 6 位", 900, 580)
	captureView(t, tt, "remove-confirm")
	click(t, tt, "指纹末 6 位")
	tt.Type("123456")
	click(t, tt, "确认删除")
	if len(sent) != 0 || !a.modalOpen() {
		t.Fatal("指纹不符仍提交")
	}
	tt.Key(0, ui.KeyEscape)
	if len(sent) != 0 || a.modalOpen() {
		t.Fatal("按 Esc 时仍提交")
	}
	click(t, tt, "查看本机证书 portal-west.example.org")
	click(t, tt, "删除本机证书")
	click(t, tt, "指纹末 6 位")
	tt.Type("aaaaaa")
	click(t, tt, "确认删除")
	if len(sent) != 1 || sent[0].Action != "remove" || sent[0].Remove == nil || !sent[0].Remove.ID.Equal(a.state.Peek().Local.Items[0].ID) || sent[0].Rule.CertKey != "" {
		t.Fatal("删除要求作用于指定本机副本")
	}
}

// TestCloudDetailEntry 从云端详情跳转保留当前证书，切出页面不能复用过时的任务。
func TestCloudDetailEntry(t *testing.T) {
	a := localFixture()
	tt := ui.NewTester(a.view, 1080, 730)
	defer tt.Close()
	cert := a.state.Peek().Certs[0]
	click(t, tt, "查看 "+cert.Domain)
	click(t, tt, "转换证书")
	if f := a.files; a.page.Peek() != convertPage || f.cloud.Peek() == nil || f.cloud.Peek().Key != cert.Key || !hasControl(tt, cert.Domain) {
		t.Fatal("切换至转换页后选中证书丢失")
	}
	var complete func(*agent.ImportPlan, error)
	a.files.inspect = func(_ convert.Job, done func(*agent.ImportPlan, error)) { complete = done }
	click(t, tt, "转换并导入")
	click(t, tt, localPage)
	if complete == nil {
		t.Fatal("未准备导入")
	}
	complete(&agent.ImportPlan{Info: deploy.LocalCertificate{Name: "late"}}, nil)
	if a.modalOpen() || a.files.cloud.Peek() != nil {
		t.Fatal("打开了迟到的导入弹窗")
	}
}

// TestManualSourceFilter 只靠证书库和指纹匹配来源，不能因域名相同而混淆手动和云端副本。
func TestManualSourceFilter(t *testing.T) {
	a := localFixture()
	s := a.state.Peek()
	manual := s.Local.Items[3]
	s.Installed = append(s.Installed, agent.Receipt{ID: manual.ID, At: time.Now()})
	rows := localIndex(s)
	picked := localResults(rows, manual.Name, localManual, time.Now())
	online := localResults(rows, manual.Name, localRecorded, time.Now())
	if len(picked) != 1 || !picked[0].cert.ID.Equal(manual.ID) || len(online) != 1 || online[0].cert.ID.Equal(manual.ID) {
		t.Fatal("同名的手动与云端安装记录未区分")
	}
}

// TestOfflineSource 未连接时可从转换页找到登录入口，本机文件导入仍可独立打开。
func TestOfflineSource(t *testing.T) {
	a := localFixture()
	s := a.state.Peek()
	s.ID, s.Online, s.Certs = "", false, nil
	a.submit = func(agent.Request) { t.Fatal("离线操作触发了网络请求") }
	a.page.Set(convertPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	click(t, tt, "ANSSL 云端")
	if hasControl(tt, "选择云端证书") || !hasControl(tt, "前往连接设置") {
		t.Fatal("未登录时仍能选择云端证书")
	}
	click(t, tt, localPage)
	click(t, tt, "导入证书")
	if !a.importOpen.Peek() || !hasControl(tt, "选择证书文件") {
		t.Fatal("离线时未提供文件导入")
	}
}

// TestLocalViewer 无管理员权限仍可使用文件转换，不显示本机写入入口。
func TestLocalViewer(t *testing.T) {
	a := localFixture()
	a.state.Peek().ReadOnly = true
	a.page.Set(localPage)
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	if hasControl(tt, "导入证书") {
		t.Fatal("查看模式显示了本机导入")
	}
	click(t, tt, "查看本机证书 portal-west.example.org")
	if hasControl(tt, "删除本机证书") {
		t.Fatal("查看模式显示了删除入口")
	}
	tt.Key(0, ui.KeyEscape)
	click(t, tt, convertPage)
	if hasControl(tt, "转换并导入") || !hasControl(tt, "转换并另存为") {
		t.Fatal("查看模式的操作范围有误")
	}
}
