package desktop

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// TestBatchPreview 在最小窗口验证勾选、预览、确认及结果筛选入口，不能越过确认直接处理整页。
func TestBatchPreview(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	var sent agent.Request
	a.submit = func(r agent.Request) { sent = r }
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	captureView(t, tt, "local-batch")
	click(t, tt, "批量管理")
	captureView(t, tt, "batch")
	click(t, tt, "全选本页")
	click(t, tt, "预览操作")
	if sent.Action != "" || a.pending.Peek() == nil {
		t.Fatal("预览直接执行了检查")
	}
	click(t, tt, "确认检查引用（5 项）")
	if sent.Action != "batchCheck" || len(sent.Batch) != 5 {
		t.Fatalf("选择范围错误 %s %d", sent.Action, len(sent.Batch))
	}
	a.batch.Set(&batchSelection{results: []agent.CertificateOutcome{{ID: sent.Batch[0].ID, Name: "订单", Done: true, Detail: "未发现引用"}, {ID: sent.Batch[1].ID, Name: "商城", Detail: "FTP 正在使用"}}})
	captureView(t, tt, "batch-results")
	if !hasControl(tt, "批量结果筛选") {
		t.Fatal("缺少批量结果筛选")
	}
	click(t, tt, "完成")
	if a.modalOpen() {
		t.Fatal("关闭后仍有操作待确认")
	}
}

// TestBatchFilters 覆盖实际引用、残留指纹、保护项和引用读取失败，避免把未核对显示成未引用。
func TestBatchFilters(t *testing.T) {
	snap := localFixture().state.Peek()
	items := snap.Local.Items
	snap.Sites = snap.Sites[:1]
	snap.Sites[0].Store = "My"
	snap.Sites[0].BoundHash = items[0].ID.Hash
	snap.Sites[0].Hash = items[1].ID.Hash
	snap.Protected = []agent.ProtectedCertificate{{ID: items[3].ID, Retained: true}}
	snap.ExternalReferences = []agent.ProtectedCertificate{{ID: items[4].ID}}
	rows := localIndex(snap)
	if len(localResults(rows, "", localRetained, time.Now())) != 1 || len(localResults(rows, "", localUnused, time.Now())) != 1 {
		t.Fatal("未能区分保留和实际引用")
	}
	snap.ReferenceProblem = "读取失败"
	if len(localResults(localIndex(snap), "", localUnused, time.Now())) != 0 {
		t.Fatal("读取失败仍显示未引用")
	}
}

// TestAccessibleManagement 在最小窗口切换高对比度、深浅色和高 DPI，要求键盘仍能预览和安全取消。
func TestAccessibleManagement(t *testing.T) {
	a := localFixture()
	a.page.Set(localPage)
	a.submit = func(r agent.Request) { t.Fatal("键盘取消不应执行", r.Action) }
	var theme *ui.Theme
	tt := ui.NewTester(func() {
		ctx := ui.Current()
		a.view()
		ui.Effect(func() { theme = ctx.Theme() })
	}, 900, 580)
	defer tt.Close()
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Type("example")
	for _, scale := range []float32{1.25, 1.5, 2} {
		tt.SetScale(scale)
		tt.SetDark(scale == 1.5)
		tt.SetPreferences(ui.Preferences{HighContrast: true, TextScale: 1.25, ReduceMotion: true})
		tt.Advance(150 * time.Millisecond)
		if theme == nil || theme.Focus != theme.Text || theme.TextMuted != theme.Text || theme.FontSize < 17 {
			t.Fatal("未跟随系统对比度或文字缩放")
		}
		if a.localQuery.Peek() != "example" {
			t.Fatal("系统设置变化清空搜索")
		}
		for _, label := range []string{"搜索本机证书", "批量管理", "导入证书"} {
			visibleBox(t, tt, label, 900, 580)
		}
		if err := tt.Focus("批量管理"); err != nil {
			t.Fatal(err)
		}
		tt.Key(0, ui.KeyEnter)
		tt.Advance(150 * time.Millisecond)
		visibleBox(t, tt, "预览操作", 900, 580)
		if !tt.Focused("取消") {
			t.Fatal("打开批量窗口后焦点不在安全操作")
		}
		if scale == 1.5 {
			captureView(t, tt, "batch-contrast")
		}
		tt.Key(0, ui.KeyEscape)
		if a.modalOpen() {
			t.Fatal("Escape 无法关闭批量窗口")
		}
	}
	tt.SetPreferences(ui.Preferences{TextScale: 1})
	tt.Advance(time.Second)
	if theme.Focus == theme.Text || theme.FontSize != 14 {
		t.Fatal("系统偏好还原后仍残留旧调色板")
	}
}
