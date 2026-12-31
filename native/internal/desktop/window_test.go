package desktop

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// TestMaintenanceDialog 使用最小窗口确认跨午夜设置、到期提示及提交给执行器的精确时段。
func TestMaintenanceDialog(t *testing.T) {
	a := localFixture()
	snap := a.state.Peek()
	snap.Sites = snap.Sites[:1]
	site := &snap.Sites[0]
	c := snap.Local.Items[0]
	site.Hash, site.BoundHash, site.Store = c.ID.Hash, c.ID.Hash, c.ID.Store
	snap.Allowed = map[string]string{site.Ref: c.ID.Hash}
	if !strings.Contains(windowRisk(snap, c.NotAfter.Add(time.Minute)), "到期") {
		t.Fatal("即将错过到期日的维护时段没有提示")
	}
	window := agent.MaintenanceWindow{Enabled: true, Start: 23, End: 3}
	a.windowDraft.Set(&window)
	var sent agent.Request
	a.submit = func(r agent.Request) { sent = r }
	tt := ui.NewTester(a.view, 900, 580)
	defer tt.Close()
	captureView(t, tt, "maintenance")
	click(t, tt, "保存时段")
	if sent.Action != "maintenance" || sent.Window != window || a.modalOpen() {
		t.Fatal("时段保存结果错误")
	}
}
