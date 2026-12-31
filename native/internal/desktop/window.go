package desktop

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// windowRow 以本机时区展示已保存设置，弹窗草稿只在确认后生效。
func (a *app) windowRow(w agent.MaintenanceWindow) {
	hint := "全天接收已授权的云端部署任务。"
	if !w.Valid() {
		hint = "当前时段配置无效，自动部署已暂停，请重新设置。"
	} else if w.Enabled {
		end := ""
		if w.End < w.Start {
			end = "次日 "
		}
		hint = fmt.Sprintf("本机时间每天 %02d:00 至%s%02d:00 接受新任务。", w.Start, end, w.End)
	}
	settingRow("自动部署时段", hint, func() {
		ui.Button("设置时段").Style(control).Disabled(a.busy).OnClick(func() { a.windowDraft.Set(&w) })
	})
}

// windowRisk 只汇总已授权绑定，未读到有效期时要求管理员核对；刷新过的本机清单优先给出精确时间。
func windowRisk(snap *agent.Snapshot, next time.Time) string {
	dates := map[string]time.Time{}
	if snap.Local != nil {
		for _, c := range snap.Local.Items {
			dates[identityKey(c.ID)] = c.NotAfter
		}
	}
	missing, risks := 0, 0
	seen := map[string]bool{}
	for _, b := range snap.Sites {
		if _, ok := snap.Allowed[b.Ref]; !ok || seen[b.Ref] {
			continue
		}
		seen[b.Ref] = true
		id := deploy.Identity{Store: b.Store, Hash: cmp.Or(b.BoundHash, b.Hash)}
		expires := dates[identityKey(id)]
		if expires.IsZero() {
			expires, _ = time.ParseInLocation(time.DateOnly, b.Expires, next.Location())
		}
		if expires.IsZero() {
			missing++
		} else if !expires.After(next) {
			risks++
		}
	}
	for ref := range snap.Allowed {
		if ref != "store" && !seen[ref] {
			missing++
		}
	}
	if risks > 0 {
		return fmt.Sprintf("有 %d 个已授权绑定可能在下次可执行前到期。请先手动部署或提前开始时间。", risks)
	}
	if missing > 0 {
		return fmt.Sprintf("有 %d 个已授权绑定缺少到期信息，请刷新本机证书后核对。", missing)
	}
	return ""
}

// windowDialog 整点菜单允许跨午夜设置，保留手动部署和紧急回滚能力。
func (a *app) windowDialog(initial *agent.MaintenanceWindow, panel ui.Element) {
	dismiss := func() { a.windowDraft.Set(nil) }
	w := *initial
	if !w.Valid() || w.Start == w.End {
		w.Start, w.End = 1, 5
	}
	hours := make([]string, 24)
	for i := range hours {
		hours[i] = fmt.Sprintf("%02d:00", i)
	}
	on := ui.NewSignal(w.Enabled)
	start, end := ui.NewSignal(hours[w.Start]), ui.NewSignal(hours[w.End])
	value := ui.NewMemo(func() agent.MaintenanceWindow {
		return agent.MaintenanceWindow{Enabled: on.Get(), Start: slices.Index(hours, start.Get()), End: slices.Index(hours, end.Get())}
	})
	dialogFrame(panel, "自动部署时段", "关闭时段设置", autoIcon, false, dismiss, func() {
		settingRow("限制新任务的开始时间", "按 Windows 本机时间计算。手动部署、已开始的操作和恢复检查可以随时执行。", func() {
			ui.Switch(on, "").Label("启用维护时段")
		})
		ui.Show(on.Get, func() {
			ui.Row().Style(row).Children(func() {
				ui.Text("开始").Style(muted)
				ui.Select(start, hours).Style(field, stretch).Label("开始时间")
				ui.Text(func() string {
					if value.Get().End < value.Get().Start {
						return "次日结束"
					}
					return "结束"
				}).Style(muted)
				ui.Select(end, hours).Style(field, stretch).Label("结束时间")
			})
			ui.Dynamic(func() {
				current := value.Get()
				if !current.Valid() {
					ui.Text("开始和结束时间需要不同。").Style(muted, s.TextColor(danger))
					return
				}
				now := time.Now()
				next := current.NextOpen(now)
				message := "当前处于维护时段"
				if next.After(now) {
					message = "下次开始时间为 " + next.Format("01-02 15:04")
				}
				ui.Text(message).Style(muted)
				if warning := windowRisk(a.state.Get(), next); warning != "" {
					ui.Text(warning).Style(muted, s.TextColor(amber), s.Width(s.Fill), s.LineHeight(1.5))
				}
			})
			ui.Text("时段外会向云端返回可重试状态。本机不排队，云端重试耗尽后需重新发起。").Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
		})
	}, func() {
		ui.Button("取消").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton("保存时段").Style(control).Disabled(func() bool { return a.busy.Get() || !value.Get().Valid() }).OnClick(func() {
			next := value.Peek()
			if a.windowDraft.Peek() != initial || !next.Valid() || a.busy.Peek() {
				return
			}
			dismiss()
			a.submit(agent.Request{Action: "maintenance", Window: next})
		})
	})
}
