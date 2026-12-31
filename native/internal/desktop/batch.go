package desktop

import (
	"fmt"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// batchSelection 将筛选结果固定在打开窗口的一刻。完成后仅保留逐项结果，不自动重试。
type batchSelection struct {
	rows    []localRow                 // rows 保留用户看到的精确 DER 和私钥状态。
	results []agent.CertificateOutcome // results 包括成功、跳过及失败原因。
}

const (
	checkBatch  = "检查引用"
	retainBatch = "保留版本"
	adoptBatch  = "纳入本机管理"
	removeBatch = "移除旧副本"
)

// batchReason 预览依据来自当前清单。执行器会独立核对实际证书和当时所有的引用。
func batchReason(snap *agent.Snapshot, row localRow, action string) string {
	switch action {
	case removeBatch:
		return agent.BatchRemovalProblem(snap, row.cert, time.Now())
	case retainBatch:
		if row.retained {
			return "当前账号已保留此版本"
		}
		if !row.cert.HasKey || !row.cert.Website {
			return "仅保留带私钥的网站证书"
		}
	case adoptBatch:
		if !row.receipt.At.IsZero() {
			return "已有本机记录"
		}
		if !row.cert.Website {
			return "仅纳入网站证书"
		}
	}
	return ""
}

// batchDialog 每页只创建少量勾选框，切换操作会清除原选择，禁止将检查范围直接用于移除。
func (a *app) batchDialog(plan *batchSelection, panel ui.Element) {
	dismiss := func() { a.batch.Set(nil) }
	if len(plan.results) > 0 {
		batchResults(panel, plan.results, dismiss)
		return
	}
	action := ui.NewSignal(checkBatch)
	page := ui.NewSignal(0)
	const limit = 10
	snap := a.state.Peek()
	selected := make([]*ui.Signal[bool], len(plan.rows))
	for i := range selected {
		selected[i] = ui.NewSignal(false)
	}
	ui.Watch(action.Get, func(_, _ string) {
		for _, pick := range selected {
			pick.Set(false)
		}
		page.Set(0)
	})
	count := ui.NewMemo(func() int {
		n := 0
		for _, pick := range selected {
			if pick.Get() {
				n++
			}
		}
		return n
	})
	dialogFrame(panel, "批量管理本机证书", "关闭批量管理", certIcon, false, dismiss, func() {
		ui.Row().Style(row).Children(func() {
			ui.Select(action, []string{checkBatch, adoptBatch, retainBatch, removeBatch}).Label("批量操作").Style(field, stretch)
			if len(plan.rows) > limit {
				ui.Button("上一页").Style(control).Disabled(func() bool { return page.Get() == 0 }).OnClick(func() { page.Set(page.Peek() - 1) })
				ui.Button("下一页").Style(control).Disabled(func() bool { return (page.Get()+1)*limit >= len(plan.rows) }).OnClick(func() { page.Set(page.Peek() + 1) })
			}
		})
		ui.Dynamic(func() {
			mode := action.Get()
			start := page.Get() * limit
			end := min(len(plan.rows), start+limit)
			ui.Row().Style(row).Children(func() {
				ui.Text(fmt.Sprintf("第 %d–%d 项，共 %d 项", start+1, end, len(plan.rows))).Style(muted, stretch)
				if mode != removeBatch {
					ui.Button("全选本页").Style(flat).OnClick(func() {
						for i := start; i < end; i++ {
							selected[i].Set(batchReason(snap, plan.rows[i], mode) == "")
						}
					})
				}
			})
			for i := start; i < end; i++ {
				item := plan.rows[i]
				cert := item.cert
				reason := batchReason(snap, item, mode)
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Checkbox(selected[i], cert.Name).Label("选择副本 " + identityKey(cert.ID)).Disabled(reason != "")
					ui.Text(cert.ID.Store+" · "+cert.NotAfter.Format(time.DateOnly)+" · "+cert.ID.Hash).Style(caption, s.Width(s.Fill), s.BreakAll(true))
					if reason != "" {
						ui.Text(reason).Style(muted, s.TextColor(amber), s.Width(s.Fill))
					} else if mode == removeBatch {
						basis := "已过期"
						if item.replaced {
							basis = "已替换"
						}
						ui.Text(basis + "，已核对本机来源及引用").Style(caption)
					}
				})
			}
		})
	}, func() {
		ui.Text(func() string { return fmt.Sprintf("已选择 %d 项", count.Get()) }).Style(muted, stretch)
		ui.Button("取消").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton("预览操作").Style(control).Disabled(func() bool { return count.Get() == 0 || a.busy.Get() }).OnClick(func() {
			if a.batch.Peek() != plan || a.busy.Peek() {
				return
			}
			var certs []deploy.LocalCertificate
			for i, pick := range selected {
				if pick.Peek() {
					certs = append(certs, plan.rows[i].cert)
				}
			}
			if len(certs) == 0 {
				return
			}
			dismiss()
			a.previewBatch(action.Peek(), certs)
		})
	})
}

// previewBatch 按项显示完整指纹，确认后由执行器按同一顺序处理；批量移除不提供默认全选。
func (a *app) previewBatch(mode string, certs []deploy.LocalCertificate) {
	var action, impact string
	switch mode {
	case checkBatch:
		action, impact = "batchCheck", "只读核对 IIS、HTTP.sys、FTP、恢复记录和版本保护。"
	case retainBatch:
		action, impact = "batchRetain", "为所选版本增加整机移除保护，当前账号可逐项解除保留。"
	case adoptBatch:
		action, impact = "batchAdopt", "记录选定的第三方证书，方便按来源筛选。部署权限仍需逐项授权。"
	case removeBatch:
		action, impact = "batchRemove", "从计算机证书库逐项移除所选旧副本。请先确认其他程序的使用情况和备份。引用或保护状态变化时将跳过对应项。"
	default:
		return
	}
	fields := make([]dialogField, 0, len(certs))
	for _, cert := range certs {
		fields = append(fields, dialogField{cert.ID.Store, cert.Name + "\n" + cert.ID.Hash})
	}
	a.ask(fmt.Sprintf("确认%s（%d 项）", mode, len(certs)), impact, agent.Request{Action: action, Batch: certs}, fields...)
}

// batchResults 保留每项判断依据，筛选受保护或执行失败的条目时不改变已完成项。
func batchResults(panel ui.Element, results []agent.CertificateOutcome, dismiss func()) {
	filter := ui.NewSignal("全部结果")
	done := 0
	for _, r := range results {
		if r.Done {
			done++
		}
	}
	dialogFrame(panel, "批量操作结果", "关闭批量结果", certIcon, false, dismiss, func() {
		ui.Row().Style(row).Children(func() {
			ui.Text(fmt.Sprintf("已通过 %d 项，需核对 %d 项", done, len(results)-done)).Style(muted, stretch)
			ui.Select(filter, []string{"全部结果", "已通过", "需核对"}).Label("批量结果筛选").Style(field, s.Width(140))
		})
		ui.Dynamic(func() {
			choice := filter.Get()
			for _, r := range results {
				if choice == "已通过" && !r.Done || choice == "需核对" && r.Done {
					continue
				}
				color := amber
				if r.Done {
					color = positive
				}
				ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
					ui.Text(r.Name).Style(bold, s.Width(s.Fill), s.BreakAll(true))
					ui.Text(r.ID.Store+" · "+r.ID.Hash).Style(caption, s.Width(s.Fill), s.BreakAll(true))
					ui.Text(r.Detail).Style(muted, s.TextColor(color), s.Width(s.Fill))
				})
			}
		})
	}, func() {
		ui.Button("完成").Style(control).OnClick(dismiss).AutoFocus()
	})
}
