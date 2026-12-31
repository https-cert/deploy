package desktop

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// diagnosticsRow 在无账号或后台配置需要恢复时也允许用户主动检查运行环境。
func (a *app) diagnosticsRow() {
	settingRow("环境诊断", "检查权限、系统组件和 ANSSL 连接，预览脱敏报告。", func() {
		ui.Button("检查环境").Style(control).Disabled(a.busy).OnClick(func() {
			if a.diagnose != nil {
				a.diagnose()
			}
		})
	})
}

// bindDiagnostics 让网络、系统检查和文件写入都在后台执行，保存位置由用户选择。
func (d *desktop) bindDiagnostics(ctx context.Context) {
	a := d.model
	window := ui.Current()
	a.diagnose = func() {
		if ctx.Err() != nil || a.busy.Peek() || a.modalOpen() {
			return
		}
		a.busy.Set(true)
		a.activity.Set("正在检查运行环境…")
		a.message.Set("")
		d.jobs.Go(func() {
			report := d.worker.Diagnose(ctx)
			if ctx.Err() != nil {
				return
			}
			window.Post(func() {
				if ctx.Err() != nil {
					return
				}
				a.busy.Set(false)
				a.activity.Set("")
				if a.page.Peek() == settingsPage && !a.modalOpen() {
					a.report.Set(&report)
				}
			})
		})
	}
	a.saveReport = func(report *agent.DiagnosticReport) {
		if ctx.Err() != nil || a.busy.Peek() || report == nil || report != a.report.Peek() {
			return
		}
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent: d.window, Title: "保存诊断包", DefaultPath: "ANSSL-diagnostics.zip",
			Filters: []mygo.FileFilter{{Name: "ZIP 压缩包", Extensions: []string{"zip"}}},
		})
		if err != nil {
			window.AddToast(ui.Toast{Title: "无法打开保存窗口"})
			return
		}
		if path == "" {
			return
		}
		if !strings.EqualFold(filepath.Ext(path), ".zip") {
			path += ".zip"
		}
		a.busy.Set(true)
		d.jobs.Go(func() {
			err := report.Save(path)
			if ctx.Err() != nil {
				return
			}
			window.Post(func() {
				if ctx.Err() != nil {
					return
				}
				a.busy.Set(false)
				title := "诊断包已保存到本机"
				if err != nil {
					title = err.Error()
				} else if a.report.Peek() == report {
					a.report.Set(nil)
				}
				window.AddToast(ui.Toast{Title: title, Timeout: 4 * time.Second})
			})
		})
	}
}

// reportDialog 展示将要导出的全部内容，关闭弹窗即可放弃保存。
func (a *app) reportDialog(report *agent.DiagnosticReport, panel ui.Element) {
	dismiss := func() { a.report.Set(nil) }
	dialogFrame(panel, "环境诊断报告", "关闭诊断报告", shieldIcon, false, dismiss, func() {
		ui.Text(report.Text()).Style(s.Width(s.Fill), s.LineHeight(1.55), s.FontSize(14), s.BreakAll(true))
	}, func() {
		ui.Button("关闭").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton("保存诊断包").Style(control).Disabled(a.busy).OnClick(func() {
			if a.saveReport != nil {
				a.saveReport(report)
			}
		})
	})
}
