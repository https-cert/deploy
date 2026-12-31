package desktop

import (
	"path/filepath"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// csrDialog 管理本机请求，域名输入只存在于当前弹窗，重新导出沿用原密钥和请求。
func (a *app) csrDialog(panel ui.Element) {
	f := a.imports
	input := ui.NewSignal("")
	dismiss := func() { a.csrOpen.Set(false) }
	ui.OnCleanup(f.clear)
	dialogFrame(panel, "证书申请", "关闭证书申请", certIcon, false, dismiss, func() {
		ui.Text("生成 CSR").Style(bold)
		ui.Text("输入完整域名，用逗号或空格分隔。Windows 会创建不可导出的 ECDSA P-256 机器密钥，请在本机安装签发结果。").Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
		ui.TextInput(input).Label("申请域名").Placeholder("example.org, *.example.org").Style(field, s.Width(s.Fill)).Disabled(f.running)
		ui.Dynamic(func() {
			if strings.TrimSpace(input.Get()) == "" {
				return
			}
			names, err := deploy.RequestNames(input.Get())
			if err != nil {
				ui.Text(err.Error()).Style(muted, s.TextColor(danger), s.Width(s.Fill))
				return
			}
			ui.Text(strings.Join(names, "、")).Style(muted, s.Width(s.Fill), s.BreakAll(true))
		})
		ui.Dynamic(func() {
			if f.running.Get() {
				ui.Text("正在核对签发结果…").Style(muted)
			}
			if issue := f.problem.Get(); issue != "" {
				ui.Text(issue).Style(muted, s.TextColor(danger), s.Width(s.Fill), s.BreakAll(true))
			}
		})
		ui.Dynamic(func() {
			pending := a.state.Get().Enrollments
			if len(pending) == 0 {
				return
			}
			ui.Textf("待安装的申请（%d）", len(pending)).Style(bold)
			for _, e := range pending {
				ui.Column().Style(s.Width(s.Fill), s.Gap(6), s.Padding(12), s.Background(soft), s.Radius(8)).Children(func() {
					ui.Text(strings.Join(e.Names, "、")).Style(bold, s.Width(s.Fill), s.BreakAll(true))
					ui.Text(e.At.Local().Format(time.DateTime)+" · "+e.ID).Style(caption, s.Width(s.Fill), s.BreakAll(true))
					ui.Row().Style(row).Children(func() {
						label := "重新导出"
						if len(e.CSR) == 0 {
							label = "继续生成"
						}
						ui.Button(label).Style(control).Disabled(f.running).OnClick(func() { a.saveRequest("", e.ID) })
						if len(e.CSR) > 0 {
							ui.Button("安装签发结果").Style(control).Disabled(f.running).OnClick(func() { a.selectIssued(e.ID) })
						}
					})
				})
			}
		})
	}, func() {
		ui.Button("关闭").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton("生成并保存 CSR").Style(control).Disabled(func() bool {
			_, err := deploy.RequestNames(input.Get())
			return err != nil || f.running.Get() || a.busy.Get()
		}).OnClick(func() { a.saveRequest(input.Peek(), "") })
	})
}

// saveRequest 用户选择新文件后才发起生成，取消选择时保留输入，不创建密钥。
func (a *app) saveRequest(names, id string) {
	if !a.csrOpen.Peek() || a.files.save == nil || a.busy.Peek() || a.imports.running.Peek() {
		return
	}
	generation := a.imports.generation
	path, err := a.files.save(".csr")
	if !a.csrOpen.Peek() || generation != a.imports.generation {
		return
	}
	if err != nil {
		a.imports.problem.Set("无法选择保存位置")
		return
	}
	if path == "" {
		return
	}
	if filepath.Ext(path) == "" {
		path += ".csr"
	}
	if !convert.ValidCSRPath(path) {
		a.imports.problem.Set("请选择本机的 .csr 新文件")
		return
	}
	a.csrOpen.Set(false)
	a.submit(agent.Request{Action: "csr", CSRNames: names, OperationID: id, CSRPath: path})
}

// selectIssued 选择公开签发结果后复用限时导入预览，弹窗取消或重新打开时丢弃上次异步结果。
func (a *app) selectIssued(id string) {
	f := a.imports
	if !a.csrOpen.Peek() || a.busy.Peek() || f.running.Peek() || f.pick == nil || f.inspect == nil {
		return
	}
	generation := f.generation
	path, err := f.pick("选择签发结果", []string{"pem", "cer", "crt", "der"})
	if generation != f.generation || !a.csrOpen.Peek() {
		return
	}
	if err != nil {
		f.problem.Set("无法选择签发结果")
		return
	}
	if path == "" {
		return
	}
	f.problem.Set("")
	f.running.Set(true)
	f.inspect(convert.Job{Mode: convert.ImportPublic, Source: path, EnrollmentID: id}, func(plan *agent.ImportPlan, err error) {
		f.running.Set(false)
		if generation != f.generation || !a.csrOpen.Peek() {
			plan.Discard()
			return
		}
		if err != nil {
			f.problem.Set(err.Error())
			return
		}
		if plan == nil || plan.EnrollmentID != id {
			plan.Discard()
			f.problem.Set("申请已变化，请刷新后核对")
			return
		}
		a.csrOpen.Set(false)
		a.importPreview.Set(plan)
	})
}
