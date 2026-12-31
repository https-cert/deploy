package desktop

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// dialogField 只接收调用方明确选出的展示值，避免误将执行请求中的密钥显示在弹窗里。
type dialogField struct {
	label string // label 标明需要核对的字段。
	value string // value 是完整原文，超长内容在正文内换行。
}

// dialogFrame 让标题和操作区留在滚动范围之外，按窗口的逻辑尺寸限制正文高度。
func dialogFrame(panel ui.Element, title, closeLabel string, icon *ui.SVG, destructive bool, dismiss, content, actions func()) {
	size := ui.Current().Size()
	panel.Style(s.Width(func() float32 { return min(552, size.Get().Width-56) }), s.Padding(0), s.Gap(0), s.Radius(14), s.Background(paper), s.BorderColor(line)).Label(title)
	ui.Row().Style(row, s.NoShrink(true), s.Padding(20, 20, 16, 24), s.Gap(12)).Children(func() {
		if destructive {
			ui.Row().Style(s.Width(36), s.Height(36), s.Align(s.Center), s.Justify(s.Center), s.Background(errorBg), s.TextColor(danger), s.Radius(10)).Children(func() { glyph(icon, 21) })
		} else {
			symbol(icon, 36)
		}
		ui.Text(title).Style(bold, stretch, s.FontSize(18))
		iconButton(closeLabel, closeIcon, dismiss)
	})
	// 上方标题 72、下方按钮 69，加上外框和遮罩留白。正文再长也无需滚动找按钮。
	ui.ScrollView().KeepScrollbars(true).Style(s.Width(s.Fill), s.MaxHeight(func() float32 { return max(90, min(500, size.Get().Height-200)) })).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(16), s.Padding(0, 24, 20)).Children(content)
	})
	ui.Row().Style(row, s.NoShrink(true), s.Justify(s.End), s.Padding(16, 24, 18), s.BorderWidth(1, 0, 0, 0), s.BorderColor(line)).Children(actions)
}

// fieldGroup 将域名、算法和目标放在固定标签列旁，连续的长域名也可以完整核对。
func fieldGroup(fields ...dialogField) {
	ui.Column().Style(s.Width(s.Fill), s.Padding(14, 16), s.Gap(9), s.Background(soft), s.Radius(9)).Children(func() {
		for _, f := range fields {
			if f.value == "" {
				continue
			}
			ui.Row().Style(row, s.Align(s.Start)).Children(func() {
				ui.Text(f.label).Style(muted, s.Width(74), s.NoShrink(true), s.LineHeight(1.5))
				ui.Text(f.value).Style(stretch, s.FontSize(14), s.FontWeight(s.Medium), s.LineHeight(1.45), s.BreakAll(true))
			})
		}
	})
}

// dialogs 共用遮罩和焦点管理。Esc、遮罩、关闭按钮和取消按钮均不会提交请求。
func (a *app) dialogs() {
	ui.Dialog(a.csrOpen, a.csrDialog)
	ui.DialogFor(a.windowDraft, a.windowDialog)
	ui.DialogFor(a.batch, a.batchDialog)
	ui.DialogFor(a.report, a.reportDialog)
	ui.DialogFor(a.detail, a.certificateDetails)
	ui.DialogFor(a.localDetail, a.localCertificateDetails)
	ui.DialogFor(a.pending, a.confirmDialog)
	ui.Dialog(a.pickingCloud, a.cloudPicker)
	ui.Dialog(a.importOpen, a.importDialog)
	ui.DialogFor(a.importPreview, a.reviewImport)
	ui.DialogFor(a.removing, a.reviewRemoval)
}

// confirmDialog 对撤销授权和解除关联使用警示色。初始焦点放在取消，避免连续回车误提交。
func (a *app) confirmDialog(p *confirmation, panel ui.Element) {
	dismiss := func() { a.pending.Set(nil) }
	heading, icon := p.title, shieldIcon
	destructive := p.request.Action == "batchRemove" || p.request.Action == "release" || p.request.Action == "closeDeployment" || p.request.Action == "resetStartup" || p.request.Action == "unpublish" || p.request.Action == "forgetFile" || p.request.Action == "deny" || p.request.Previous != nil
	switch p.request.Action {
	case "deploy":
		heading, icon = "部署证书到本机", serverIcon
	case "connect":
		heading, icon = "更换 Access Key", keyIcon
	case "allow":
		heading = "授权云端部署"
	case "save":
		icon = autoIcon
	}
	if destructive {
		icon = alertIcon
	}
	dialogFrame(panel, heading, "关闭确认框", icon, destructive, dismiss, func() {
		// 先显示操作影响，避免长域名或站点名把关键提示挤到首屏之外。
		ui.Text(p.text).Style(s.Width(s.Fill), s.FontSize(14), s.LineHeight(1.55), s.BreakAll(true))
		if len(p.fields) > 0 {
			fieldGroup(p.fields...)
		}
	}, func() {
		ui.Button("取消").Style(control, s.MinWidth(78)).OnClick(dismiss).AutoFocus()
		confirm := ui.PrimaryButton(p.title).Style(control, s.MinWidth(96)).Disabled(a.busy)
		if destructive {
			confirm.Style(s.Background(s.Hex("#BE3547")), s.Hover(s.Background(s.Hex("#A42C3D"))), s.Pressed(s.Background(s.Hex("#8B2432"))))
		}
		confirm.OnClick(func() {
			if a.pending.Peek() != p || a.busy.Peek() {
				return
			}
			dismiss()
			a.submit(p.request)
		})
	})
}

// certificateDetails 将信息和全部 SAN 放入同一个滚动区，保证小窗中的操作区始终可达。
func (a *app) certificateDetails(c *openapi.Certificate, panel ui.Element) {
	dismiss := func() { a.detail.Set(nil) }
	dialogFrame(panel, "证书详情", "关闭详情", certIcon, false, dismiss, func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
			metadata("主域名", c.Domain, true)
			metadata("证书 ID", c.Key, true)
			if c.CA != "" {
				metadata("颁发机构", c.CA, false)
			}
			metadata("密钥算法", c.Algorithm, false)
			if c.NotBefore != "" {
				metadata("生效日期", dateOnly(c.NotBefore), false)
			}
			metadata("到期日期", dateOnly(c.NotAfter), false)
			ui.Dynamic(func() {
				snap := a.state.Get()
				text := reviewRule(snap, ruleFor(snap, c.Key)).label
				metadata("自动部署", text, false)
			})
		})
		names := certNames(*c)
		ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.Textf("覆盖域名（%d）", len(names)).Style(muted)
			ui.Column().Style(s.Width(s.Fill), s.Padding(12, 14), s.Gap(7), s.Background(soft), s.Radius(8)).Children(func() {
				for _, name := range names {
					ui.Text(name).Style(s.Width(s.Fill), s.FontSize(13), s.BreakAll(true), s.LineHeight(1.45))
				}
			})
		})
	}, func() {
		ui.Button("关闭").Style(control, s.MinWidth(78)).OnClick(dismiss)
		ui.Button("转换证书").Style(control).Disabled(func() bool { return a.state.Get().CertError != "" || a.files.running.Get() }).OnClick(func() {
			dismiss()
			a.navigate(convertPage)
			a.files.selectCloud(*c)
		})
		ui.PrimaryButton("选择部署目标").Style(control).Disabled(func() bool { return a.state.Get().CertError != "" }).OnClick(func() { a.choose(c.Key, "") })
	})
}
