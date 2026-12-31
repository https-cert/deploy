package desktop

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// brandLogo 与可执行文件和托盘共用官网图标，解码一次供各窗口布局复用。
var brandLogo, brandError = ui.DecodeBitmap(trayIcon)

// sidebar 只在跨过窄窗口断点时自动切换。在同一宽度区间调整窗口不会覆盖手动选择。
func (a *app) sidebar() {
	size := ui.Current().Size()
	compact := ui.NewSignal(false)
	ui.Watch(func() bool { return size.Get().Width < 980 }, func(small, _ bool) { compact.Set(small) })
	ui.Column().Style(s.Width(func() float32 {
		if compact.Get() {
			return 68
		}
		// 窄窗手动展开时也给品牌文字和收起按钮保留完整宽度。
		return 188
	}), s.Height(s.Fill), s.NoShrink(true), s.Padding(20, 11, 18), s.Gap(5), s.Background(rail), s.BorderWidth(0, 1, 0, 0), s.BorderColor(line)).Children(func() {
		ui.Row().Style(row, s.Height(44), s.Justify(s.Center), s.Gap(4)).Children(func() {
			ui.Show(func() bool { return !compact.Get() }, func() {
				// Linux 默认字体的英文大写字母较宽，保留品牌全称需要的宽度。
				ui.Row().Style(stretch, s.Gap(8), s.Align(s.Center), s.PaddingLeft(4)).Children(func() {
					if brandError == nil {
						ui.Image(brandLogo).Style(s.Width(39), s.Height(39), s.NoShrink(true))
					}
					ui.Column().Style(s.Gap(1)).Children(func() {
						ui.Text("ANSSL").Style(s.FontSize(18), s.FontWeight(s.Bold), single)
						ui.Text("证书部署").Style(caption, single)
					})
				})
			})
			label := func() string {
				if compact.Get() {
					return "展开菜单"
				}
				return "收起菜单"
			}
			ui.Button("").Label(label).Tooltip(label).Style(flat, s.Width(32), s.Padding(0), s.TextColor(faint)).OnClick(func() {
				compact.Set(!compact.Peek())
			}).Children(func() {
				ui.Show(compact, func() { glyph(expandIcon, 18) }, func() { glyph(collapseIcon, 18) })
			})
		})
		ui.Box().Style(s.Height(13))
		a.navItem(certificatesPage, certIcon, compact)
		a.navItem(targetsPage, serverIcon, compact)
		a.navItem(rulesPage, autoIcon, compact)
		a.navItem(localPage, monitorIcon, compact)
		ui.Show(func() bool {
			snap := a.state.Get()
			return snap.Directory == "" && !snap.ReadOnly
		}, func() { a.navItem(auditPage, shieldIcon, compact) })
		a.navItem(eventsPage, historyIcon, compact)
		a.navItem(convertPage, convertIcon, compact)
		ui.Box().Style(s.Grow(1))
		a.navItem(settingsPage, settingsIcon, compact)
		a.sidebarStatus(compact)
	})
}

// navItem 复用按钮以保持键盘焦点，折叠时保留可访问名称、悬浮提示和当前页标记。
func (a *app) navItem(name string, icon *ui.SVG, compact *ui.Signal[bool]) {
	selected := func() bool {
		// 规则向导复用证书和目标视图，仍属于自动部署，保留切换到手动流程的入口。
		if a.associating.Get() || a.managing.Get() {
			return name == rulesPage
		}
		return a.page.Get() == name
	}
	ui.Button("").Label(name).Selected(selected).Tooltip(func() string {
		if compact.Get() {
			return name
		}
		return ""
	}).TooltipPlacement(ui.Placement{Side: ui.SideRight, Align: s.Center, Offset: 8}).Disabled(func() bool {
		return a.state.Get().StartupRecovery || a.unavailable != ""
	}).OnClick(func() { a.navigate(name) }).Style(flat,
		s.Width(s.Fill), s.Height(42), s.Justify(s.Start), s.Padding(0, 13), s.Gap(11), s.Radius(8), s.FontSize(14), s.TextColor(faint),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(ink)),
		s.Checked(s.Background(s.Palette.Accent), s.TextColor(s.Palette.AccentText), s.FontWeight(s.Semibold))).Children(func() {
		glyph(icon, 18)
		ui.Show(func() bool { return !compact.Get() }, func() { ui.Text(name).Style(single) })
	})
}

// sidebarStatus 收起后仍用图标和提示区分离线、重连和在线，点击可直接核对任务通道。
func (a *app) sidebarStatus(compact *ui.Signal[bool]) {
	ui.Column().Style(s.Width(s.Fill), s.PaddingTop(12), s.BorderWidth(1, 0, 0, 0), s.BorderColor(line)).Children(func() {
		ui.Dynamic(func() {
			snap := a.state.Get()
			text, color, icon := "未连接", faint, alertIcon
			switch {
			case snap.StartupProblem != "" || snap.StartupRecovery:
				text, color, icon = "开机部署异常", amber, alertIcon
			case snap.DeviceDisabled:
				text, color, icon = "云端已停用设备", amber, alertIcon
			case snap.StartupEnabled && snap.ReadOnly:
				text, color, icon = "已启用开机部署", accent, serverIcon
			case channelOnline(snap):
				text, color, icon = "云端在线", positive, checkIcon
			case snap.Directory != "" && snap.ID != "":
				text, color, icon = "云端未连接", amber, alertIcon
			case snap.ID != "":
				text, color, icon = "正在重连", amber, syncIcon
			}
			mode := "管理员"
			if snap.Directory != "" {
				mode = "用户目录"
			} else if snap.ReadOnly {
				mode = "查看模式"
			}
			if a.unavailable != "" {
				mode = "配置异常"
			}
			detail := mode + "  ·  v" + version
			if compact.Get() {
				ui.Button("").Label(text).Tooltip(text+"\n"+detail).TooltipPlacement(ui.Placement{Side: ui.SideRight, Align: s.Center, Offset: 8}).Style(flat, s.Width(s.Fill), s.Height(40), s.TextColor(color)).OnClick(func() { a.navigate(settingsPage) }).Children(func() { glyph(icon, 18) })
				return
			}
			ui.Column().Style(s.Width(s.Fill), s.Padding(3, 12, 0), s.Gap(7)).Children(func() {
				ui.Row().Style(row, s.Gap(8)).Tooltip(snap.Status).Children(func() {
					dot(color)
					ui.Text(text).Style(s.TextColor(color), s.FontSize(13), s.FontWeight(s.Medium))
				})
				ui.Text(detail).Style(caption, single)
			})
		})
	})
}
