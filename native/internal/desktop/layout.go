package desktop

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/plugins/loading"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// tone 为自定义元素提供与系统深浅色同步的成对颜色。
func tone(light, dark string) s.Color { return s.LightDark(s.Hex(light), s.Hex(dark)) }

var (
	ink      = s.Palette.Text
	faint    = s.Palette.TextMuted
	paper    = s.Palette.Background
	rail     = tone("#F5F8FA", "#111A23")
	line     = s.Palette.Border
	soft     = tone("#F5F8FA", "#202C37")
	accent   = tone("#00786E", "#55D8C5")
	tint     = tone("#DCF3EF", "#153D3C")
	positive = tone("#087A54", "#67DAAD")
	amber    = tone("#A75A06", "#FFBE6E")
	danger   = tone("#BB3446", "#FF92A0")
	errorBg  = tone("#FFF1F1", "#42252F")
	row      = s.Of(s.Width(s.Fill), s.Align(s.Center), s.Gap(10))
	stretch  = s.Of(s.MinWidth(0), s.Grow(1), s.Basis(0))
	fillBody = s.Of(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Basis(0))
	caption  = s.Of(s.FontSize(12), s.TextColor(faint))
	muted    = s.Of(s.FontSize(13), s.TextColor(faint))
	bold     = s.Of(s.FontSize(15), s.FontWeight(s.Semibold), s.TextColor(ink))
	single   = s.Of(s.SingleLine(true), s.MinWidth(0))
	ruleLine = s.Of(s.BorderWidth(0, 0, 1, 0), s.BorderColor(line))
	frame    = s.Of(s.BorderWidth(1), s.BorderColor(line), s.Radius(10))
	motion   = ui.Animate(&ui.Transition{Animation: ui.Animation{Duration: 120 * time.Millisecond, Ease: ui.EaseOut}, Colors: true})
	// 窗口失焦时 MyGo 可能将主按钮切换为浅色外观，禁用文字需显式指定对比度。
	control = s.Of(s.FontSize(13), s.FontWeight(s.Medium), s.Height(34), s.Radius(7), s.Padding(0, 13), s.Gap(7), s.NoShrink(true), s.Cursor(s.CursorPointer), s.Disabled(s.Background(soft), s.TextColor(ink), s.Cursor(s.CursorDefault)), motion)
	flat    = s.Of(control, s.Padding(0, 8), s.BorderWidth(0), s.Background(s.RGBA(0, 0, 0, 0)), s.TextColor(accent), s.Hover(s.Background(tint)), s.Pressed(s.Background(s.Palette.SurfacePressed)))
	field   = s.Of(s.Height(36), s.Radius(7), s.FontSize(13), s.Background(paper))
)

// configureTheme 保留原生控件的焦点、键盘和高亮逻辑，让弹窗、下拉框和正文使用同一组颜色。
func configureTheme() {
	light, dark := ui.LightTheme(), ui.DarkTheme()
	light.Text, light.TextMuted = s.Hex("#172939"), s.Hex("#5E7181")
	light.Background, light.Surface, light.Border = s.Hex("#FFFFFF"), s.Hex("#FFFFFF"), s.Hex("#D5DFE5")
	light.SurfaceHover, light.SurfacePressed = s.Hex("#EFF5F6"), s.Hex("#D4EAE8")
	dark.Text, dark.TextMuted = s.Hex("#E9F2F5"), s.Hex("#A0B3C3")
	dark.Background, dark.Surface, dark.Border = s.Hex("#17212B"), s.Hex("#202D39"), s.Hex("#3B4C5B")
	dark.SurfaceHover, dark.SurfacePressed = s.Hex("#283947"), s.Hex("#334955")
	for _, t := range []*ui.Theme{light, dark} {
		t.Accent, t.AccentHover, t.AccentPressed = s.Hex("#007F73"), s.Hex("#006F65"), s.Hex("#005B55")
		t.AccentText, t.Focus = s.Hex("#FFFFFF"), s.Hex("#19A792")
		t.FontSize, t.Radius, t.ScrollbarWidth = 14, 7, 5
		t.DisabledOpacity = 0.7
	}
	ctx := ui.Current()
	// 自定义主题需显式跟随系统偏好。只更新调色板，保留当前确认框、选择和键盘焦点。
	ui.Effect(func() {
		p := ctx.Preferences()
		prefs := ui.Preferences{HighContrast: p.HighContrast, TextScale: p.TextScale}
		l, d := light.WithPreferences(prefs), dark.WithPreferences(prefs)
		if p.HighContrast {
			for _, theme := range []*ui.Theme{l, d} {
				theme.Focus, theme.TextMuted, theme.Border = theme.Text, theme.Text, theme.Text
				theme.DisabledOpacity = 0.9
				theme.ScrollbarWidth = 10
			}
		}
		ctx.SetThemes(l, d)
	})
}

// glyph 保持图标宽高一致，不随旁边文本压缩。
func glyph(icon *ui.SVG, size int) {
	ui.Icon(icon).Style(s.Width(size), s.Height(size), s.NoShrink(true))
}

// symbol 用于分区和空状态的图形锚点。
func symbol(icon *ui.SVG, size int) {
	ui.Row().Style(s.Width(size), s.Height(size), s.NoShrink(true), s.Align(s.Center), s.Justify(s.Center), s.Background(tint), s.TextColor(accent), s.Radius(size/4)).Children(func() { glyph(icon, size*3/5) })
}

// toolButton 让图标、文字和键盘操作共享一个点击区域。
func toolButton(name string, icon *ui.SVG, style s.Attr, click func()) ui.Element {
	return ui.Button("").Label(name).Style(style).OnClick(click).Children(func() { glyph(icon, 16); ui.Text(name).Style(s.NoWrap(true)) })
}

// iconButton 为纯图标操作提供悬浮提示和辅助阅读名称。
func iconButton(name string, icon *ui.SVG, click func()) ui.Element {
	return ui.Button("").Label(name).Tooltip(name).Style(flat, s.Width(30), s.Height(30), s.Padding(0), s.TextColor(faint)).OnClick(click).Children(func() { glyph(icon, 16) })
}

// copyValue 只用于设备 ID、证书标识和已脱敏的执行记录。
func copyValue(name, value string) {
	iconButton("复制"+name, copyIcon, func() { c := ui.Current(); c.WriteClipboard(value); c.Toast("已复制" + name) })
}

// dot 辅助识别状态，旁边始终同时显示文字。
func dot(color s.Color) {
	ui.Box().Style(s.Width(7), s.Height(7), s.NoShrink(true), s.Radius(4), s.Background(color))
}

// empty 在无数据或缺少配置时只提供与当前问题相关的操作。
func empty(icon *ui.SVG, title, detail string, action func()) {
	ui.Column().Style(fillBody, s.Align(s.Center), s.Justify(s.Center), s.Gap(10), s.Padding(20)).Children(func() {
		symbol(icon, 44)
		ui.Text(title).Style(bold, s.FontSize(17))
		ui.Text(detail).Style(muted, s.TextAlign(s.Center), s.MaxWidth(490))
		if action != nil {
			action()
		}
	})
}

// searchField 绑定当前页面的查找快捷键，不在重新过滤时重建输入框。
func searchField(query *ui.Signal[string], label, hint string) {
	input := ui.SearchField(query).Placeholder(hint)
	input.Label(label).Style(field, stretch)
	ui.Shortcut(ui.Cmd, ui.KeyF, func() { input.Focus() })
}

// view 只在切换页面时重新挂载工作区，心跳变化不重置筛选、滚动或输入焦点。
func (a *app) view() {
	configureTheme()
	ui.Row().Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(paper), s.TextColor(ink)).Children(func() {
		a.sidebar()
		ui.Column().Style(stretch, s.Height(s.Fill), s.Padding(24, 26, 19), s.Gap(18)).Children(func() {
			if a.unavailable != "" {
				empty(alertIcon, "无法读取本机配置", a.unavailable, nil)
				return
			}
			a.header()
			ui.Show(func() bool { return a.message.Get() != "" }, func() {
				ui.Row().Style(row, s.Padding(7, 12), s.Radius(7), s.Background(errorBg), s.TextColor(danger)).Children(func() {
					glyph(alertIcon, 17)
					ui.Text(a.message).Style(stretch, s.FontSize(13), s.MaxLines(3)).TooltipTruncated()
					iconButton("关闭提示", closeIcon, func() { a.message.Set("") })
				})
			})
			ui.Dynamic(func() {
				switch a.page.Get() {
				case certificatesPage:
					a.certificates()
				case targetsPage:
					a.targets()
				case rulesPage:
					a.rules()
				case localPage:
					a.localCertificates()
				case auditPage:
					a.siteAudit()
				case convertPage:
					a.converter()
				case eventsPage:
					a.events()
				case settingsPage:
					a.settings()
				}
			})
		})
	})
	a.dialogs()
	ui.Shortcut(0, ui.KeyF5, a.refresh)
}

// refresh 不允许快捷键打断确认窗口或密钥验证。
func (a *app) refresh() {
	if a.submit == nil || a.busy.Peek() || a.modalOpen() || a.page.Peek() == convertPage {
		return
	}
	if a.page.Peek() == localPage {
		a.submit(agent.Request{Action: "local"})
		return
	}
	if a.page.Peek() == auditPage {
		a.submit(agent.Request{Action: "audit"})
		return
	}
	if a.state.Peek().ID != "" {
		a.submit(agent.Request{Action: "refresh"})
	}
}

// header 仅在可用时展示同步时间，不把 WebSocket 注册状态当作 OpenAPI 查询结果。
func (a *app) header() {
	ui.Row().Style(row, s.Height(38), s.NoShrink(true)).Children(func() {
		ui.Text(func() string {
			if a.page.Get() == targetsPage && a.managing.Get() {
				return "管理自动部署目标"
			}
			if a.page.Get() == certificatesPage && a.associating.Get() {
				return "选择关联证书"
			}
			return a.page.Get()
		}).Style(s.FontSize(23), s.FontWeight(s.Bold))
		ui.Dynamic(func() {
			if a.page.Get() == localPage {
				if inv := a.state.Get().Local; inv != nil {
					ui.Text(fmt.Sprint(len(inv.Items))).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.Padding(3, 9), s.Radius(8), s.Background(tint), s.TextColor(accent))
				}
				return
			}
			if a.page.Get() != certificatesPage {
				return
			}
			snap := a.state.Get()
			if snap.ID != "" && len(snap.Certs) > 0 {
				ui.Text(fmt.Sprint(len(snap.Certs))).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.Padding(3, 9), s.Radius(8), s.Background(tint), s.TextColor(accent))
			}
		})
		ui.Box().Style(s.Grow(1))
		ui.Show(a.busy, func() { busyIndicator(); ui.Text(a.activity).Style(muted) }, func() {
			ui.Text(func() string {
				t := a.updated.Get()
				if t.IsZero() || a.page.Get() != certificatesPage {
					return ""
				}
				return "更新于 " + t.Format("15:04:05")
			}).Style(caption)
		})
		ui.Show(func() bool { return a.page.Get() == auditPage }, func() {
			ui.PrimaryButton("立即巡检").Style(control).Disabled(a.busy).OnClick(a.refresh).Tooltip("只读检查本机绑定、证书和 TLS  ·  F5")
		})
		ui.Show(func() bool {
			return a.page.Get() != convertPage && a.page.Get() != auditPage && (a.page.Get() == localPage || a.state.Get().ID != "")
		}, func() {
			toolButton("刷新", syncIcon, control, a.refresh).Tooltip("刷新  F5").Disabled(a.busy)
		})
	})
}

// connectionRequired 为未连接设备提供回到密钥输入框的明确入口。
func (a *app) connectionRequired() {
	empty(keyIcon, "请先连接 ANSSL", "验证开放平台密钥后即可查看证书和管理部署。", func() {
		ui.PrimaryButton("前往连接设置").Style(control).OnClick(func() { a.navigate(settingsPage) })
	})
}

// matches 以忽略大小写的子串匹配本机已有的公开元数据。
func matches(q string, values ...string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

// busyIndicator 统一短任务的反馈，插件遵循系统减少动效设置并限制绘制帧率。
func busyIndicator() {
	loading.Ring(loading.Options{Size: 18, FrameRate: 30, Color: accent}).Label("正在处理")
}
