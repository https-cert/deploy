package desktop

import (
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// certificates 将查找和表头固定在列表之外，只有可见行创建原生控件。
func (a *app) certificates() {
	ui.Show(func() bool { return a.state.Get().ID != "" }, func() {
		ui.Show(a.associating, func() {
			ui.Row().Style(row, s.Padding(6, 12), s.Background(tint), s.Radius(8)).Children(func() {
				ui.Text("选择要关联的证书，下一步设置自动部署目标。").Style(muted, stretch, s.TextColor(accent))
				ui.Button("返回规则").Style(flat).OnClick(func() { a.navigate(rulesPage) })
			})
		})
		index := ui.NewMemoFunc(func() []certRow { return indexCertificates(a.state.Get()) }, nil)
		results := ui.NewMemoFunc(func() []certRow {
			return filterCertificates(index.Get(), a.query.Get(), a.filter.Get(), a.sortOrder.Get(), a.state.Get().RulesLoaded, time.Now())
		}, nil)
		ui.Row().Style(row).Children(func() {
			searchField(a.query, "搜索证书", "搜索域名、算法或证书 ID")
			ui.Select(a.filter, []string{allCerts, linked, unlinked, expiring}).Label("部署状态").Style(field, s.Width(136))
			ui.Select(a.sortOrder, []string{defaultOrder, expireFirst, expireLast, domainOrder}).Label("证书排序").Style(field, s.Width(154))
		})
		ui.Show(func() bool { return len(results.Get()) > 0 }, func() {
			ui.Column().Style(fillBody, frame).Children(func() {
				a.tableHeader()
				list := ui.List(results, func(r certRow) string { return r.cert.Key }, func(r certRow, _ ui.ListRow) { a.certificateRow(r) }).RowHeight(50).Label("证书清单").Style(fillBody)
				ui.Watch(func() [3]string { return [3]string{a.query.Get(), a.filter.Get(), a.sortOrder.Get()} }, func(v, prev [3]string) {
					if prev != [3]string{} {
						list.ScrollTo(0, s.Start)
						return
					}
					for i, item := range results.Peek() {
						if item.cert.Key == a.selected.Peek() && i > 0 {
							list.ScrollTo(i, s.Center)
							break
						}
					}
				})
			})
			ui.Row().Style(row).Children(func() {
				ui.Text(func() string {
					n, total := len(results.Get()), len(index.Get())
					if total == n {
						return fmt.Sprintf("共 %d 张证书", n)
					}
					return fmt.Sprintf("匹配 %d / %d 张证书", n, total)
				}).Style(caption, stretch)
				ui.Dynamic(func() {
					snap := a.state.Get()
					switch {
					case snap.CertError != "":
						ui.Text("正在显示上次同步结果，刷新成功后可部署").Style(caption, s.TextColor(amber))
					case snap.Directory != "":
						ui.Text(fmt.Sprintf("当前用户目录  ·  %d 条本机规则", len(snap.FileRules))).Style(caption)
					case snap.ReadOnly:
						ui.Text("查看模式").Style(caption)
						ui.Button("以管理员身份重启").Style(flat, s.Height(24), s.Padding(0, 6)).Disabled(a.busy).OnClick(func() {
							if a.restart != nil {
								a.restart()
							}
						})
					case !snap.RulesLoaded:
						ui.Text("自动部署规则尚未同步").Style(caption, s.TextColor(amber))
						ui.Button("查看连接").Style(flat, s.Height(24)).OnClick(func() { a.navigate(settingsPage) })
					case snap.SiteError != "":
						ui.Text("IIS 列表暂不可用").Style(caption, s.TextColor(amber))
					default:
						ui.Text(fmt.Sprintf("%s   ·   %d 个本机授权", iisState(snap), len(snap.Allowed))).Style(caption)
					}
				})
			})
		}, func() {
			ui.Dynamic(func() {
				snap := a.state.Get()
				switch {
				case a.busy.Get() && len(snap.Certs) == 0:
					empty(syncIcon, "正在读取云端证书", "", nil)
				case snap.CertError != "" && len(snap.Certs) == 0:
					empty(alertIcon, "无法获取证书", "检查网络或连接设置后再试。", func() { ui.Button("重试").OnClick(a.refresh) })
				case len(snap.Certs) == 0:
					empty(certIcon, "暂无可部署证书", "这里显示 ANSSL 已签发且状态正常的证书。", nil)
				case !snap.RulesLoaded && (a.filter.Get() == linked || a.filter.Get() == unlinked):
					empty(autoIcon, "规则尚未同步", "恢复连接后再按关联状态筛选。", a.resetFilters)
				default:
					empty(certIcon, "没有符合条件的证书", "请检查域名或清除筛选条件。", a.resetFilters)
				}
			})
		})
	}, a.connectionRequired)
}

// resetFilters 恢复云端顺序和全部结果，保留当前选中的证书。
func (a *app) resetFilters() {
	ui.Button("清除筛选").Style(control).OnClick(func() { a.query.Set(""); a.filter.Set(allCerts); a.sortOrder.Set(defaultOrder) })
}

// tableRow 保持表头和数据列使用同一组边距及间距。
var tableRow = s.Of(row, s.Padding(0, 16), s.Gap(12), ruleLine)

// tableHeader 与列表分离，长列表滚动时也能识别列名。
func (a *app) tableHeader() {
	ui.Row().Style(tableRow, s.Height(39), s.NoShrink(true), s.Background(soft), s.Radius(9, 9, 0, 0), caption, s.FontWeight(s.Medium)).Children(func() {
		ui.Text("证书域名").Style(stretch)
		ui.Text("算法").Style(s.Width(76))
		ui.Text("到期日期").Style(s.Width(112))
		ui.Text("自动部署").Style(s.Width(110))
		ui.Text("操作").Style(s.Width(68), s.TextAlign(s.Center))
	})
}

// certificateRow 证书名打开只读详情，最右侧动作直接进入目标选择。
func (a *app) certificateRow(r certRow) {
	c := r.cert
	ui.Row().Style(tableRow, s.Height(50), s.Hover(s.Background(soft)), motion).Children(func() {
		ui.Button("").Label("查看 "+c.Domain).Tooltip(strings.Join(r.names, "\n")).Style(flat, stretch, s.Height(42), s.Justify(s.Start), s.Padding(0), s.Gap(9), s.TextColor(ink), s.Hover(s.Background(s.RGBA(0, 0, 0, 0)), s.TextColor(accent))).OnClick(func() { a.detail.Set(&c) }).Children(func() {
			ui.Icon(globeIcon).Style(s.Width(16), s.Height(16), s.TextColor(faint), s.NoShrink(true))
			ui.Text(c.Domain).Style(single, s.FontWeight(s.Medium), s.FontSize(14)).TruncateMiddle()
			if n := len(r.names) - 1; n > 0 {
				ui.Text(fmt.Sprintf("+%d", n)).Style(caption, s.NoShrink(true), s.TextColor(accent), s.FontWeight(s.Medium))
			}
		})
		ui.Text(c.Algorithm).Style(muted, s.Width(76), single).TooltipTruncated()
		color := ink
		now := time.Now()
		if !r.expires.IsZero() && r.expires.Before(now) {
			color = danger
		} else if withinMonth(r.expires, now) {
			color = amber
		}
		ui.Text(dateOnly(c.NotAfter)).Style(s.FontSize(13), s.Width(112), s.TextColor(color)).Tooltip(c.NotAfter)
		ui.Dynamic(func() {
			snap := a.state.Get()
			state := reviewRule(snap, r.rule)
			ui.Row().Style(s.Width(110), s.Gap(7), s.Align(s.Center)).Tooltip(state.hint).Children(func() { dot(state.color); ui.Text(state.label).Style(s.FontSize(13), s.TextColor(state.color), single) })
		})
		ui.Button("").Label("选择部署目标").Style(flat, s.Width(68), s.Height(30), s.Gap(4)).Disabled(func() bool { return a.state.Get().CertError != "" }).OnClick(func() { a.choose(c.Key, "") }).Children(func() {
			ui.Text(func() string {
				if a.associating.Get() {
					if len(r.rule.Targets) > 0 {
						return "管理"
					}
					return "选择"
				}
				return "部署"
			})
			glyph(nextIcon, 13)
		})
	})
}

// metadata 将长 ID 和指纹限制为一行，悬浮或复制可获得完整内容。
func metadata(name, value string, copyable bool) {
	ui.Row().Style(row, s.Gap(9), s.MinHeight(25)).Children(func() {
		ui.Text(name).Style(muted, s.Width(76), s.NoShrink(true))
		ui.Text(value).Style(single, stretch, s.FontSize(13)).TruncateMiddle().TooltipTruncated()
		if copyable && value != "" {
			copyValue(name, value)
		}
	})
}
