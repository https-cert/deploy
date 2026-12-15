package desktop

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// ruleSwitch 只修改当前证书的自动部署开关，其他目标及各自的启用状态原样保留。
func (a *app) ruleSwitch(r openapi.Rule, domain string, enabled bool) {
	title := "开启自动部署"
	if r.Auto {
		title = "暂停自动部署"
	}
	ui.Button(title).Style(control).Disabled(func() bool { return a.busy.Get() || !enabled }).OnClick(func() {
		next := r
		next.Auto = !r.Auto
		if next.Auto {
			// 恢复前先定位阻止执行的目标，暂停操作始终可用。
			state := reviewRule(a.state.Peek(), next)
			if state.label != "已开启" {
				a.manageRule(r, state.ref)
				a.message.Set(state.hint)
				return
			}
		}
		a.ask(title, "本次更改适用于此证书在本机关联的全部目标，仍可手动部署。", agent.Request{Action: "save", Rule: next},
			dialogField{"证书", domain}, dialogField{"影响范围", fmt.Sprintf("本机的 %d 个目标", len(r.Targets))})
	})
}

// ruleRow 为已从证书清单消失的历史规则保留管理入口，方便解除无效的关联。
type ruleRow struct {
	rule    openapi.Rule // rule 包含完整目标和版本。
	domain  string       // domain 缺失时使用稳定证书标识。
	sites   string       // sites 用于展示和搜索目标。
	missing bool         // missing 防止为不可用的证书恢复自动部署。
}

// linkedRules 保留控制台分步创建的零目标关联，让用户可以补充或解除。
func linkedRules(snap *agent.Snapshot, q string) []ruleRow {
	certs := map[string]string{}
	for _, c := range snap.Certs {
		certs[c.Key] = c.Domain
	}
	sites := map[string]string{"store": "计算机证书库"}
	for _, b := range snap.Sites {
		sites[b.Ref] = b.Site + " · " + b.Host
	}
	var out []ruleRow
	for _, r := range snap.Rules {
		domain, ok := certs[r.CertKey]
		if !ok {
			domain = r.CertKey
		}
		var names []string
		for _, t := range r.Targets {
			name := sites[t.LocalRef()]
			if name == "" {
				name = "IIS · " + t.Ref
			}
			names = append(names, name)
		}
		labels := strings.Join(names, "、")
		if matches(q, domain, r.CertKey, labels) {
			out = append(out, ruleRow{rule: r, domain: domain, sites: labels, missing: !ok})
		}
	}
	return out
}

// rules 让用户在同一处查找和暂停规则，不必遍历未关联证书。
func (a *app) rules() {
	ui.Dynamic(func() {
		snap := a.state.Get()
		if snap.ID == "" {
			a.connectionRequired()
			return
		}
		if snap.Directory != "" {
			a.fileRules(snap)
			return
		}
		if !snap.Online || !snap.RulesLoaded {
			empty(autoIcon, "暂时无法同步规则", "任务通道上线并成功读取规则后，可在这里管理自动部署。", func() { ui.Button("查看连接").Style(control).OnClick(func() { a.navigate(settingsPage) }) })
			return
		}
		ui.Row().Style(row).Children(func() {
			searchField(a.ruleQuery, "搜索规则", "搜索证书或站点")
			if snap.ReadOnly {
				a.adminButton()
			} else {
				ui.PrimaryButton("关联证书").Style(control).OnClick(a.startAssociation)
			}
		})
		results := ui.NewMemoFunc(func() []ruleRow { return linkedRules(snap, a.ruleQuery.Get()) }, nil)
		ui.Show(func() bool { return len(results.Get()) > 0 }, func() {
			ui.Column().Style(fillBody, frame).Children(func() {
				ui.Row().Style(tableRow, s.Background(soft), s.Height(39), s.Radius(9, 9, 0, 0), caption).Children(func() {
					ui.Text("证书与部署目标").Style(stretch)
					ui.Text("执行状态").Style(s.Width(122))
					ui.Text("管理").Style(s.Width(224), s.TextAlign(s.Center))
				})
				ui.List(results, func(item ruleRow) string { return item.rule.CertKey }, func(item ruleRow, _ ui.ListRow) {
					r := item.rule
					state := reviewRule(snap, r)
					summary := fmt.Sprintf("%d 个目标  ·  %s", len(r.Targets), item.sites)
					if len(r.Targets) == 0 {
						summary = "未配置部署位置，续签时不执行"
					}
					ui.Row().Style(tableRow, s.Height(68), s.Hover(s.Background(soft))).Children(func() {
						ui.Column().Style(stretch, s.Gap(5)).Children(func() {
							ui.Text(item.domain).Style(single, s.FontWeight(s.Semibold)).TruncateMiddle().TooltipTruncated()
							ui.Text(summary).Style(caption, single).TooltipTruncated()
						})
						ui.Row().Style(s.Width(122), s.Align(s.Center), s.Gap(6)).Tooltip(state.hint).Children(func() { dot(state.color); ui.Text(state.label).Style(s.TextColor(state.color), s.FontSize(13)) })
						ui.Row().Style(s.Width(224), s.Align(s.Center), s.Gap(6), s.Justify(s.End)).Children(func() {
							if snap.ReadOnly {
								return
							}
							if len(r.Targets) == 0 {
								ui.Button("解除关联").Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() { a.unlinkRule(r, item.domain) })
								if !item.missing {
									ui.Button("添加目标").Style(control).Disabled(a.busy).OnClick(func() { a.manageRule(r, "") })
								}
								return
							}
							a.ruleSwitch(r, item.domain, canEdit(snap) && (!item.missing || r.Auto))
							ui.Button("管理目标").Style(flat).Tooltip(state.hint).OnClick(func() { a.manageRule(r, state.ref) })
						})
					})
				}).RowHeight(68).Style(fillBody)
			})
			ui.Text(func() string {
				n := 0
				for _, item := range results.Get() {
					if len(item.rule.Targets) == 0 {
						n++
					}
				}
				return fmt.Sprintf("共 %d 张关联证书  ·  已配置目标 %d  ·  待添加目标 %d", len(results.Get()), len(results.Get())-n, n)
			}).Style(caption)
		}, func() {
			ui.Dynamic(func() {
				if strings.TrimSpace(a.ruleQuery.Get()) != "" {
					empty(autoIcon, "没有匹配的规则", "请尝试其他域名或站点。", func() { ui.Button("清除搜索").OnClick(func() { a.ruleQuery.Set("") }) })
					return
				}
				empty(autoIcon, "还没有关联规则", "选择证书与目标，完成本机授权并关联规则后，续签时即可自动部署。", func() { ui.Button("选择证书").Style(control).OnClick(a.startAssociation) })
			})
		})
	})
}
