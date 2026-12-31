package desktop

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

const allEvents = "全部记录"

// eventRow 兼容旧版本的纯文本日志，不要求用户迁移已有配置。
type eventRow struct {
	result agent.DeploymentResult // result 保留对应版本和操作 ID，避免筛选后按可见序号回退。
	state  agent.DeploymentState  // state 仅使用结构化结果，旧记录保留显示原文。
	id     int                    // id 区分同一秒内内容相同的多次操作。
	when   string                 // when 是本地记录中的时间。
	body   string                 // body 是脱敏操作摘要。
	raw    string                 // raw 用于复制原始脱敏记录。
	kind   string                 // kind 区分配置、证书管理、本机部署和云端任务。
	failed bool                   // failed 仅用于明确的部署失败。
}

// eventRows 按记录格式识别来源，保留无法解析的旧条目以便排查。
func eventRows(events []string, q, filter string) []eventRow {
	return deploymentRows(events, nil, q, filter)
}

// deploymentRows 新操作由执行器提供精确结果，旧日志仅用已知历史格式兼容显示。
func deploymentRows(events []string, results []agent.DeploymentResult, q, filter string) []eventRow {
	var rows []eventRow
	for i, raw := range events {
		var result agent.DeploymentResult
		if i < len(results) {
			result = results[i]
		}
		if !matches(q, raw, result.Site, result.Previous.Hash, result.Next.Hash) {
			continue
		}
		when, body, ok := strings.Cut(raw, "   ")
		if !ok {
			body, when = raw, ""
		}
		kind := "本机配置"
		if strings.HasPrefix(body, "云端任务 ") {
			kind = "云端任务"
		} else if strings.HasPrefix(body, "本机 · ") {
			kind = "本机部署"
		} else if strings.HasPrefix(body, "本机证书 · ") {
			kind = "本机证书"
		}
		state := result.State
		if state == "" && (kind == "本机部署" || kind == "云端任务") {
			switch {
			case strings.Contains(body, "部署成功 · 本机记录待保存"):
				state = agent.Saving
			case strings.Contains(body, " · 部署成功"):
				state = agent.Applied
			default:
				state = agent.Failed
			}
		}
		failed := state == agent.Failed
		if filter != allEvents && filter != kind && filter != string(state) {
			continue
		}
		rows = append(rows, eventRow{id: i, when: when, raw: raw, body: body, kind: kind, failed: failed, state: state, result: result})
	}
	return rows
}

// events 将筛选与列表独立，长任务记录可悬浮查看和复制完整内容。
func (a *app) events() {
	filters := []string{allEvents, "本机部署", "云端任务", "部署失败", "本机证书", "本机配置", "已生效", "已生效待保存", "已回滚", "待核验", "需人工处理", "人工确认"}
	if a.state.Peek().Directory != "" {
		filters = []string{allEvents, "本机部署", "部署失败", "本机证书", "本机配置"}
	}
	ui.Row().Style(row).Children(func() {
		searchField(a.eventQuery, "搜索记录", "搜索时间、证书 ID 或操作")
		ui.Select(a.eventFilter, filters).Style(field, s.Width(138)).Label("记录类型")
	})
	results := ui.NewMemoFunc(func() []eventRow {
		snap := a.state.Get()
		return deploymentRows(snap.Events, snap.Results, a.eventQuery.Get(), a.eventFilter.Get())
	}, nil)
	ui.Show(func() bool { return len(results.Get()) > 0 }, func() {
		ui.Column().Style(fillBody, frame).Children(func() {
			ui.Row().Style(tableRow, s.Background(soft), s.Height(39), s.Radius(9, 9, 0, 0), caption).Children(func() {
				ui.Text("时间").Style(s.Width(116))
				ui.Text("来源").Style(s.Width(88))
				ui.Text("操作记录").Style(stretch)
			})
			ui.List(results, func(e eventRow) int { return e.id }, func(e eventRow, _ ui.ListRow) {
				color := accent
				icon := settingsIcon
				if e.kind == "本机证书" {
					icon = certIcon
				} else if e.kind != "本机配置" {
					if e.failed {
						color, icon = danger, alertIcon
					} else if e.state != agent.Applied {
						color, icon = amber, alertIcon
					} else {
						color, icon = positive, checkIcon
					}
				}
				ui.Row().Style(tableRow, s.Height(58), s.Hover(s.Background(soft))).Children(func() {
					ui.Text(e.when).Style(muted, s.Width(116), single)
					ui.Row().Style(s.Width(88), s.Align(s.Center), s.Gap(6), s.TextColor(color)).Children(func() { glyph(icon, 15); ui.Text(e.kind).Style(s.FontSize(13)) })
					text := strings.TrimPrefix(e.body, "本机 · ")
					if e.kind == "本机证书" {
						text = strings.TrimPrefix(e.body, "本机证书 · ")
					} else if e.state != "" && !strings.Contains(text, string(e.state)) {
						text = string(e.state) + " · " + strings.TrimSuffix(text, " · 部署成功")
					}
					tip := e.raw
					if e.result.Previous.Hash != "" {
						tip += fmt.Sprintf("\n证书库 %s\n原指纹 %s\n目标指纹 %s", e.result.Previous.Store, e.result.Previous.Hash, e.result.Next.Hash)
					}
					ui.Text(text).Style(stretch, s.FontSize(13), s.MaxLines(2)).Tooltip(tip)
					if e.state == agent.Applied && e.result.Previous.Hash != "" && !e.result.Previous.Equal(e.result.Next) {
						a.rollbackButton(e.result)
					}
					copyValue("记录", e.raw)
				})
			}).RowHeight(58).Style(fillBody)
		})
		ui.Text("仅在本机保留最近 100 条记录，时间以本机为准。").Style(caption)
	}, func() {
		ui.Dynamic(func() {
			if len(a.state.Get().Events) == 0 {
				empty(historyIcon, "暂无部署记录", "连接、授权和部署操作会记录在此处。", nil)
				return
			}
			empty(historyIcon, "未找到匹配记录", "请尝试其他关键词或记录类型。", func() {
				ui.Button("清除筛选").Style(control).OnClick(func() { a.eventFilter.Set(allEvents); a.eventQuery.Set("") })
			})
		})
	})
}
