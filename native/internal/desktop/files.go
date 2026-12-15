package desktop

import (
	"cmp"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fileRuleStatus 对用户明确区分本机检查和服务器触发，不把 OpenAPI 成功当作 WebSocket 已连接。
func fileRuleStatus(snap *agent.Snapshot, rule openapi.Rule) assessment {
	if !associated(rule) {
		return assessment{label: unlinked, hint: "未设置本机自动部署", color: faint}
	}
	if !rule.Auto {
		return assessment{label: "已暂停", hint: "此证书不会自动切换版本", color: faint}
	}
	for _, job := range snap.FileRules {
		if job.Key != rule.CertKey {
			continue
		}
		if job.Problem != "" {
			return assessment{label: "检查失败", hint: job.Problem, color: amber}
		}
		if snap.Local != nil && (snap.Local.Problem != "" || snap.Local.Links[deploy.LiveName(job.Key)] != job.Hash) {
			return assessment{label: "目录已变化", hint: "请核对部署链接，重新部署后恢复", color: amber}
		}
	}
	if snap.FileProblem != "" || snap.CertError != "" {
		return assessment{label: "检查失败", hint: cmp.Or(snap.FileProblem, snap.CertError), color: amber}
	}
	return assessment{label: "已开启", hint: "程序运行时每 15 分钟检查一次，发现续签版本后更新本机文件", color: positive}
}

// fileDomain 即使云端证书暂时不可用，仍允许用户按原域名停止本机自动部署。
func fileDomain(snap *agent.Snapshot, key string) string {
	if cert := certFor(snap, key); cert.Domain != "" {
		return cert.Domain
	}
	for _, job := range snap.FileRules {
		if job.Key == key {
			return job.Domain
		}
	}
	return key
}

// fileLocation 为本机版本或链接展示真实目录，不能用用户原始搜索内容拼接。
func fileLocation(snap *agent.Snapshot, cert deploy.LocalCertificate) string {
	if snap.Directory != "" {
		return filepath.Join(snap.Directory, cert.ID.Hash)
	}
	return "LocalMachine\\" + cert.ID.Store
}

// openFolder 只在明确点击时使用系统文件管理器查看本机目录。
func (a *app) openFolder(path string) {
	if path == "" || !filepath.IsAbs(path) || mygo.Shell.OpenPath(path) != nil {
		a.message.Set("无法打开证书目录，请核对目录权限。")
	}
}

// fileTargets 为单个证书提供固定的文件部署位置，明确显示导入副本与更新服务引用的区别。
func (a *app) fileTargets(snap *agent.Snapshot, cert openapi.Certificate, key string) {
	if key == "" {
		empty(serverIcon, "选择要部署的证书", "为每张云端证书创建独立的本机目录。续签后服务可以沿用相同的文件路径。", func() {
			ui.PrimaryButton("选择证书").Style(control).OnClick(func() { a.navigate(certificatesPage) })
			ui.Button("打开证书目录").Style(control).OnClick(func() { a.openFolder(snap.Directory) })
		})
		return
	}
	r := ruleFor(snap, key)
	domain := fileDomain(snap, key)
	live := deploy.LiveName(key)
	path := filepath.Join(snap.Directory, live)
	hash := ""
	if snap.Local != nil {
		hash = snap.Local.Links[live]
	}
	available := cert.Key != "" && snap.CertError == "" && snap.Local != nil && snap.Local.Problem == ""
	fields := []dialogField{{"证书", domain}, {"部署目录", path}, {"已有指纹", cmp.Or(hash, "首次部署")}}
	request := func(action string) agent.Request {
		return agent.Request{Action: action, Certificate: cert, Rule: r, Hash: hash}
	}
	ui.Row().Style(row, s.Padding(12, 16), s.Background(soft), s.Radius(9)).Children(func() {
		symbol(certIcon, 34)
		ui.Column().Style(stretch, s.Gap(4)).Children(func() {
			ui.Text(domain).Style(bold, single).TooltipTruncated()
			label := key
			if cert.Key != "" {
				label = cert.Algorithm + "  ·  " + dateOnly(cert.NotAfter) + " 到期"
			}
			ui.Text(label).Style(caption, single).TooltipTruncated()
		})
		if cert.Key != "" {
			ui.Button("证书详情").Style(flat).OnClick(func() { a.detail.Set(&cert) })
		}
		ui.Button("更换证书").Style(control).OnClick(func() { a.navigate(certificatesPage) })
	})
	ui.ScrollView().KeepScrollbars(true).Style(fillBody).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(18), s.Padding(2, 10, 8, 0)).Children(func() {
			settingSection(serverIcon, "文件部署", func() {
				metadata("证书链", filepath.Join(path, "fullchain.pem"), true)
				metadata("私钥", filepath.Join(path, "private.key"), true)
				metadata("当前指纹", cmp.Or(hash, "尚未部署"), hash != "")
				ui.Text("文件仅当前用户可读写。更新时一起切换证书链与私钥，不修改服务配置或自动重载。").Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
				ui.Row().Style(row).Children(func() {
					ui.Button("打开证书目录").Style(control).OnClick(func() { a.openFolder(snap.Directory) })
					if hash != "" && !associated(r) {
						ui.Button("移除部署链接").Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() {
							a.ask("确认移除链接", "引用这些路径的服务将无法再读取证书。仅删除链接，证书副本仍保留在本机。", request("unpublish"), fields...)
						})
					}
					ui.Box().Style(s.Grow(1))
					ui.PrimaryButton("本机部署").Style(control).Disabled(func() bool { return !available || a.busy.Get() }).OnClick(func() {
						a.ask("确认部署", "将网站证书链和未加密 PEM 私钥写入当前用户的专用目录，并切换部署链接。现有自动部署设置保持不变。", request("publish"), fields...)
					})
				})
			})
			settingSection(autoIcon, "本机自动部署", func() {
				state := fileRuleStatus(snap, r)
				ui.Text("程序运行期间每 15 分钟通过 OpenAPI 检查一次。续签后更新本机目录，退出程序即停止检查。").Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
				if !available {
					ui.Text("请刷新云端证书并核对目录后再部署。").Style(muted, s.TextColor(amber))
				}
				ui.Row().Style(row).Children(func() {
					dot(state.color)
					ui.Text(state.label).Style(s.TextColor(state.color), stretch).Tooltip(state.hint)
					if !associated(r) {
						ui.Button("部署并开启自动更新").Style(control).Disabled(func() bool { return !available || a.busy.Get() }).OnClick(func() {
							a.ask("部署并开启", "立即保存网站证书链和未加密 PEM 私钥，之后自动更新同一证书的版本。本机规则不会写入网页控制台。", request("subscribe"), fields...)
						})
						return
					}
					ui.Button("解除关联").Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() {
						a.ask("解除本机关联", "停止此证书的本机检查，保留部署链接和所有已安装版本。", request("forgetFile"), fields...)
					})
					a.fileSwitch(snap, r)
				})
				if associated(r) && state.color == amber {
					ui.Text(state.hint).Style(muted, s.TextColor(amber), s.Width(s.Fill))
				}
			})
		})
	})
}

// fileSwitch 允许离线暂停；恢复时仍要核对上一个版本的目标指纹。
func (a *app) fileSwitch(snap *agent.Snapshot, r openapi.Rule) {
	label, action, note := "恢复自动部署", "resumeFile", "恢复后会按本机规则检查续签，并切换到有效的新版本。"
	if r.Auto {
		label, action, note = "暂停自动部署", "pauseFile", "停止检查该证书，现有部署文件和链接不变。"
	}
	ui.Button(label).Style(control).Disabled(a.busy).OnClick(func() {
		a.ask(label, note, agent.Request{Action: action, Rule: r}, dialogField{"证书", fileDomain(snap, r.CertKey)})
	})
}

// fileRules 只显示本机用户明确启用的目录任务，不把云端未授权的证书加入定时检查。
func (a *app) fileRules(snap *agent.Snapshot) {
	ui.Row().Style(row).Children(func() {
		searchField(a.ruleQuery, "搜索规则", "搜索域名或证书 ID")
		ui.PrimaryButton("关联证书").Style(control).OnClick(a.startAssociation)
	})
	results := ui.NewMemoFunc(func() []agent.FileRule {
		var jobs []agent.FileRule
		q := a.ruleQuery.Get()
		for _, j := range snap.FileRules {
			if matches(q, j.Domain, j.Key) {
				jobs = append(jobs, j)
			}
		}
		return jobs
	}, nil)
	ui.Show(func() bool { return len(results.Get()) > 0 }, func() {
		ui.Column().Style(fillBody, frame).Children(func() {
			ui.Row().Style(tableRow, s.Height(39), s.Background(soft), caption).Children(func() {
				ui.Text("证书与本机目录").Style(stretch)
				ui.Text("状态").Style(s.Width(110))
				ui.Text("操作").Style(s.Width(202), s.TextAlign(s.Center))
			})
			ui.List(results, func(j agent.FileRule) string { return j.Key }, func(j agent.FileRule, _ ui.ListRow) {
				r := ruleFor(snap, j.Key)
				state := fileRuleStatus(snap, r)
				path := filepath.Join(snap.Directory, deploy.LiveName(j.Key))
				ui.Row().Style(tableRow, s.Height(68), s.Hover(s.Background(soft))).Children(func() {
					ui.Column().Style(stretch, s.Gap(5)).Children(func() {
						ui.Text(j.Domain).Style(bold, single).TruncateMiddle().TooltipTruncated()
						ui.Text(path).Style(caption, single).TruncateMiddle().Tooltip(path)
					})
					ui.Row().Style(s.Align(s.Center), s.Width(110), s.Gap(6)).Tooltip(state.hint).Children(func() { dot(state.color); ui.Text(state.label).Style(s.TextColor(state.color)) })
					ui.Row().Style(s.Align(s.Center), s.Width(202), s.Justify(s.End), s.Gap(6)).Children(func() {
						a.fileSwitch(snap, r)
						ui.Button("管理目标").Style(flat).OnClick(func() { a.manageRule(r, "files") })
					})
				})
			}).RowHeight(68).Style(fillBody)
		})
	}, func() {
		ui.Dynamic(func() {
			if strings.TrimSpace(a.ruleQuery.Get()) != "" {
				empty(autoIcon, "没有匹配的规则", "请更换搜索词。", func() { ui.Button("清除搜索").OnClick(func() { a.ruleQuery.Set("") }) })
				return
			}
			empty(autoIcon, "暂无本机规则", "选择云端证书，在部署目标中启用本机自动更新。", func() { ui.Button("选择证书").Style(control).OnClick(a.startAssociation) })
		})
	})
	note := fmt.Sprintf("%d 条本机规则  ·  每 15 分钟检查  ·  退出程序后暂停", len(snap.FileRules))
	if !snap.LastFileCheck.IsZero() {
		note += "  ·  最近检查 " + snap.LastFileCheck.Local().Format("01-02 15:04")
	}
	ui.Text(cmp.Or(snap.FileProblem, note)).Style(caption, single).TooltipTruncated()
}
