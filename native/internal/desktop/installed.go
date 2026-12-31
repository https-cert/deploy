package desktop

import (
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// installedProblem 只根据当前公开清单给出预览原因，提交后会在持锁阶段再次验证完整 DER 和系统信任。
func installedProblem(snap *agent.Snapshot, b deploy.Binding, c deploy.LocalCertificate, now time.Time) string {
	switch {
	case snap.Directory != "" || snap.ReadOnly:
		return "请以管理员身份查看本机 IIS 绑定"
	case snap.Local == nil || snap.Local.Problem != "" || snap.SiteError != "" || snap.ProtectionError != "":
		return "请先刷新本机清单并核对证书保护状态"
	case b.Ref == "":
		return "未找到原始绑定，请刷新后核对站点"
	case b.Reason != "":
		return b.Reason
	case !c.HasKey || !c.Website || len(c.DER) == 0 || !strings.EqualFold(b.Store, c.ID.Store):
		return "原证书库中缺少带私钥的网站证书"
	case strings.EqualFold(b.Hash, c.ID.Hash):
		return "此绑定已经使用该版本"
	case now.Before(c.NotBefore) || !now.Before(c.NotAfter):
		return "该版本已过期或尚未生效"
	case !deploy.Matches(openapi.Certificate{Domains: c.Names}, b.Host):
		return "证书未覆盖此主机名"
	case slices.ContainsFunc(snap.Pending, func(p agent.RecoveryItem) bool { return p.Ref == b.Ref }):
		return "上次部署仍待核验，请先在连接设置中复查"
	}
	return ""
}

// installedTargets 在本机副本详情中只展示可匹配的明确目标，用户逐个确认。
func (a *app) installedTargets(snap *agent.Snapshot, c deploy.LocalCertificate, dismiss func()) {
	now := time.Now()
	for _, b := range snap.Sites {
		if installedProblem(snap, b, c, now) != "" {
			continue
		}
		ui.Row().Style(row, s.Gap(8)).Children(func() {
			ui.Text(b.Site+" · "+b.Info).Style(stretch, s.FontSize(13), single).TooltipTruncated()
			ui.Button("切换到此证书").Style(control).Label("切换证书 " + b.Info).Disabled(a.busy).OnClick(func() {
				dismiss()
				a.confirmInstalled(b, c, "")
			})
		})
	}
}

// rollbackButton 使用绑定引用和原副本定位历史版本，避免按域名猜测要回退的证书。
func (a *app) rollbackButton(result agent.DeploymentResult) {
	ui.Dynamic(func() {
		snap := a.state.Get()
		if snap.ReadOnly || snap.Directory != "" {
			return
		}
		var site deploy.Binding
		var cert deploy.LocalCertificate
		for _, b := range snap.Sites {
			if b.Ref == result.Ref {
				site = b
				break
			}
		}
		if snap.Local != nil {
			for _, c := range snap.Local.Items {
				if result.Previous.Equal(c.ID) {
					cert = c
					break
				}
			}
		}
		problem := installedProblem(snap, site, cert, time.Now())
		ui.Button("回退").Label("回退到 " + result.Previous.Hash).Style(flat).Tooltip(problem).Disabled(func() bool {
			return a.busy.Get() || problem != ""
		}).OnClick(func() {
			if problem == "" {
				a.confirmInstalled(site, cert, result.ID)
			}
		})
	})
}

// confirmInstalled 一次确认只针对当前站点与原指纹。回退成功后原规则必须重新授权。
func (a *app) confirmInstalled(b deploy.Binding, c deploy.LocalCertificate, operation string) {
	title := "确认切换证书"
	if operation != "" {
		title = "确认回退证书"
	}
	note := "将验证本机副本并切换此绑定，随后检查实际 HTTPS。"
	if _, ok := a.state.Peek().Allowed[b.Ref]; ok {
		note += "成功后将撤销此绑定的自动部署授权。需在部署目标中重新授权才能继续接收任务。"
	}
	r := agent.Request{Action: "deployInstalled", Target: openapi.Target{Kind: "iis", Ref: b.Ref}, Hash: b.Hash, Installed: &c, OperationID: operation}
	a.ask(title, note, r, dialogField{"目标站点", b.Site}, dialogField{"绑定", b.Info}, dialogField{"证书库", b.Store}, dialogField{"原指纹", b.Hash}, dialogField{"新指纹", c.ID.Hash}, dialogField{"有效期", fmt.Sprintf("%s 至 %s", c.NotBefore.Format(time.DateOnly), c.NotAfter.Format(time.DateOnly))})
}

// retentionRow 只允许当前管理员解除自己的保留，其他账号或进行中的换证保护独立生效。
func (a *app) retentionRow(snap *agent.Snapshot, c deploy.LocalCertificate, dismiss func()) {
	retained := slices.ContainsFunc(snap.Protected, func(p agent.ProtectedCertificate) bool { return p.Retained && p.ID.Equal(c.ID) })
	if !retained && !c.HasKey {
		return
	}
	label, action, hint := "保留此版本", "retain", "保留后，各账号在 ANSSL 中都无法删除此副本。"
	if retained {
		label, action, hint = "解除版本保留", "release", "解除当前账号的保留，其他保护仍独立生效。"
	}
	settingRow("回退保护", hint, func() {
		ui.Button(label).Style(control).Disabled(func() bool { return a.busy.Get() || snap.ProtectionError != "" }).OnClick(func() {
			dismiss()
			r := agent.Request{Action: action, Installed: &c}
			if retained {
				a.ask("确认解除保留", hint, r, dialogField{"证书库", c.ID.Store}, dialogField{"证书指纹", c.ID.Hash})
			} else {
				a.submit(r)
			}
		})
	})
}
