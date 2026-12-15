package desktop

import (
	"fmt"
	"slices"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// startAssociation 保持用户在自动部署流程中，清掉会隐藏候选证书的旧筛选。
func (a *app) startAssociation() {
	a.navigate(certificatesPage)
	a.associating.Set(true)
	a.query.Set("")
	a.filter.Set(allCerts)
}

// manageRule 先显示已关联的位置，并选中需要处理的目标，空规则直接进入添加流程。
func (a *app) manageRule(r openapi.Rule, ref string) {
	a.managing.Set(true)
	a.choose(r.CertKey, ref)
}

// unlinkRule 清空本设备上这一张证书的所有目标，保留本机授权和已安装的证书。
func (a *app) unlinkRule(r openapi.Rule, domain string) {
	if r.Revision == "" {
		return
	}
	if domain == "" {
		domain = r.CertKey
	}
	next := r
	next.Targets = []openapi.Target{}
	a.ask("解除证书关联", "将停止此证书在本机的云端部署。已安装的证书、IIS 绑定、本机授权和历史记录均保留。",
		agent.Request{Action: "save", Rule: next, Previous: &r}, dialogField{"证书", domain}, dialogField{"移除范围", fmt.Sprintf("本机关联的全部 %d 个目标", len(r.Targets))})
}

// removeDestination 单个目标保留其他配置，最后一个目标需要明确确认解除整张证书关联。
func (a *app) removeDestination(snap *agent.Snapshot, cert openapi.Certificate, r openapi.Rule, d destination) {
	if len(r.Targets) == 1 {
		a.unlinkRule(r, cert.Domain)
		return
	}
	next := ruleFor(snap, r.CertKey)
	next.Targets = slices.Delete(next.Targets, d.index, d.index+1)
	label := cert.Domain
	if label == "" {
		label = r.CertKey
	}
	a.ask("移除目标", "仅从此规则移除下列目标。其他目标、本机授权和已安装证书保持不变。",
		agent.Request{Action: "save", Rule: next, Previous: &r}, d.confirmationFields(label, "")...)
}

// manageToolbar 规则管理默认聚焦已关联项，添加位置时可以切换到所有部署位置。
func (a *app) manageToolbar(snap *agent.Snapshot, cert openapi.Certificate, key string, items []destination) {
	r := ruleFor(snap, key)
	ui.Row().Style(row).Children(func() {
		toolButton("返回规则", backIcon, flat, func() { a.navigate(rulesPage) })
		if !snap.RulesLoaded || !snap.Online {
			return
		}
		if !associated(r) {
			ui.Text("选择部署位置并授权后，点击「关联规则」。").Style(muted, stretch)
			return
		}
		status := "云端自动部署已开启"
		if !r.Auto {
			status = "云端自动部署已暂停"
		}
		if snap.DeviceDisabled {
			status = "设备已停用"
		}
		if len(r.Targets) == 0 {
			status = "待添加目标"
		}
		ui.Text(fmt.Sprintf("%d 个目标 · %s", len(r.Targets), status)).Style(muted, stretch, single).TooltipTruncated()
		candidate := availableDestination(snap, r, items)
		only := a.linkedOnly.Peek()
		if len(r.Targets) > 0 && cert.Key != "" && (!only || candidate >= 0) {
			title := "仅看已关联"
			if only {
				title = "添加目标"
			}
			ui.Button(title).Style(control).OnClick(func() {
				a.siteQuery.Set("")
				a.linkedOnly.Set(!only)
				if only {
					a.targetRef.Set(items[candidate].id)
				} else {
					ref := reviewRule(snap, r).ref
					if ref == "" {
						ref = r.Targets[0].LocalRef()
					}
					a.targetRef.Set(ref)
				}
			})
		}
		ui.Button("解除证书关联").Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() { a.unlinkRule(r, cert.Domain) })
	})
}

// availableDestination 只推荐匹配、尚未添加且不会和其他证书争用的部署位置。
func availableDestination(snap *agent.Snapshot, r openapi.Rule, items []destination) int {
	return slices.IndexFunc(items, func(d destination) bool {
		return d.index < 0 && d.reason == "" && (!r.Auto || otherOwner(snap, r.CertKey, d.id) == "")
	})
}

// otherOwner 给出 IIS 独占冲突的具体来源，计算机证书库可同时保存多张证书。
func otherOwner(snap *agent.Snapshot, key, ref string) string {
	if ref == "store" {
		return ""
	}
	for _, r := range snap.Rules {
		if !r.Auto || r.CertKey == key {
			continue
		}
		for _, t := range r.Targets {
			if t.Enabled && t.Kind == "iis" && t.Ref == ref {
				if domain := certFor(snap, r.CertKey).Domain; domain != "" {
					return domain
				}
				return r.CertKey
			}
		}
	}
	return ""
}

// permissionFields 本机许可按位置生效，显示所有会受影响的云端证书，不能只数当前证书。
func (d destination) permissionFields(snap *agent.Snapshot) []dialogField {
	fields := d.confirmationFields("", "")
	scope := "该位置的所有证书，当前关联数未同步"
	if snap.Online && snap.RulesLoaded {
		count := 0
		for _, r := range snap.Rules {
			if slices.ContainsFunc(r.Targets, func(t openapi.Target) bool { return t.LocalRef() == d.id }) {
				count++
			}
		}
		scope = fmt.Sprintf("该位置的所有证书，当前关联 %d 张", count)
	}
	return append(fields, dialogField{"授权范围", scope})
}
