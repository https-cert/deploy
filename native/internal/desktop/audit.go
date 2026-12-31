package desktop

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// auditRow 只按绑定引用关联云端规则，版本统计按实际指纹计算。
type auditRow struct {
	site         agent.SiteAudit // site 为本机只读巡检结论。
	hash         string          // hash 是 IIS 当前登记指纹，包含没有私钥的残留引用。
	key          string          // key 只在该绑定的云端关联唯一时可用。
	cloud        string          // cloud 展示云端到期日和可比性。
	access       string          // access 区分单个绑定是否已授权。
	copies       int             // copies 计算实际使用同一叶证书的绑定数。
	versionIssue string          // versionIssue 表示该站点与云端的实际差异。
	different    bool            // different 只在同一证书标识关联多个已知指纹时为真。
}

// auditRows 合并已有公开规则与巡检数据，不下载证书材料，也不以同一到期日代替版本摘要。
func auditRows(snap *agent.Snapshot, query, filter string) []auditRow {
	certs := make(map[string]openapi.Certificate, len(snap.Certs))
	for _, cert := range snap.Certs {
		certs[cert.Key] = cert
	}
	owners := map[string]string{}
	conflict := map[string]bool{}
	if snap.RulesLoaded && snap.Online && snap.RuleError == "" && snap.CertError == "" {
		for _, rule := range snap.Rules {
			for _, target := range rule.Targets {
				ref := target.LocalRef()
				if ref == "" || ref == "store" {
					continue
				}
				if key := owners[ref]; key != "" && key != rule.CertKey {
					conflict[ref] = true
				}
				owners[ref] = rule.CertKey
			}
		}
	}
	versions := map[string]map[string]bool{}
	copies := map[string]int{}
	for _, site := range snap.Audit.Sites {
		b := site.Binding
		hash := cmp.Or(b.BoundHash, b.Hash)
		if hash == "" {
			continue
		}
		copies[hash]++
		if key := owners[b.Ref]; key != "" && !conflict[b.Ref] {
			if versions[key] == nil {
				versions[key] = map[string]bool{}
			}
			versions[key][hash] = true
		}
	}
	var rows []auditRow
	for _, site := range snap.Audit.Sites {
		b := site.Binding
		hash := cmp.Or(b.BoundHash, b.Hash)
		key := owners[b.Ref]
		cert := certs[key]
		r := auditRow{site: site, hash: hash, key: key, copies: copies[hash], access: "未授权"}
		if allowed, ok := snap.Allowed[b.Ref]; ok {
			r.access = "已授权"
			if hash == "" || !strings.EqualFold(hash, allowed) {
				r.access = "授权指纹变化"
			}
		}
		switch {
		case !snap.Online || !snap.RulesLoaded || snap.CertError != "" || snap.RuleError != "":
			r.cloud = "关联未同步"
		case conflict[b.Ref]:
			r.cloud, r.key = "关联冲突", ""
		case key == "":
			r.cloud = "未关联"
		case cert.Key == "":
			r.cloud = "版本未知"
		default:
			version, mismatch := site.CompareVersion(cert.Version)
			r.cloud = version + " · " + cert.Domain + " · " + dateOnly(cert.NotAfter)
			if mismatch {
				r.versionIssue = version
			}
			if date := parsedDate(cert.NotAfter); !date.IsZero() && !site.NotAfter.IsZero() && date.Format(time.DateOnly) != site.NotAfter.Format(time.DateOnly) {
				r.cloud += " · 到期日不同"
			}
		}
		r.different = r.versionIssue != "" || r.key != "" && len(versions[r.key]) > 1
		if filter == "需处理" && site.Issue == "" && !r.different && !conflict[b.Ref] ||
			filter == "共用证书" && r.copies < 2 || filter == "版本不同" && !r.different {
			continue
		}
		if matches(query, b.Site, b.Info, b.Host, r.key, r.cloud, hash, site.Presented, site.Issue, r.access) {
			rows = append(rows, r)
		}
	}
	return rows
}

// auditHash 列表保留首尾便于比对，悬浮和按指纹搜索始终使用完整值。
func auditHash(value string) string {
	if len(value) > 15 {
		return value[:7] + "…" + value[len(value)-6:]
	}
	return cmp.Or(value, "未知")
}

// siteAudit 只对 Windows 管理员显示，本机检查和定时提醒均可离线使用。
func (a *app) siteAudit() {
	query, filter := ui.NewSignal(""), ui.NewSignal("全部绑定")
	rows := ui.NewMemoFunc(func() []auditRow {
		return auditRows(a.state.Get(), query.Get(), filter.Get())
	}, nil)
	ui.Row().Style(row).Children(func() {
		searchField(query, "搜索巡检结果", "搜索站点、域名、指纹或授权状态")
		ui.Select(filter, []string{"全部绑定", "需处理", "共用证书", "版本不同"}).Label("巡检筛选").Style(field, s.Width(126))
		ui.Dynamic(func() {
			prefs := a.state.Get().Monitoring
			schedule, mute := "开启每小时巡检", "静默提醒"
			if prefs.Hourly {
				schedule = "关闭每小时巡检"
			}
			if prefs.Muted {
				mute = "恢复提醒"
			}
			ui.Button(schedule).Style(control).Disabled(a.busy).OnClick(func() {
				next := prefs
				next.Hourly = !prefs.Hourly
				a.submit(agent.Request{Action: "monitoring", Monitoring: next})
			})
			ui.Button(mute).Style(control).Disabled(a.busy).OnClick(func() {
				next := prefs
				next.Muted = !prefs.Muted
				a.submit(agent.Request{Action: "monitoring", Monitoring: next})
			})
		})
	})
	ui.Dynamic(func() {
		report := a.state.Get().Audit
		if report.At.IsZero() {
			return
		}
		line := fmt.Sprintf("%s  ·  %d 个绑定  ·  %d 个本机异常", report.At.Local().Format(time.DateTime), len(report.Sites), report.WarningCount)
		if report.CloudProblem != "" {
			line += " · " + report.CloudProblem
		}
		if report.Problem != "" {
			line = report.Problem + "  ·  " + line
		}
		ui.Text(line).Style(muted, single, s.Width(s.Fill)).TooltipTruncated()
	})
	ui.Show(func() bool { return len(rows.Get()) > 0 }, func() {
		ui.Column().Style(frame, fillBody).Children(func() {
			ui.Row().Style(tableRow, s.Background(soft), s.Height(39), s.Radius(9, 9, 0, 0), caption).Children(func() {
				ui.Text("站点与云端关联").Style(stretch)
				ui.Text("证书库与 IIS").Style(s.Width(152))
				ui.Text("本机 HTTPS").Style(s.Width(154))
				ui.Text("巡检结果").Style(stretch)
			})
			list := ui.List(rows, func(r auditRow) string { return r.site.Binding.Ref }, func(r auditRow, _ ui.ListRow) {
				a.auditSiteRow(r)
			}).RowHeight(96).Label("站点巡检清单").Style(fillBody)
			ui.Watch(func() [2]string { return [2]string{filter.Get(), query.Get()} }, func(_, _ [2]string) { list.ScrollTo(0, s.Start) })
		})
	}, func() {
		ui.Dynamic(func() {
			report := a.state.Get().Audit
			switch {
			case report.At.IsZero():
				empty(shieldIcon, "检查本机 HTTPS", "点击「立即巡检」核对现有 IIS 绑定、计算机证书库和实际送达的证书。", nil)
			case len(report.Sites) == 0:
				empty(serverIcon, "未读取到 HTTPS 绑定", "请核对 IIS 组件和站点配置。", nil)
			default:
				empty(certIcon, "无匹配的巡检结果", "请修改搜索条件或筛选范围。", nil)
			}
		})
	})
	ui.Text("仅核对本机监听器。将鼠标悬停在送达指纹上可查看实际证书链和系统信任路径摘要。").Style(caption, s.Width(s.Fill))
}

// auditSiteRow 将版本差异和实际共享同一张叶证书分别呈现。查看一个目标时只选中该绑定。
func (a *app) auditSiteRow(r auditRow) {
	b := r.site.Binding
	ui.Row().Style(tableRow, s.Height(96), s.Hover(s.Background(soft))).Children(func() {
		ui.Column().Style(stretch, s.Gap(5)).Children(func() {
			ui.Text(b.Site).Style(bold, single).TooltipTruncated()
			ui.Text(b.Info).Style(caption, single).TooltipTruncated()
			ui.Text(r.cloud).Style(caption, single).Tooltip(r.cloud + "\n" + r.key)
		})
		ui.Column().Style(s.Width(152), s.Gap(5)).Children(func() {
			ui.Text(b.Store+" · "+auditHash(r.hash)).Style(muted, single).Tooltip(r.hash)
			ui.Text(r.site.Local).Style(caption, single).TooltipTruncated()
			if !r.site.NotAfter.IsZero() {
				ui.Text(r.site.NotAfter.Format(time.DateOnly)+" 到期").Style(caption, single)
			}
		})
		ui.Column().Style(s.Width(154), s.Gap(5)).Children(func() {
			details := r.site.Presented
			if r.site.TLS.Presented != "" {
				details += "\n送达链 SHA-256  " + r.site.TLS.Presented + "\n信任路径 SHA-256  " + cmp.Or(r.site.TLS.Verified, "未确认")
			}
			ui.Text(auditHash(r.site.Presented)).Style(muted, single).Tooltip(details)
			ui.Text(cmp.Or(r.site.TLSProblem, "握手通过")).Style(caption, single).TooltipTruncated()
			relation := r.access
			if r.copies > 1 {
				relation += fmt.Sprintf(" · %d 处共用", r.copies)
			}
			ui.Text(relation).Style(caption, single).TooltipTruncated()
		})
		ui.Column().Style(stretch, s.Gap(3)).Children(func() {
			issue := r.site.Issue
			if r.versionIssue != "" {
				if !strings.Contains(issue, r.versionIssue) {
					issue = strings.TrimSpace(r.versionIssue + " " + issue)
				}
			} else if r.different {
				issue = strings.TrimSpace("关联绑定版本不同 " + issue)
			}
			color := amber
			if issue == "" {
				issue, color = "本机正常", positive
			}
			ui.Text(issue).Style(s.FontSize(13), s.TextColor(color), s.MaxLines(2)).Tooltip(issue)
			if r.key != "" {
				ui.Button("查看目标").Label("查看目标 "+b.Info).Style(flat, s.Height(28), s.Padding(0)).OnClick(func() { a.choose(r.key, b.Ref) })
			}
		})
	})
}
