package desktop

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// destination 汇总本机绑定、证书匹配、部署许可与云端规则，不混用不同层的启用开关。
type destination struct {
	id      string         // id 是本机授权索引，证书库固定为 store。
	name    string         // name 使用明确的主机名和端口，避免同站点多绑定混淆。
	target  openapi.Target // target 只在已知的两种部署能力中取值。
	site    deploy.Binding // site 记录展示时的原始 IIS 信息和指纹。
	reason  string         // reason 阻止不匹配、已消失或不支持的目标进行部署。
	granted bool           // granted 表示曾授权此目标，允许撤销过期授权。
	ready   bool           // ready 需当前指纹与本机授权一致。
	missing bool           // missing 标记本机没有发现的历史绑定。
	index   int            // index 是所选证书对应规则中的位置，未关联为 -1。
}

// destinations 将匹配项排在证书库前，仍保留不匹配绑定、历史关联和可撤销的孤立授权。
func destinations(snap *agent.Snapshot, cert openapi.Certificate, key string) []destination {
	r := ruleFor(snap, key)
	linkedRefs := map[string]int{}
	for i, t := range r.Targets {
		linkedRefs[t.LocalRef()] = i
	}
	seen := map[string]bool{}
	var best, rest []destination
	add := func(d destination, preferred bool) {
		if d.id == "" || seen[d.id] {
			return
		}
		seen[d.id] = true
		d.index = -1
		if i, ok := linkedRefs[d.id]; ok {
			d.index = i
		}
		hash, ok := snap.Allowed[d.id]
		d.granted = ok
		if slices.ContainsFunc(snap.Pending, func(p agent.RecoveryItem) bool { return p.Ref == d.id }) {
			d.reason = "上次部署待核验，请先到连接设置中复查。"
			d.site.Reason = d.reason
			preferred = false
		}
		d.ready = ok && !d.missing && d.site.Reason == "" && hash == d.site.Hash
		if preferred {
			best = append(best, d)
		} else {
			rest = append(rest, d)
		}
	}
	for _, b := range snap.Sites {
		reason := b.Reason
		if reason == "" && cert.Key != "" && !deploy.Matches(cert, b.Host) {
			reason = "所选证书未覆盖此主机名，请更换证书。"
		}
		name := net.JoinHostPort(b.Host, strconv.Itoa(b.Port))
		if b.Host == "" {
			name = b.Info
		}
		add(destination{id: b.Ref, name: name, target: openapi.Target{Kind: "iis", Ref: b.Ref, Enabled: true}, site: b, reason: reason}, reason == "")
	}
	add(destination{id: "store", name: "计算机证书库", target: openapi.Target{Kind: "store", Enabled: true}}, true)
	var stale []string
	for id := range snap.Allowed {
		if !seen[id] {
			stale = append(stale, id)
		}
	}
	for _, t := range r.Targets {
		if t.Kind == "iis" && !seen[t.Ref] {
			stale = append(stale, t.Ref)
		}
	}
	slices.Sort(stale)
	for _, id := range stale {
		if strings.HasPrefix(id, "iis-") {
			note := "本机未发现此绑定，请检查 IIS 配置后刷新。"
			if snap.SiteError != "" {
				note = "暂时无法读取此绑定，请刷新后重试。"
			}
			add(destination{id: id, name: "未找到的 IIS 绑定", target: openapi.Target{Kind: "iis", Ref: id}, missing: true, reason: note}, false)
		}
	}
	return append(best, rest...)
}

// displayName 在变更前同时注明站点和绑定，避免不同 IP、相同主机名之间的误操作。
func (d destination) displayName() string {
	if d.missing {
		return d.name + " · " + d.id
	}
	if d.id == "store" {
		return `计算机证书库（LocalMachine\My）`
	}
	return d.site.Site + " · " + d.name + " · " + d.site.IP
}

// confirmationFields 按实际目标列出待核对的值。目标授权与证书无关，不应显示成仅授权某张证书。
func (d destination) confirmationFields(domain, algorithm string) []dialogField {
	return d.appendTarget(certificateFields(domain, algorithm))
}

// certificateFields 汇总云端记录信息，部署确认时随后追加该次下载的具体版本。
func certificateFields(domain, algorithm string) []dialogField {
	var fields []dialogField
	if domain != "" {
		label := "证书域名"
		if algorithm == "" {
			// 规则可能只保留已下架证书的标识。
			label = "证书"
		}
		fields = append(fields, dialogField{label, domain})
	}
	if algorithm != "" {
		fields = append(fields, dialogField{"密钥算法", algorithm})
	}
	return fields
}

// appendTarget 将本次操作的绑定信息连续展示，区分同名但地址或端口不同的站点。
func (d destination) appendTarget(fields []dialogField) []dialogField {
	switch {
	case d.id == "store":
		return append(fields, dialogField{"部署目标", d.displayName()})
	case d.missing:
		return append(fields, dialogField{"历史绑定", d.id})
	default:
		address := net.JoinHostPort(d.site.IP, strconv.Itoa(d.site.Port))
		if d.site.IP == "*" {
			address = fmt.Sprintf("全部 IP 地址，端口 %d", d.site.Port)
		}
		return append(fields, dialogField{"IIS 站点", d.site.Site}, dialogField{"主机名", d.site.Host}, dialogField{"监听地址", address})
	}
}

// deploymentFields 只在实际部署前核对版本，授权与关联规则仍按目标或证书标识确认。
func (d destination) deploymentFields(cert openapi.Certificate) []dialogField {
	fields := certificateFields(cert.Domain, cert.Algorithm)
	if cert.NotAfter != "" {
		fields = append(fields, dialogField{"新到期日", dateOnly(cert.NotAfter)})
	}
	if cert.Version.Chain != "" {
		fields = append(fields, dialogField{"目标链", "SHA-256 · " + cert.Version.Chain})
	}
	fields = d.appendTarget(fields)
	if d.id != "store" {
		mode := "按 IP 绑定"
		if d.site.Flags&1 != 0 {
			mode = "SNI"
		}
		fields = append(fields, dialogField{"证书库", `LocalMachine\` + d.site.Store + " · " + mode}, dialogField{"原指纹", d.site.Hash})
	}
	return fields
}

// targets 保持证书上下文可见，将查找和实际操作分到两个独立滚动区域。
func (a *app) targets() {
	ui.Dynamic(func() {
		snap := a.state.Get()
		key := a.selected.Get()
		cert := certFor(snap, key)
		if snap.ID == "" {
			a.connectionRequired()
			return
		}
		if snap.Directory != "" {
			a.fileTargets(snap, cert, key)
			return
		}
		ui.Row().Style(row, s.Gap(12), s.Padding(12, 16), s.Background(soft), s.Radius(9)).Children(func() {
			symbol(certIcon, 34)
			ui.Column().Style(stretch, s.Gap(4)).Children(func() {
				if cert.Key != "" {
					ui.Text(cert.Domain).Style(bold, single).TooltipTruncated()
					ui.Text(cert.Algorithm + "   ·   " + dateOnly(cert.NotAfter) + " 到期").Style(caption)
				} else if key != "" {
					ui.Text("证书已不在可用列表").Style(bold)
					ui.Text(key).Style(caption, single).TooltipTruncated()
				} else {
					ui.Text("尚未选择证书").Style(bold)
					ui.Text("选择证书后查看匹配的 IIS 绑定，或导入计算机证书库。").Style(caption, single).TooltipTruncated()
				}
			})
			if cert.Key != "" {
				ui.Button("证书详情").Style(flat).OnClick(func() { a.detail.Set(&cert) })
			}
			label := "选择证书"
			if cert.Key != "" {
				label = "更换证书"
			}
			toolButton(label, backIcon, control, func() {
				if a.managing.Peek() {
					a.startAssociation()
					return
				}
				a.navigate(certificatesPage)
			})
		})
		if snap.ReadOnly {
			empty(shieldIcon, "部署需要管理员权限", "当前可以查看证书。以管理员身份重新打开后，即可读取 IIS 绑定和写入计算机证书库。", a.adminButton)
			return
		}
		if snap.CertError != "" {
			empty(alertIcon, "请先刷新证书", "无法确认上次同步的证书是否仍可用。", func() { ui.Button("重新加载").Style(control).OnClick(a.refresh) })
			return
		}
		managing := a.managing.Get()
		items := destinations(snap, cert, key)
		only := managing && a.linkedOnly.Get() && len(ruleFor(snap, key).Targets) > 0
		if managing {
			a.manageToolbar(snap, cert, key, items)
		}
		if only {
			// 管理栏保留完整列表，用于定位可新增目标，不能就地改写它持有的切片。
			items = slices.DeleteFunc(slices.Clone(items), func(d destination) bool { return d.index < 0 })
		}
		if len(items) == 0 {
			empty(alertIcon, "没有可显示的部署目标", "请在控制台核对规则，或刷新本机目标。", func() { ui.Button("刷新目标").Style(control).OnClick(a.refresh) })
			return
		}
		current := ui.NewMemo(func() string {
			if id := a.targetRef.Get(); id != "" {
				return id
			}
			return items[0].id
		})
		ui.Row().Style(fillBody, s.Gap(20)).Children(func() {
			a.targetList(snap, items, current, only)
			ui.Column().Style(stretch, s.Height(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					id := current.Get()
					i := slices.IndexFunc(items, func(d destination) bool { return d.id == id })
					if i < 0 {
						empty(alertIcon, "目标已变化", "请在左侧重新选择部署目标。", nil)
						return
					}
					d := items[i]
					ui.Show(func() bool { return matches(a.siteQuery.Get(), d.name, d.site.Site, d.site.IP, d.id) }, func() {
						ui.ScrollView().KeepScrollbars(true).Style(fillBody).Children(func() {
							ui.Column().Style(s.Width(s.Fill), s.Padding(3, 9, 10, 0), s.Gap(16)).Children(func() { a.targetPanel(snap, cert, key, d, managing) })
						})
					}, func() {
						empty(serverIcon, "请选择目标", "当前选中的目标不在搜索结果中。", func() { ui.Button("清除搜索").Style(control).OnClick(func() { a.siteQuery.Set("") }) })
					})
				})
			})
		})
	})
}

// targetList 搜索只改变可见行，不因筛选或刷新静默切换用户选中的部署目标。
func (a *app) targetList(snap *agent.Snapshot, items []destination, current *ui.Memo[string], only bool) {
	size := ui.Current().Size()
	filtered := ui.NewMemoFunc(func() []destination {
		q := a.siteQuery.Get()
		out := make([]destination, 0, len(items))
		for _, d := range items {
			if matches(q, d.name, d.site.Site, d.site.IP, d.id) {
				out = append(out, d)
			}
		}
		return out
	}, nil)
	ui.Column().Style(s.Width(func() float32 { return min(336, max(246, size.Get().Width*0.265)) }), s.Height(s.Fill), s.Gap(12), s.PaddingRight(16), s.BorderWidth(0, 1, 0, 0), s.BorderColor(line), s.NoShrink(true)).Children(func() {
		ui.Row().Style(row).Children(func() { searchField(a.siteQuery, "搜索目标", "搜索站点或主机名") })
		if only {
			ui.Textf("已关联的位置  ·  %d 个", len(items)).Style(caption)
		} else {
			ui.Textf("部署位置  ·  %d 个 IIS 绑定", len(snap.Sites)).Style(caption)
		}
		list := ui.List(filtered, func(d destination) string { return d.id }, func(d destination, _ ui.ListRow) {
			ui.Button("").Label(d.displayName()).Style(flat, s.Width(s.Fill), s.Height(60), s.Justify(s.Start), s.Padding(0, 9), s.Gap(8), s.TextColor(ink), s.Dynamic(func() s.Attr {
				if current.Get() == d.id {
					return s.Of(s.Background(tint), s.TextColor(accent))
				}
				return s.Attr{}
			})).OnClick(func() { a.targetRef.Set(d.id) }).Children(func() {
				icon := serverIcon
				info := d.site.Site
				if d.id == "store" {
					icon = shieldIcon
					info = `LocalMachine\My`
				}
				if d.missing {
					info = d.id
				}
				glyph(icon, 18)
				ui.Column().Style(stretch, s.Gap(5)).Children(func() {
					ui.Text(d.name).Style(single, s.FontWeight(s.Semibold)).TruncateMiddle().TooltipTruncated()
					ui.Row().Style(row, s.Gap(6)).Children(func() {
						ui.Text(info).Style(caption, single, stretch).TooltipTruncated()
						if d.reason != "" {
							ui.Icon(alertIcon).Style(s.FontSize(14), s.TextColor(amber)).Tooltip(d.reason)
						} else if d.index >= 0 {
							ui.Icon(autoIcon).Style(s.FontSize(14), s.TextColor(accent)).Tooltip("已关联规则")
						}
					})
				})
			})
		}).RowHeight(64).Style(fillBody)
		list.Children(func() { ui.Text("没有匹配的目标").Style(muted, s.Padding(10)) })
		ui.Watch(a.siteQuery.Get, func(q, prev string) {
			if q != "" {
				list.ScrollTo(0, s.Start)
				return
			}
			for i, d := range items {
				if d.id == current.Peek() {
					list.ScrollTo(i, s.Center)
					break
				}
			}
		})
		if len(snap.Sites) == 0 {
			note := iisState(snap) + "。仍可导入计算机证书库。"
			if snap.Local != nil && snap.Local.Manager {
				toolButton("IIS 管理器", externalIcon, flat, func() { a.openConsole(true) })
			}
			ui.Text(note).Style(caption, s.LineHeight(1.5), s.Width(s.Fill))
		}
	})
}

// targetPanel 分开一次性部署和持续授权，未授权不影响本机的一次性操作。
func (a *app) targetPanel(snap *agent.Snapshot, cert openapi.Certificate, key string, d destination, managing bool) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(7)).Children(func() {
		ui.Text(d.name).Style(bold, s.FontSize(17), single).TooltipTruncated()
		switch {
		case d.id == "store":
			ui.Text(`导入证书和私钥到 LocalMachine\My，不更改 IIS 绑定。`).Style(muted, s.Width(s.Fill))
		case d.missing:
			metadata("目标 ID", d.id, true)
		default:
			metadata("站点", d.site.Site, false)
			metadata("监听地址", net.JoinHostPort(d.site.IP, strconv.Itoa(d.site.Port))+`  ·  LocalMachine\`+d.site.Store, false)
			metadata("当前到期日", dateOnly(d.site.Expires), false)
			metadata("证书指纹", cmp.Or(d.site.BoundHash, d.site.Hash), true)
		}
		a.installedShortcut(snap, key, d)
		if d.reason != "" {
			ui.Text(d.reason).Style(muted, s.TextColor(amber), s.Width(s.Fill))
		}
	})
	if cert.Key != "" && d.reason == "" && !managing {
		ui.Row().Style(row, ruleLine, s.PaddingBottom(16)).Children(func() {
			ui.Text("仅执行一次，不改变自动部署规则。").Style(muted, stretch)
			ui.PrimaryButton("本机部署").Style(control).Disabled(a.busy).OnClick(func() {
				note := "仅更新此绑定并核验实际 HTTPS。若新证书未生效，将在确认绑定归属后尝试恢复原证书。"
				if d.id == "store" {
					note = "仅导入证书和私钥。现有 IIS 绑定和云端规则保持不变。"
				}
				a.ask("确认部署", note, agent.Request{Action: "deploy", Target: d.target, Hash: d.site.Hash, CertKey: cert.Key, Certificate: cert},
					d.deploymentFields(cert)...)
			})
		})
	}
	a.targetAutomation(snap, cert, key, d, managing)
}

// targetAutomation 同时展示设备许可和证书关联，撤销授权不删除云端规则。
func (a *app) targetAutomation(snap *agent.Snapshot, cert openapi.Certificate, key string, d destination, managing bool) {
	r := ruleFor(snap, key)
	ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
		ui.Text("自动部署").Style(bold)
		if key == "" {
			ui.Text("本机授权对该位置的所有规则生效。").Style(muted)
		}
		ui.Row().Style(row).Children(func() {
			text, color := "本机未授权", faint
			if d.ready {
				text, color = "本机已授权", positive
			} else if d.granted {
				text, color = "授权需复核", amber
			}
			dot(color)
			ui.Text(text).Style(muted, s.TextColor(color), stretch)
			if d.granted {
				ui.Button("撤销授权").Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() {
					a.ask("撤销授权", "此位置将停止接收全部云端任务。已安装证书和云端规则均保留。", agent.Request{Action: "deny", Target: d.target}, d.permissionFields(snap)...)
				})
			}
			if !d.ready && d.reason == "" {
				button := ui.Button[string]
				if managing {
					button = ui.PrimaryButton[string]
				}
				button("本机授权").Style(control).Disabled(a.busy).OnClick(func() {
					scope := "允许云端对该绑定执行匹配主机名的手动和自动部署。"
					if d.id == "store" {
						scope = "允许云端向该证书库导入此账号下的证书和私钥，不限于当前证书。"
					}
					a.ask("确认授权", scope+"已有的云端规则可能恢复执行。", agent.Request{Action: "allow", Target: d.target, Hash: d.site.Hash}, d.permissionFields(snap)...)
				})
			}
		})
		switch {
		case !snap.RulesLoaded || !snap.Online:
			ui.Text("云端规则尚未同步。请检查任务通道并刷新。").Style(muted, s.Width(s.Fill))
		case key == "":
			ui.Text("选择证书后可管理此目标的云端规则。").Style(muted)
		case d.index >= 0:
			t := r.Targets[d.index]
			state := targetAssessment(d, t.Enabled, snap)
			owner := otherOwner(snap, key, d.id)
			switch {
			case snap.DeviceDisabled:
				ui.Text("云端已停用本设备，请在网页端「客户端设置」启用。").Style(muted, s.TextColor(amber), s.Width(s.Fill))
			case owner != "":
				ui.Text(ownershipIssue(d.id, owner).hint).Style(muted, s.TextColor(amber), s.Width(s.Fill), s.BreakAll(true))
			case !t.Enabled:
				ui.Text("此目标已停用，不接收云端部署。").Style(muted)
			case cert.Key == "":
				ui.Text("证书当前不可用，可移除关联。").Style(muted)
			case !r.Auto:
				ui.Text("此证书的自动部署已暂停。").Style(muted)
			case !d.ready && d.reason == "":
				ui.Text(state.hint).Style(muted, s.TextColor(amber), s.Width(s.Fill))
			case d.ready && d.reason == "":
				ui.Text("已关联，签发或续签时自动部署。").Style(muted)
			}
			remove := !managing || len(r.Targets) > 1
			toggle := t.Enabled || (cert.Key != "" && d.ready && d.reason == "" && (!r.Auto || owner == ""))
			if !remove && !toggle {
				return
			}
			ui.Row().Style(row).Children(func() {
				if toggle {
					title := "启用目标"
					if t.Enabled {
						title = "停用目标"
					}
					ui.Button(title).Style(control).Disabled(a.busy).OnClick(func() {
						next := ruleFor(snap, key)
						next.Targets[d.index].Enabled = !t.Enabled
						request := agent.Request{Action: "save", Rule: next}
						if t.Enabled {
							request.Previous = &r
						}
						a.ask(title, "仅变更此目标，其他目标和整张证书的自动部署开关保持不变。", request, d.confirmationFields(cmp.Or(cert.Domain, key), "")...)
					})
				}
				if remove {
					title := "移除目标"
					if len(r.Targets) == 1 {
						title = "解除关联"
					}
					ui.Button(title).Style(flat, s.TextColor(danger)).Disabled(a.busy).OnClick(func() { a.removeDestination(snap, cert, r, d) })
				}
			})
		case cert.Key != "" && d.reason == "" && d.ready:
			if owner := otherOwner(snap, key, d.id); owner != "" && r.Auto {
				ui.Text(ownershipIssue(d.id, owner).hint).Style(muted, s.TextColor(amber), s.Width(s.Fill), s.BreakAll(true))
				return
			}
			ui.Row().Style(row).Children(func() {
				ui.Text("关联后由云端规则控制续签部署。").Style(muted, stretch)
				ui.PrimaryButton("关联规则").Style(control).Disabled(a.busy).OnClick(func() {
					next := ruleFor(snap, key)
					next.Targets = append(next.Targets, d.target)
					note := "签发或续签后将自动部署。"
					if !next.Auto {
						note = "现有规则为暂停状态，关联后仍保持暂停。"
					}
					a.ask("关联规则", note+"本次不立即部署。", agent.Request{Action: "save", Rule: next},
						d.confirmationFields(cert.Domain, "")...)
				})
			})
		case d.reason == "" && cert.Key != "":
			text := "先授予本机权限，再关联云端规则。"
			if d.granted {
				text = "绑定证书已变化，请核对当前指纹后重新授权。"
			}
			ui.Text(text).Style(muted)
		}
	})
}
