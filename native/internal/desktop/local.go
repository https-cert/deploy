package desktop

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/platform"
)

// openConsole 启动固定的系统管理器，缺少组件时在当前页面解释原因。
func (a *app) openConsole(iis bool) {
	if err := platform.OpenConsole(iis); err != nil {
		a.message.Set(err.Error())
	}
}

// localCertificates 不依赖云端登录。用户可直接按指纹查找不同续签版本或跳转至系统工具。
func (a *app) localCertificates() {
	files := a.state.Peek().Directory != ""
	filter, usageLabel, searchHint, emptyHint := localInIIS, "IIS 使用情况", "搜索域名、指纹、颁发机构或站点", "这里显示计算机个人证书库和 WebHosting 中的证书。"
	if files {
		filter, usageLabel, searchHint, emptyHint = "正在引用", "部署链接", "搜索域名、指纹或颁发机构", "这里显示 ANSSL 管理的用户证书目录。可手动导入或从云端部署。"
	}
	index := ui.NewMemoFunc(func() []localRow {
		rows := localIndex(a.state.Get())
		// 仅置顶命中证书库及指纹的副本，不将定位信息写进用户的搜索框。
		if key := a.justImported.Get(); key != "" {
			for i, r := range rows {
				if identityKey(r.cert.ID) == key {
					copy(rows[1:i+1], rows[:i])
					rows[0] = r
					break
				}
			}
		}
		return rows
	}, nil)
	results := ui.NewMemoFunc(func() []localRow {
		return localResults(index.Get(), a.localQuery.Get(), a.localFilter.Get(), time.Now())
	}, nil)
	filters := []string{allLocal, localRecorded, localManual, filter, expiring, localExpired}
	if !files && !a.state.Peek().ReadOnly {
		filters = append(filters, localAdopted, localRetained, localReplaced, localUnused)
	}
	ui.Row().Style(row).Children(func() {
		searchField(a.localQuery, "搜索本机证书", searchHint)
		ui.Select(a.localFilter, filters).Label("本机筛选").Style(field, s.Width(146))
		ui.Show(func() bool { return a.state.Get().ReadOnly }, a.adminButton, func() {
			if !files {
				ui.Button("批量管理").Style(control).Disabled(func() bool { return a.busy.Get() || len(results.Get()) == 0 }).OnClick(func() {
					a.batch.Set(&batchSelection{rows: results.Peek()})
				})
			}
			ui.PrimaryButton("导入证书").Style(control).Disabled(func() bool { return a.busy.Get() || a.imports.running.Get() }).OnClick(func() { a.openImporter(false) })
		})
	})
	ui.Dynamic(func() {
		if local := a.state.Get().Local; local != nil && local.Problem != "" {
			ui.Text(local.Problem).Style(muted, s.TextColor(amber), s.Width(s.Fill))
		}
	})
	ui.Show(func() bool { return len(results.Get()) > 0 }, func() {
		ui.Column().Style(fillBody, frame).Children(func() {
			ui.Row().Style(tableRow, s.Background(soft), s.Height(39), s.Radius(9, 9, 0, 0), caption).Children(func() {
				ui.Text("证书与颁发机构").Style(stretch)
				ui.Text("证书库").Style(s.Width(96))
				ui.Text("到期日期").Style(s.Width(104))
				ui.Text(usageLabel).Style(s.Width(94))
				ui.Text("操作").Style(s.Width(54), s.TextAlign(s.Center))
			})
			list := ui.List(results, func(item localRow) string { return identityKey(item.cert.ID) }, func(item localRow, _ ui.ListRow) { a.localCertificateRow(item) }).RowHeight(64).Label("本机证书清单").Style(fillBody)
			ui.Watch(func() [2]string { return [2]string{a.localQuery.Get(), a.localFilter.Get()} }, func(_, _ [2]string) { list.ScrollTo(0, s.Start) })
			// 补充私钥不会改变指纹。仅在用户导入成功时回到首行，后台刷新保留滚动位置。
			ui.Watch(a.importCount.Get, func(_, _ uint64) { list.ScrollTo(0, s.Start) })
		})
	}, func() {
		ui.Dynamic(func() {
			snap := a.state.Get()
			switch {
			case snap.Local == nil && a.busy.Get():
				empty(syncIcon, "正在读取本机证书", "", nil)
			case snap.Local == nil || snap.Local.Problem != "" && len(snap.Local.Items) == 0:
				empty(alertIcon, "尚未读取到本机证书", "可在未连接 ANSSL 时独立刷新本机清单。", func() { ui.Button("读取证书").Style(control).OnClick(a.refresh) })
			case len(snap.Local.Items) == 0:
				title := "本机证书库为空"
				if files {
					title = "本机证书目录为空"
				}
				empty(monitorIcon, title, emptyHint, nil)
			default:
				empty(certIcon, "没有匹配的本机证书", "请核对搜索条件或刷新清单。", func() {
					ui.Button("清除筛选").Style(control).OnClick(func() { a.localQuery.Set(""); a.localFilter.Set(allLocal) })
				})
			}
		})
	})
	ui.Row().Style(row).Children(func() {
		if files {
			ui.Text(func() string {
				return fmt.Sprintf("显示 %d / %d 张  ·  当前用户的 ANSSL 证书目录", len(results.Get()), len(index.Get()))
			}).Style(caption, stretch, single)
			toolButton("打开证书目录", externalIcon, control, func() { a.openFolder(a.state.Peek().Directory) })
			return
		}
		ui.Text(func() string {
			return fmt.Sprintf("显示 %d / %d 张  ·  %s", len(results.Get()), len(index.Get()), iisState(a.state.Get()))
		}).Style(caption, stretch, single).TooltipTruncated()
		ui.Show(func() bool { return !a.state.Get().ReadOnly }, func() {
			ui.Button("证书申请").Style(control).Tooltip("生成 CSR、重新导出或安装签发结果").Disabled(func() bool { return a.busy.Get() || a.imports.running.Get() }).OnClick(func() {
				a.imports.clear()
				a.csrOpen.Set(true)
			})
		})
		toolButton("系统证书库", externalIcon, control, func() { a.openConsole(false) }).Tooltip("打开 Windows 本地计算机证书管理器")
		ui.Dynamic(func() {
			snap := a.state.Get()
			available := snap.Local != nil && snap.Local.Manager
			tip := "打开本机 IIS 管理器"
			if !available {
				tip = "未检测到 IIS 管理控制台"
			}
			toolButton("IIS 管理器", externalIcon, control, func() { a.openConsole(true) }).Disabled(!available).Tooltip(tip)
		})
	})
}

// localCertificateRow 按真实指纹展示 IIS 引用与来源，到期状态和云端关联互相独立。
func (a *app) localCertificateRow(item localRow) {
	c := item.cert
	open := func() { a.files.clear(); a.localDetail.Set(&item) }
	ui.Row().Style(tableRow, s.Height(64), s.Hover(s.Background(soft))).Children(func() {
		ui.Button("").Label("查看本机证书 "+c.Name).Tooltip(c.Name+"\n"+c.ID.Hash).Style(flat, stretch, s.Padding(0), s.Height(54), s.Justify(s.Start), s.TextColor(ink), s.Gap(10)).OnClick(open).Children(func() {
			ui.Icon(certIcon).Style(s.Width(18), s.Height(18), s.NoShrink(true), s.TextColor(accent))
			ui.Column().Style(stretch, s.Gap(4)).Children(func() {
				ui.Row().Style(row, s.Gap(8)).Children(func() {
					ui.Text(c.Name).Style(single, stretch, s.FontWeight(s.Semibold)).TruncateMiddle()
					ui.Show(func() bool { return a.justImported.Get() == identityKey(c.ID) }, func() {
						ui.Text("刚导入").Style(s.Background(tint), s.TextColor(positive), s.Padding(2, 7), s.Radius(5), s.FontSize(12), s.NoShrink(true))
					})
				})
				sub := c.Issuer
				if item.receipt.CertKey != "" {
					sub += "  ·  本程序部署"
				} else if item.receipt.Adopted {
					sub += "  ·  第三方纳管"
				} else if item.receipt.Manual() {
					sub += "  ·  手动导入"
				}
				ui.Text(sub).Style(caption, single)
			})
		})
		store := c.ID.Store
		if store == "My" {
			store = "个人"
		}
		ui.Text(store).Style(muted, s.Width(96), single).TooltipTruncated()
		color := ink
		date := c.NotAfter.Format(time.DateOnly)
		if time.Now().After(c.NotAfter) {
			color = danger
		} else if withinMonth(c.NotAfter, time.Now()) {
			color = amber
		}
		ui.Text(date).Style(s.FontSize(13), s.Width(104), s.TextColor(color))
		color = faint
		if len(item.sites) > 0 || c.Active {
			color = positive
		}
		ui.Text(item.usage).Style(s.FontSize(13), s.TextColor(color), s.Width(94), single).Tooltip(strings.Join(item.sites, "\n"))
		ui.Button("详情").Style(flat, s.Width(54)).OnClick(open)
	})
}

// localCertificateDetails 提供只读核对及公有证书导出。其他应用的使用情况无法从 IIS 绑定推断。
func (a *app) localCertificateDetails(item *localRow, panel ui.Element) {
	c := item.cert
	dismiss := func() { a.files.clear(); a.localDetail.Set(nil) }
	snap := a.state.Peek()
	rule := ruleFor(snap, item.receipt.CertKey)
	blocked := agent.RemovalProblem(snap, c)
	dialogFrame(panel, "本机证书详情", "关闭本机详情", certIcon, false, dismiss, func() {
		key := "未检测到私钥关联"
		if c.HasKey {
			key = "已关联私钥"
		}
		source := "无本程序部署记录，来源未核实"
		if item.receipt.CertKey != "" {
			source = "本程序部署 · " + item.receipt.At.Local().Format(time.DateTime)
		} else if item.receipt.Adopted {
			source = "第三方纳管 · " + item.receipt.At.Local().Format(time.DateTime)
		} else if item.receipt.Manual() {
			source = "手动导入 · " + item.receipt.At.Local().Format(time.DateTime)
		}
		fieldGroup(dialogField{"证书名称", c.Name}, dialogField{"证书位置", fileLocation(snap, c)}, dialogField{"安装记录", source}, dialogField{"私钥状态", key})
		ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
			metadata("证书指纹", c.ID.Hash, true)
			metadata("颁发机构", c.Issuer, false)
			metadata("公钥算法", c.Algorithm, false)
			metadata("有效期", c.NotBefore.Format(time.DateOnly)+" 至 "+c.NotAfter.Format(time.DateOnly), false)
			if item.receipt.CertKey != "" {
				metadata("云端证书 ID", item.receipt.CertKey, true)
				label := "云端规则"
				if snap.Directory != "" {
					label = "本机规则"
				}
				metadata(label, reviewRule(snap, rule).label, false)
			}
		})
		if snap.Directory != "" {
			fieldGroup(dialogField{"部署链接", item.usage}, dialogField{"覆盖名称", cmp.Or(strings.Join(c.Names, "、"), c.Name)})
			if blocked != "" {
				ui.Text(blocked).Style(muted, s.TextColor(amber), s.Width(s.Fill))
			}
			a.files.fileResult()
			return
		}
		usage := strings.Join(item.sites, "\n")
		if usage == "" {
			usage = iisState(snap)
			if item.usage == "无直接绑定" && len(snap.Sites) > 0 {
				usage = item.usage + " · " + usage
			}
		}
		fieldGroup(dialogField{"IIS 绑定", usage}, dialogField{"覆盖名称", cmp.Or(strings.Join(c.Names, "、"), c.Name)})
		if item.replaced {
			ui.Text("部署记录和当前绑定均显示该版本已被替换。").Style(muted)
		}
		if item.unused {
			ui.Text("本次未发现 IIS、HTTP.sys、FTP 引用或版本保护。").Style(muted)
		}
		if !snap.ReadOnly && c.Website {
			a.retentionRow(snap, c, dismiss)
			if c.HasKey {
				a.installedTargets(snap, c, dismiss)
			}
		}
		if blocked != "" {
			ui.Text(blocked).Style(muted, s.TextColor(amber), s.Width(s.Fill))
		} else {
			ui.Text("其他应用也可能使用此证书。解除云端关联会保留本机副本。").Style(muted, s.Width(s.Fill))
		}
		a.files.fileResult()
	}, func() {
		if !snap.ReadOnly {
			ui.Button("删除本机证书").Style(flat, s.TextColor(danger)).Tooltip(blocked).Disabled(func() bool { return a.busy.Get() || a.files.running.Get() || blocked != "" }).OnClick(func() {
				if blocked == "" {
					dismiss()
					a.removing.Set(item)
				}
			})
			ui.Box().Style(s.Grow(1))
		}
		ui.Button("关闭").Style(control).OnClick(dismiss)
		// 只在确有本机安装记录且云端已同步时提供跳转，不能通过相同域名推测所属关系。
		if snap.Directory != "" {
			ui.Button("打开目录").Style(control).OnClick(func() { a.openFolder(fileLocation(snap, c)) })
		} else if item.receipt.CertKey != "" && canEdit(snap) && associated(rule) {
			ui.Button("管理云端规则").Style(control).Disabled(func() bool { return a.files.running.Get() || a.busy.Get() }).OnClick(func() {
				dismiss()
				latest := a.state.Peek()
				current := ruleFor(latest, item.receipt.CertKey)
				if !canEdit(latest) || !associated(current) {
					a.message.Set("云端规则已变化，请刷新后核对。")
					return
				}
				a.manageRule(current, reviewRule(latest, current).ref)
			})
		}
		ui.PrimaryButton("导出公开证书").Style(control).Disabled(a.files.running).OnClick(func() { a.files.start(convert.Job{Mode: convert.ToPEM, PublicDER: c.DER}) })
	})
}

// installedShortcut 优先按当前 IIS 实际指纹定位，证书库则按本机成功记录核对。没有证据时仅提供浏览入口。
func (a *app) installedShortcut(snap *agent.Snapshot, key string, d destination) {
	if snap.Local == nil || d.missing {
		return
	}
	id := deploy.Identity{Store: d.site.Store, Hash: cmp.Or(d.site.BoundHash, d.site.Hash)}
	if d.id == "store" {
		for _, r := range snap.Installed {
			if r.CertKey == key && strings.EqualFold(r.ID.Store, "My") {
				id = r.ID
				break
			}
		}
	}
	// 历史部署记录可能指向已被管理员删除的副本，此时不带已失效的指纹筛选。
	hash := ""
	if id.Hash != "" && slices.ContainsFunc(snap.Local.Items, func(c deploy.LocalCertificate) bool { return c.ID.Equal(id) }) {
		hash = id.Hash
	}
	label := "浏览本机证书"
	if hash != "" {
		label = "查看本机证书"
	}
	ui.Row().Style(row).Children(func() {
		toolButton(label, monitorIcon, flat, func() {
			a.localQuery.Set(hash)
			a.localFilter.Set(allLocal)
			a.navigate(localPage)
		})
		if d.id != "store" && snap.Local.Manager {
			toolButton("打开 IIS", externalIcon, flat, func() { a.openConsole(true) })
		}
	})
}
