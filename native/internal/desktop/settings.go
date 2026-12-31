package desktop

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
)

// adminButton 始终通过明确点击请求系统授权，普通查看和登录启动都不自动提权。
func (a *app) adminButton() {
	ui.PrimaryButton("以管理员身份重启").Style(control).Disabled(a.busy).OnClick(func() {
		if a.restart != nil {
			a.restart()
		}
	})
}

// settingSection 用标题和分隔线组织设置，不在每个选项周围重复绘制卡片。
func settingSection(icon *ui.SVG, title string, body func()) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(13), s.PaddingBottom(20), ruleLine).Children(func() {
		ui.Row().Style(row, s.Gap(8)).Children(func() {
			ui.Icon(icon).Style(s.FontSize(18), s.TextColor(accent))
			ui.Text(title).Style(bold, s.FontSize(16))
		})
		body()
	})
}

// settingRow 保证双行说明不会挤压右侧操作。
func settingRow(title, hint string, action func()) {
	ui.Row().Style(row, s.Gap(18)).Children(func() {
		ui.Column().Style(stretch, s.Gap(5)).Children(func() {
			ui.Text(title).Style(s.FontSize(14), s.FontWeight(s.Medium))
			ui.Text(hint).Style(muted, s.Width(s.Fill), s.LineHeight(1.45))
		})
		if action != nil {
			action()
		}
	})
}

// submitKey 仅在验证成功后覆盖配置。更换密钥需单独确认清除本机许可的影响。
func (a *app) submitKey() {
	key := strings.TrimSpace(a.key.Peek())
	if key == "" || a.busy.Peek() || a.pending.Peek() != nil || a.files.running.Peek() {
		return
	}
	r := agent.Request{Action: "connect", Key: key}
	a.key.Set("")
	if snap := a.state.Peek(); snap.ID != "" {
		count := 0
		for _, rec := range snap.Installed {
			if rec.CertKey != "" {
				count++
			}
		}
		if snap.Directory != "" {
			a.ask("验证并更换", fmt.Sprintf("更换密钥会清除本机的 %d 条目录规则和 %d 条云端安装记录。已安装文件、部署链接和手动导入记录保留。", len(snap.FileRules), count), r)
			return
		}
		a.ask("验证并更换", fmt.Sprintf("使用不同的密钥将清除本机的 %d 项授权和 %d 条云端证书安装记录。已安装证书、手动导入记录、IIS 绑定和云端规则会保留。验证失败时仍使用原配置。", len(snap.Allowed), count), r)
		return
	}
	a.submit(r)
}

// keyForm 不回显已保存密钥。Enter 与按钮使用同样的非空检查和确认流程。
func (a *app) keyForm(configured bool) {
	ui.Column().Style(s.Width(s.Fill), s.Gap(11), s.Padding(17), s.Background(soft), s.Radius(10)).Children(func() {
		ui.Row().Style(row).Children(func() {
			ui.Text("Access Key 密钥").Style(bold, stretch, s.FontSize(14))
			toolButton("打开开放平台", externalIcon, flat, func() { ui.Current().OpenURL("https://anssl.cn/open-platform") })
		})
		ui.Row().Style(row).Children(func() {
			ui.TextInput(a.key).Password(true).Placeholder("粘贴 ANSSL 开放平台密钥").OnSubmit(a.submitKey).Label("Access Key").Style(stretch, field)
			if configured {
				ui.Button("取消").Style(control).Disabled(a.busy).OnClick(func() { a.editing.Set(false); a.key.Set("") })
			}
			label := "验证并保存"
			if a.state.Peek().Temporary {
				label = "验证并连接"
			}
			ui.PrimaryButton(label).Style(control).Disabled(func() bool { return a.busy.Get() || a.files.running.Get() || strings.TrimSpace(a.key.Get()) == "" }).OnClick(a.submitKey)
		})
		ui.Show(a.files.running, func() {
			ui.Text("证书处理完成后即可验证密钥。").Style(caption)
		})
		note := "仅当前 Windows 账号可读取加密保存的密钥。验证后会自动加载云端证书。"
		if configured {
			note = "更换密钥会清除本机授权和云端证书安装记录，保留已安装的证书。"
		}
		if snap := a.state.Peek(); snap.Directory != "" {
			note = "由当前用户的系统密钥服务保护，证书文件保存在专用目录。"
			if snap.Temporary {
				note = "系统密钥服务不可用，凭据与规则仅本次运行有效。"
			}
		}
		ui.Text(note).Style(caption, s.Width(s.Fill))
	})
}

// settings 不能将读不到的服务配置当作首次使用，恢复后再开放凭据编辑。
func (a *app) settings() {
	ui.Show(func() bool { return a.state.Get().StartupRecovery }, a.serviceRecovery, a.connectionSettings)
}

// serviceRecovery 把无损重试与需要确认的备份重置分开，离线时同样可用。
func (a *app) serviceRecovery() {
	ui.ScrollView().Style(fillBody).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(20), s.Padding(8, 12, 12, 0)).Children(func() {
			settingSection(alertIcon, "无法读取开机部署配置", func() {
				ui.Text("后台服务的配置可能已丢失、损坏或暂时无法解密。原文件保持不变，恢复前已暂停接收任务。").Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
				settingRow("重新检测", "检查服务目录和权限，或还原配置文件后重试。", func() {
					ui.PrimaryButton("重新检测配置").Style(control).Disabled(a.busy).OnClick(func() { a.submit(agent.Request{Action: "retryStartup"}) })
				})
			})
			a.diagnosticsRow()
			settingRow("重新配置", "如果无法恢复，可以备份现有配置并关闭服务。已安装的证书和 IIS 绑定会保留。", func() {
				ui.Button("备份并关闭服务").Style(control).Disabled(a.busy).OnClick(func() {
					a.ask("确认备份并关闭", "将现有服务和用户配置的密文备份到 Program Files 下独立的 ANSSLDeployment-…-backup-… 目录，只有管理员和系统可以访问。随后移除本账号的后台服务并清空本机配置。需要重新连接并授权，已安装的证书和 IIS 绑定不变。", agent.Request{Action: "resetStartup"})
				})
			})
		})
	})
}

// channelOnline 当前窗口持有任务通道时还要核对心跳，查看窗口和目录模式沿用各自的连接状态。
func channelOnline(s *agent.Snapshot) bool {
	return s.Online && (s.Runtime.Owner == "" || s.Runtime.Connected)
}

// connectionSettings 独立显示 OpenAPI、部署通道和系统权限，联网失败不能清除已保存的凭据。
func (a *app) connectionSettings() {
	ui.ScrollView().Style(fillBody).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(21), s.Padding(3, 10, 10, 0)).Children(func() {
			a.updateSettings()
			if a.state.Peek().Directory == "" {
				a.diagnosticsRow()
			}
			ui.Show(func() bool { snap := a.state.Get(); return snap.Temporary && snap.ID != "" }, func() {
				ui.Text("系统密钥服务不可用。凭据和本机规则仅保留到退出，已部署的证书文件仍会保留。").Style(muted, s.TextColor(amber), s.Width(s.Fill))
			})
			settingSection(keyIcon, "开放平台", func() {
				ui.Show(func() bool { return a.state.Get().ID != "" }, func() {
					ui.Dynamic(func() {
						snap := a.state.Get()
						text, color := "密钥已保存", positive
						if snap.Temporary {
							text = "密钥已验证"
						}
						if snap.CertError != "" {
							text, color = "证书读取失败", amber
						} else if !a.updated.Get().IsZero() {
							text = "OpenAPI 已连接"
						}
						if snap.Temporary {
							text += " · 仅本次会话"
						}
						ui.Row().Style(row).Children(func() {
							dot(color)
							ui.Text(text).Style(s.TextColor(color), s.FontWeight(s.Medium), stretch)
							ui.Show(func() bool { return !a.editing.Get() }, func() {
								ui.Button("更换密钥").Style(control).Disabled(a.busy).OnClick(func() { a.editing.Set(true) })
							})
						})
						if snap.Directory == "" {
							metadata("设备 ID", snap.ID, true)
						}
					})
					ui.Show(a.editing, func() { a.keyForm(true) })
				}, func() {
					if snap := a.state.Peek(); snap.StartupEnabled && snap.ReadOnly {
						ui.Text("已配置开机自动部署。请以管理员身份重启，查看云端证书和管理部署规则。").Style(muted, s.Width(s.Fill))
						return
					}
					a.keyForm(false)
				})
			})
			ui.Show(func() bool { return a.state.Get().ID != "" }, func() {
				settingSection(syncIcon, "连接与同步", func() {
					if a.state.Peek().Directory != "" {
						settingRow("定时刷新", "按间隔刷新证书列表。开启自动部署的证书独立每 15 分钟检查一次。", a.refreshPicker)
						return
					}
					ui.Dynamic(func() {
						snap := a.state.Get()
						status := snap.Status
						online := channelOnline(snap)
						switch {
						case online && snap.DeviceDisabled:
							status = "云端已停用此设备，请在控制台启用后再接收部署任务。"
						case online && snap.ReadOnly:
							status = "已连接，取得管理员权限后才能执行部署。"
						case online:
							status = "已连接，可以接收云端消息。"
						case snap.Online:
							status = "尚未确认最近通信，请重新连接。"
						}
						settingRow("WebSocket 任务通道", status, func() {
							if !online {
								ui.Button("立即重连").Style(control).Disabled(a.busy).OnClick(func() { a.submit(agent.Request{Action: "reconnect"}) })
							} else {
								ui.Text("在线").Style(muted, s.TextColor(positive))
							}
						})
						if !snap.StartupEnabled && snap.Runtime.Owner != "" {
							settingRow("接单状态", runtimeSummary(snap), nil)
						}
					})
					settingRow("定时刷新", "按间隔更新证书、规则和 IIS 列表，不影响实时任务接收。", a.refreshPicker)
				})
			})
			settingSection(monitorIcon, "本机与启动", func() {
				if snap := a.state.Peek(); snap.Directory != "" {
					metadata("证书目录", snap.Directory, true)
					settingRow("登录时自动启动", "在当前用户的桌面会话中运行，不需要系统服务。", a.loginButton)
					note := "关闭窗口后在托盘继续检查续签。退出程序或注销系统后停止。"
					if !a.tray {
						note = "系统托盘不可用，关闭窗口会退出程序。"
					}
					settingRow("系统托盘", note, nil)
					return
				}
				ui.Dynamic(func() {
					if a.state.Get().ReadOnly {
						settingRow("查看模式", "可以查看证书，管理 IIS 和证书库需要管理员权限。", a.adminButton)
					} else {
						settingRow("管理员模式", "可管理 IIS 的 HTTPS 绑定和计算机证书库。", func() { ui.Icon(checkIcon).Style(s.TextColor(positive), s.FontSize(19)) })
					}
				})
				ui.Dynamic(func() {
					snap := a.state.Get()
					a.startupRow(snap)
					if !snap.ReadOnly {
						a.windowRow(snap.Window)
					}
					a.recoveryRows(snap)
					login := "登录后以普通权限打开桌面程序，部署需要管理员权限。"
					tray := "关闭窗口后保留托盘图标。退出程序或注销 Windows 后停止接收任务。"
					if !a.tray {
						tray = "系统托盘不可用，关闭窗口会退出程序。"
					}
					if snap.StartupEnabled {
						login = "登录后打开桌面程序，方便查看部署状态。"
						status := "已注册，尚未记录版本"
						if snap.StartupVersion != "" {
							status = "版本 " + snap.StartupVersion
						}
						if snap.ServiceRunning {
							status += " · 运行中"
						} else {
							status += " · 未确认运行"
						}
						settingRow("后台服务", status, func() {
							if !snap.ReadOnly {
								ui.Button("修复服务").Style(control).Disabled(a.busy).OnClick(func() {
									a.ask("确认修复服务", "使用当前桌面版本更新后台副本，恢复开机启动和故障重启设置。保留账号、授权、证书和 IIS 绑定。", agent.Request{Action: "repairStartup"})
								})
							}
						})
						settingRow("任务通道", runtimeSummary(snap), nil)
						tray = "关闭窗口后可从托盘重新打开。退出桌面程序不影响后台服务。"
						if !a.tray {
							tray = "系统托盘不可用，关闭窗口会退出桌面程序。"
						}
						if snap.StartupProblem != "" {
							ui.Text(snap.StartupProblem).Style(muted, s.TextColor(amber), s.Width(s.Fill))
							tray = "服务恢复前，请保持管理员窗口运行。"
						}
					}
					if !snap.StartupEnabled && snap.StartupProblem != "" {
						ui.Text(snap.StartupProblem).Style(muted, s.TextColor(amber), s.Width(s.Fill))
					}
					settingRow("登录 Windows 时自动启动", login, a.loginButton)
					settingRow("系统托盘", tray, nil)
				})
			})
		})
	})
}

// startupRow 将系统启动与用户登录分开。确认完成前，开关始终显示已生效的设置。
func (a *app) startupRow(snap *agent.Snapshot) {
	enabled := snap.StartupEnabled
	hint := "开机后由 Windows 服务接收已授权的部署任务，无需登录。"
	label := "启用开机自动部署"
	if enabled {
		label = "停用开机自动部署"
	}
	if snap.ReadOnly {
		hint += " 更改此项需要管理员权限。"
	} else if !enabled && snap.ID == "" {
		hint += " 请先验证 Access Key。"
	}
	settingRow("开机自动部署", hint, func() {
		chosen := ui.NewSignal(enabled)
		ui.Switch(chosen, "").Label(label).Tooltip(label).Disabled(func() bool {
			return a.busy.Get() || snap.ReadOnly || !enabled && snap.ID == ""
		})
		ui.Watch(chosen.Get, func(next, _ bool) {
			if next == enabled {
				return
			}
			chosen.Set(enabled)
			if next {
				a.ask("开启自动部署服务", "将安装随 Windows 启动的 ANSSL 服务，以本地系统身份运行。Access Key 和授权配置将加密保存到仅系统和管理员可访问的目录。服务只执行已获本机授权的任务，退出桌面程序或注销后仍可部署。", agent.Request{Action: "enableStartup"})
			} else {
				a.ask("关闭自动部署服务", "将移除本账号的 Windows 服务，把最新配置保存回当前用户。已安装的证书和授权保留，退出桌面程序后停止自动部署。", agent.Request{Action: "disableStartup"})
			}
		})
	})
}

// loginButton 使用真实开关，系统写入失败时恢复到上一次已确认状态。
func (a *app) loginButton() {
	chosen := ui.NewSignal(a.login.Peek())
	name := func() string {
		if a.login.Get() {
			return "关闭登录启动"
		}
		return "开启登录启动"
	}
	ui.Switch(chosen, "").Label(name).Tooltip(name).Disabled(a.busy)
	ui.Watch(chosen.Get, func(enabled, prev bool) {
		if enabled == a.login.Peek() {
			return
		}
		if a.setLogin == nil || a.setLogin(enabled) != nil {
			a.message.Set("无法更新登录启动项，请检查系统权限和程序路径。")
			chosen.Set(a.login.Peek())
			return
		}
		a.login.Set(enabled)
		a.message.Set("")
	})
}

// intervalName 零值与旧版配置等价，不在升级后静默增加定时请求。
func intervalName(minutes int) string {
	if minutes == 0 {
		return "仅按需刷新"
	}
	return fmt.Sprintf("每 %d 分钟", minutes)
}

// refreshPicker 把选择写入加密配置。重新挂载或写入失败回退时都不触发额外保存。
func (a *app) refreshPicker() {
	ui.Dynamic(func() {
		saved := a.state.Get().RefreshMinutes
		value := ui.NewSignal(intervalName(saved))
		options := []string{}
		intervals := []int{0, 5, 15, 30, 60}
		for _, m := range intervals {
			options = append(options, intervalName(m))
		}
		ui.Select(value, options).Label("刷新间隔").Style(field, s.Width(135)).Disabled(a.busy)
		ui.Watch(value.Get, func(v, prev string) {
			if prev == "" || v == intervalName(saved) || a.busy.Peek() {
				return
			}
			for _, m := range intervals {
				if v == intervalName(m) {
					a.submit(agent.Request{Action: "preferences", RefreshMinutes: m})
					return
				}
			}
		})
	})
}

// recoveryRows 只读复查和结束保护分开操作，避免把已人工处理误报为换证成功。
func (a *app) recoveryRows(snap *agent.Snapshot) {
	if snap.ReadOnly {
		return
	}
	if snap.ProtectionError != "" {
		settingRow("证书保护待检查", snap.ProtectionError, nil)
	}
	for _, p := range snap.Pending {
		title := p.Site
		if title == "" {
			title = p.Ref
		}
		hint := p.Problem
		if !p.NextCheck.IsZero() {
			hint += "。下次复查 " + p.NextCheck.Local().Format("01-02 15:04")
		}
		settingRow("待核验 · "+title, hint, func() {
			ui.Button("立即复查").Style(control).Disabled(a.busy).OnClick(func() {
				a.submit(agent.Request{Action: "reviewDeployment", OperationID: p.ID})
			})
			ui.Button("已人工处理").Style(control).Disabled(a.busy).OnClick(func() {
				a.ask("确认结束保护", "仅在已核对站点和证书、无需恢复后使用。将结束本次保护并撤销原账号下该目标的自动授权。不会删除证书或更改绑定。", agent.Request{Action: "closeDeployment", OperationID: p.ID, Hash: p.Next}, dialogField{"部署目标", title}, dialogField{"原证书", p.Previous}, dialogField{"目标证书", p.Next})
			})
		})
	}
}

// runtimeSummary 将服务运行、通道在线、云端禁用和待处理数量分开显示。
func runtimeSummary(s *agent.Snapshot) string {
	info := s.Runtime
	if info.Owner == "" {
		return "接单方和通信状态未知，等待下一次状态更新。"
	}
	state := "未连接"
	if info.Connected {
		state = "已连接"
	}
	if info.DeviceDisabled || !info.DeviceKnown && s.DeviceDisabled {
		state += "，云端已停用设备"
	} else if !info.DeviceKnown {
		state += "，云端设备开关未知"
	}
	contact := "尚无成功通信"
	if !info.LastContact.IsZero() {
		contact = "最近通信 " + info.LastContact.Local().Format("01-02 15:04:05")
	}
	summary := fmt.Sprintf("%s · %s · %s · %d 项待核验", info.Owner, state, contact, info.Pending)
	if !info.Started.IsZero() {
		summary += " · 接管于 " + info.Started.Local().Format("01-02 15:04")
	}
	if info.LastResult != "" {
		summary += " · 最近结果 " + string(info.LastResult)
	}
	if !info.NextCheck.IsZero() {
		summary += " · 下次核验 " + info.NextCheck.Local().Format("15:04")
	}
	return summary
}
