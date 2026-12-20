package desktop

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/platform"
	"github.com/https-cert/deploy/native/resources"
)

// 托盘、任务栏、Dock 和更新窗口与程序安装包使用同一个官方图标。
var trayIcon = resources.Icon

// desktop 持有整个进程共享的窗口、托盘和唯一的 WebSocket 执行器。
type desktop struct {
	model    *app           // model 为主窗口的交互状态。
	worker   *agent.Agent   // worker 在关闭窗口后继续接收云端任务。
	window   *mygo.Window   // window 在双击程序及托盘唤醒时复用。
	tray     *mygo.Tray     // tray 创建失败时退回正常关闭窗口行为。
	quitting bool           // quitting 区分关闭窗口和退出程序、系统注销。
	jobs     sync.WaitGroup // jobs 让正常退出等待正在进行的回滚和配置写入。
}

// waitForPrevious 只允许管理员重启交接参数，旧的服务参数不会意外打开新窗口。
func waitForPrevious(args []string, wait func(uint32) error) error {
	if len(args) == 0 {
		return nil
	}
	if len(args) == 1 {
		if raw, ok := strings.CutPrefix(args[0], "--wait-for="); ok {
			pid, err := strconv.ParseUint(raw, 10, 32)
			if err == nil && pid > 0 && pid != uint64(os.Getpid()) {
				return wait(uint32(pid))
			}
		}
	}
	return errors.New("无效的 ANSSL 启动参数")
}

// runDesktop 先处理单实例交接，随后启动进程内执行器。登录启动沿用同一套锁和配置。
func runDesktop() error {
	if err := waitForPrevious(os.Args[1:], platform.WaitForExit); err != nil {
		return err
	}
	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 安装包和便携版都应从原文件名启动，避免升级到旁边的另一个程序。
	exe, _ := os.Executable()
	updateHint := updateLocationHint(runtime.GOOS, exe)
	if updateHint == "" {
		registerUpdater()
	}
	d := &desktop{model: newApp()}
	worker, err := platform.Open(version)
	if err != nil {
		d.model.unavailable = err.Error()
		d.model.state.Set(&agent.Snapshot{Status: "配置不可用"})
	} else {
		d.worker = worker
		defer worker.Close()
		state := worker.Handle(ctx, agent.Request{Action: "status"})
		d.model.state.Set(&state)
		if state.ID != "" {
			d.model.page.Set(certificatesPage)
		}
	}
	mygo.App.OnSecondInstance(func([]string, string) { d.show() })
	mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) { d.quitting = true })
	mygo.App.OnQuitCanceled(func() { d.quitting = false })
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
		cancel()
		if d.tray != nil {
			d.tray.Destroy()
		}
	})
	mygo.App.OnQuit(func() { cancel(); d.jobs.Wait() })
	mygo.App.WhenReady(func() {
		if updateHint == "" {
			d.model.updates = attachUpdater()
		} else {
			d.model.updates = &updateControls{info: ui.NewSignal(updateInfo{hint: updateHint})}
		}
		d.ready(ctx, mygo.App.WasOpenedAtLogin())
	})
	return mygo.App.Run()
}

// show 对托盘唤醒和重复启动使用相同行为，包括恢复任务栏最小化的窗口。
func (d *desktop) show() {
	if d.quitting || d.window == nil || d.window.IsDestroyed() {
		return
	}
	if d.window.IsMinimized() {
		d.window.Restore()
	}
	d.window.Show()
	d.window.Focus()
}

// closeWindow 只在可以从托盘恢复时隐藏窗口，不干扰系统注销或显式退出。
func (d *desktop) closeWindow(e *mygo.CloseEvent) {
	if !d.quitting && d.tray != nil {
		e.PreventDefault()
		d.model.clearDraft()
		d.window.Hide()
	}
}

// startHidden 首次配置、托盘不可用或待确认部署权限时，让用户看得到下一步操作。
func startHidden(atLogin, tray bool, s *agent.Snapshot) bool {
	return atLogin && tray && !s.StartupRecovery && s.StartupProblem == "" && (s.StartupEnabled || s.ID != "" && !(s.ReadOnly && len(s.Allowed) > 0))
}

// ready 使用内嵌图标创建系统托盘。窗口可隐藏，部署任务由应用本身持有。
func (d *desktop) ready(ctx context.Context, atLogin bool) {
	a := d.model
	a.login.Set(mygo.App.OpenAtLogin())
	a.setLogin = mygo.App.SetOpenAtLogin
	a.restart = func() {
		if err := platform.RestartAsAdmin(); err != nil {
			a.message.Set("未获得管理员权限，仍可查看云端证书。")
			return
		}
		mygo.App.Quit()
	}
	if d.worker != nil {
		// 普通登录窗口不另建连接，云端设备仍由系统服务持有。
		if snap := a.state.Peek(); !snap.StartupEnabled || !snap.ReadOnly {
			workerCtx := ctx
			if d.worker.Startup != nil && !snap.ReadOnly {
				// 管理员退出也应让已接收的云端任务在原超时内上报，之后再归还服务通道。
				d.worker.Handoff = ctx.Done()
				workerCtx = context.WithoutCancel(ctx)
			}
			d.jobs.Go(func() { d.worker.Run(workerCtx) })
		}
		items := []*mygo.MenuItem{{Label: "打开 ANSSL", Click: func(*mygo.MenuItem, *mygo.Window) { d.show() }}}
		if a.updates != nil && a.updates.check != nil {
			items = append(items, &mygo.MenuItem{Label: "检查更新…", Click: func(*mygo.MenuItem, *mygo.Window) { a.checkUpdates() }})
		}
		menu := mygo.NewMenu(append(items,
			mygo.Separator(),
			&mygo.MenuItem{Label: "退出 ANSSL", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
		))
		tray, err := mygo.NewTray(mygo.TrayOptions{ID: "cn.anssl.desktop", Icon: trayIcon, ToolTip: "ANSSL · 证书部署", Menu: menu})
		if err == nil {
			d.tray = tray
			a.tray = true
			tray.OnClick(d.show)
		}
	}
	d.window = mygo.NewWindow(mygo.WindowOptions{
		Title: "ANSSL · 证书部署", Width: 1080, Height: 730, MinWidth: 900, MinHeight: 580, StateKey: "anssl-main",
		Hidden: startHidden(atLogin, a.tray, a.state.Peek()),
		Content: ui.View(func() {
			if d.worker != nil {
				d.bind(ctx)
			}
			a.view()
		}),
	})
	// 应用资源决定桌面文件图标，运行时另设窗口图标，避免标题栏或任务栏仍使用框架默认图标。
	if runtime.GOOS == "darwin" {
		_ = mygo.App.Dock.SetIcon(trayIcon)
	} else {
		_ = d.window.SetIcon(trayIcon)
	}
	d.window.OnClose(d.closeWindow)
}

// outcome 分开写操作的结果与后续列表同步，避免刷新失败导致用户重复部署。
type outcome struct {
	imported  string          // imported 成功导入时用于在本机清单定位准确的指纹。
	removed   string          // removed 指向已移除的副本，避免在空搜索结果中停留。
	state     *agent.Snapshot // state 是要发布到界面的快照。
	success   string          // success 是短暂显示的完成提示。
	problem   string          // problem 是需保留以便排查的错误信息。
	connected bool            // connected 表示密钥已验证并写入。
	savedRule string          // savedRule 表示已成功保存的证书，仅更新其对应的管理页。
	refreshed bool            // refreshed 表示本次实际读取过证书列表。
}

// refreshResult 仅在同一凭据下保留上次可读的证书。失败后的缓存只能用于查看。
func refreshResult(next agent.Snapshot, previous *agent.Snapshot) outcome {
	if next.CertError != "" && previous != nil && previous.ID == next.ID {
		next.Certs = previous.Certs
		if next.Directory == "" {
			next.RulesLoaded = false
			next.Rules = nil
		}
	}
	var problems []string
	if next.DeployProblem != "" {
		problems = append(problems, next.DeployProblem)
	}
	if next.CertError != "" {
		problems = append(problems, "证书同步失败，"+next.CertError)
	}
	if next.RuleError != "" {
		problems = append(problems, "规则同步失败，"+next.RuleError)
	}
	if next.SiteError != "" {
		problems = append(problems, "IIS 查询失败，"+next.SiteError)
	}
	if len(problems) == 0 && next.Error != "" {
		problems = append(problems, next.Error)
	}
	return outcome{state: &next, problem: strings.Join(problems, "。"), refreshed: true}
}

// perform 让本机偏好和立即重连无需等待全量网络请求，验证失败不丢失原账号。
func perform(ctx context.Context, handle func(context.Context, agent.Request) agent.Snapshot, r agent.Request, previous *agent.Snapshot) outcome {
	result := handle(ctx, r)
	if r.Action == "retryStartup" || r.Action == "resetStartup" {
		out := outcome{state: &result, problem: result.Error}
		if result.Error == "" {
			out.success = "已重新读取服务配置"
			if r.Action == "resetStartup" {
				out.success = "已备份配置并关闭服务，请重新连接"
			}
		}
		return out
	}
	if r.Action == "enableStartup" || r.Action == "disableStartup" || r.Action == "repairStartup" {
		// 开关只更改本机状态，断网时也能操作，保留已经加载的证书与规则。
		next := *previous
		next.StartupEnabled, next.StartupProblem = result.StartupEnabled, result.StartupProblem
		next.StartupVersion = result.StartupVersion
		out := outcome{state: &next, problem: result.Error}
		if result.Error == "" {
			out.success = "已关闭开机自动部署"
			if r.Action == "repairStartup" {
				out.success = "已修复开机部署服务"
			} else if next.StartupEnabled {
				out.success = "已开启开机自动部署"
			}
		}
		return out
	}
	if r.Action == "import" || r.Action == "remove" {
		// 本机操作成功与否都重新枚举，不依赖云端登录或证书下载服务。
		local := handle(ctx, agent.Request{Action: "local"})
		next := *previous
		next.Local, next.Sites, next.SiteError = local.Local, local.Sites, local.SiteError
		next.Installed, next.Events = local.Installed, local.Events
		out := outcome{state: &next, problem: strings.TrimSpace(result.Error + result.StoreWarning + "  " + local.Error)}
		if result.Error == "" && r.Action == "import" && r.Import != nil {
			out.imported = identityKey(r.Import.Info.ID)
			out.success = "已导入计算机个人证书库"
			if next.Directory != "" {
				out.success = "已导入本机证书目录"
			}
			// 补充私钥后指纹依然相同，需核对回读的私钥关联标志。
			expected := r.Import.Info
			if local.Local == nil || !slices.ContainsFunc(local.Local.Items, func(c deploy.LocalCertificate) bool {
				return c.ID.Equal(expected.ID) && (!expected.HasKey || c.HasKey)
			}) {
				out.success = ""
				out.problem = strings.TrimSpace("系统已完成写入，清单暂未核实证书及私钥状态，请刷新核对，无需重复导入。 " + out.problem)
			}
		}
		if result.Error == "" && r.Action == "remove" && r.Remove != nil {
			out.removed = identityKey(r.Remove.ID)
			out.success = "已移除本机证书，云端关联已保留"
			if next.Directory != "" {
				out.success = "已移除本机证书副本"
			}
		}
		return out
	}
	if r.Action == "publish" || r.Action == "subscribe" || r.Action == "resumeFile" || r.Action == "pauseFile" || r.Action == "forgetFile" || r.Action == "unpublish" {
		// 文件操作已核对所选版本。暂停、解绑和移除链接无需再访问云端。
		local := handle(ctx, agent.Request{Action: "local"})
		next := *previous
		next.Local, next.Installed, next.Events = local.Local, local.Installed, local.Events
		next.FileRules, next.Rules = local.FileRules, local.Rules
		next.LastFileCheck, next.FileProblem = local.LastFileCheck, local.FileProblem
		out := outcome{state: &next, problem: strings.TrimSpace(result.Error + " " + local.Error)}
		if result.Error == "" {
			out.success = map[string]string{"publish": "部署目录已更新", "subscribe": "已部署并开启本机自动更新", "pauseFile": "本机自动部署已暂停", "resumeFile": "本机自动部署已恢复", "forgetFile": "本机关联已解除，文件和链接已保留", "unpublish": "已移除部署链接，证书副本仍保留"}[r.Action]
			if r.Action == "subscribe" || r.Action == "forgetFile" {
				out.savedRule = r.Rule.CertKey
			}
		}
		return out
	}
	if r.Action == "rules" {
		// 规则按设备独立同步，不能覆盖本机数据或把证书列表的刷新时间提前。
		next := *previous
		next.Status, next.Online = result.Status, result.Online
		next.Rules, next.RulesLoaded = result.Rules, result.RulesLoaded
		next.RuleError, next.DeviceDisabled = result.RuleError, result.DeviceDisabled
		return outcome{state: &next, problem: result.Error}
	}
	if r.Action == "local" {
		// 离线刷新只更换本机清单，不清空云端规则或修改同步时间。
		next := *previous
		next.Local, next.Sites, next.SiteError = result.Local, result.Sites, result.SiteError
		next.Installed = result.Installed
		next.Events = result.Events
		if next.Directory != "" {
			next.Rules, next.FileRules = result.Rules, result.FileRules
			next.LastFileCheck, next.FileProblem = result.LastFileCheck, result.FileProblem
		}
		return outcome{state: &next, problem: result.Error}
	}
	if r.Action == "refresh" {
		return refreshResult(result, previous)
	}
	if r.Action == "connect" && result.Error != "" {
		return outcome{state: previous, problem: result.Error}
	}
	note := map[string]string{"allow": "已授权该目标", "deny": "已撤销授权", "connect": "Access Key 验证通过", "deploy": "本机部署已完成", "save": "云端规则已保存", "preferences": "已保存刷新间隔", "reconnect": "已请求重新连接"}[r.Action]
	if result.Temporary && r.Action == "preferences" {
		note = "已调整本次会话的刷新间隔"
	}
	if result.Error != "" {
		note = ""
	}
	if r.Action == "preferences" || r.Action == "reconnect" {
		// 保存失败也发布独立快照，使下拉控件显示实际保存值。
		next := *previous
		if result.Error == "" {
			next.RefreshMinutes = result.RefreshMinutes
			if r.Action == "reconnect" {
				next.Status = result.Status
				next.Online = result.Online
				if !next.Online {
					next.RulesLoaded = false
					next.Rules = nil
				}
			}
		}
		return outcome{state: &next, problem: result.Error, success: note}
	}
	connected := r.Action == "connect"
	if connected {
		previous = nil
	}
	if ctx.Err() != nil {
		result.CertError = "请求超时，请刷新后核对结果"
		out := refreshResult(result, previous)
		out.connected = connected
		out.success = note
		out.problem = strings.TrimSpace(result.Error + "  " + out.problem)
		return out
	}
	out := refreshResult(handle(ctx, agent.Request{Action: "refresh"}), previous)
	out.problem = strings.TrimSpace(result.Error + "  " + out.problem)
	out.success = note
	out.connected = connected
	if result.Error == "" && r.Action == "save" {
		out.savedRule = r.Rule.CertKey
		if len(r.Rule.Targets) == 0 {
			if out.state.RulesLoaded && associated(ruleFor(out.state, r.Rule.CertKey)) {
				out.problem = "云端仍返回此关联，请刷新后核对网页配置。"
				out.success = ""
				out.savedRule = ""
			} else {
				out.success = "已解除关联，本机证书已保留"
			}
		}
	}
	return out
}

// applyOutcome 在主线程一次发布结果，避免新凭据复用旧账号的检索、选择或更新时间。
func (a *app) applyOutcome(out outcome, now time.Time) {
	if out.connected || a.state.Peek().ID != out.state.ID {
		a.clearDraft()
		a.associating.Set(false)
		a.managing.Set(false)
		a.linkedOnly.Set(false)
		a.localQuery.Set("")
		a.justImported.Set("")
		a.localFilter.Set(allLocal)
		a.selected.Set("")
		a.targetRef.Set("")
		a.query.Set("")
		a.ruleQuery.Set("")
		a.siteQuery.Set("")
		a.eventQuery.Set("")
		a.sortOrder.Set(defaultOrder)
		a.filter.Set(allCerts)
		a.eventFilter.Set(allEvents)
		a.updated.Set(time.Time{})
		if out.state.ID != "" {
			a.page.Set(certificatesPage)
		}
	}
	if out.refreshed && out.state.ID != "" && out.state.CertError == "" {
		a.updated.Set(now)
	}
	a.state.Set(out.state)
	if out.imported != "" {
		a.localFilter.Set(allLocal)
		a.localQuery.Set("")
		a.justImported.Set(out.imported)
		a.importCount.Set(a.importCount.Peek() + 1)
		a.navigate(localPage)
	}
	if out.removed != "" && strings.EqualFold(a.justImported.Peek(), out.removed) {
		a.justImported.Set("")
	}
	if _, hash, ok := strings.Cut(out.removed, "/"); ok && strings.EqualFold(a.localQuery.Peek(), hash) {
		a.localQuery.Set("")
	}
	if out.savedRule != "" && a.page.Peek() == targetsPage && a.managing.Peek() && a.selected.Peek() == out.savedRule && out.state.RulesLoaded {
		a.navigate(rulesPage)
	}
	a.message.Set(out.problem)
	a.busy.Set(false)
	a.activity.Set("")
}

// refreshDue 使用上次尝试的时刻节流，网络失败时不在每个状态检查周期重新访问平台。
func refreshDue(snap *agent.Snapshot, last, now time.Time) bool {
	return snap.ID != "" && snap.RefreshMinutes > 0 && now.Sub(last) >= time.Duration(snap.RefreshMinutes)*time.Minute
}

// bind 只在窗口存续期间投递 UI 更新。网络、PowerShell 及部署工作均在工作协程中执行。
func (d *desktop) bind(parent context.Context) {
	a := d.model
	window := ui.Current()
	ctx, cancel := context.WithCancel(parent)
	ui.OnCleanup(cancel)
	d.bindFiles(ctx)
	lastAttempt := time.Now()
	var lastRules time.Time
	a.submit = func(r agent.Request) {
		if a.busy.Peek() || ctx.Err() != nil || a.pending.Peek() != nil || r.Action == "connect" && a.files.running.Peek() {
			return
		}
		previous := a.state.Peek()
		a.busy.Set(true)
		a.activity.Set(map[string]string{
			"local": "正在读取本机证书…", "import": "正在导入证书…", "remove": "正在移除本机证书…",
			"publish": "正在部署证书文件…", "subscribe": "正在部署并启用续签…", "unpublish": "正在移除部署链接…", "pauseFile": "正在暂停…", "resumeFile": "正在恢复…", "forgetFile": "正在解除本机关联…",
			"rules": "正在同步规则…", "refresh": "正在刷新…", "allow": "正在授权…", "deny": "正在撤销…",
			"connect": "正在验证密钥…", "deploy": "正在部署…", "save": "正在保存规则…",
			"preferences": "正在保存…", "reconnect": "正在重连…",
			"enableStartup": "正在开启开机自动部署…", "disableStartup": "正在关闭开机自动部署…",
			"retryStartup": "正在重新检测配置…", "resetStartup": "正在备份并关闭服务…", "repairStartup": "正在修复开机部署服务…",
		}[r.Action])
		a.message.Set("")
		d.jobs.Go(func() {
			work, stop := context.WithTimeout(ctx, 230*time.Second)
			defer stop()
			out := perform(work, d.worker.Handle, r, previous)
			if ctx.Err() != nil {
				return
			}
			window.Post(func() {
				if ctx.Err() != nil {
					return
				}
				now := time.Now()
				if out.refreshed || r.Action == "preferences" {
					lastAttempt = now
				}
				if (out.refreshed || r.Action == "rules") && out.state.RulesLoaded {
					lastRules = now
				}
				a.applyOutcome(out, now)
				if out.success != "" {
					window.AddToast(ui.Toast{ID: "operation", Title: out.success, Timeout: 3 * time.Second})
				}
			})
		})
	}
	if d.tray != nil {
		ui.Effect(func() {
			s := a.state.Get()
			tip := "ANSSL · " + s.Status
			if s.ReadOnly {
				tip += " · 仅查看"
			}
			d.tray.SetToolTip(tip)
		})
	}
	if a.state.Peek().ID != "" {
		a.submit(agent.Request{Action: "refresh"})
	}
	// 从网页切回窗口或重新查看规则时只同步关联。刚保存过的规则无需重复请求。
	active := window.WindowActive()
	ui.Watch(func() bool { return active.Get() && a.page.Get() == rulesPage }, func(visible, _ bool) {
		snap := a.state.Peek()
		if visible && snap.Directory == "" && !a.modalOpen() && snap.Online && snap.ID != "" && snap.CertError == "" && time.Since(lastRules) >= 2*time.Second {
			a.submit(agent.Request{Action: "rules"})
		}
	})
	// 从系统控制台切回后重新读取本机证书，不上传清单。
	ui.Watch(active.Get, func(focused, _ bool) {
		if focused && a.page.Peek() == localPage {
			a.refresh()
		}
	})
	// 在后台查询系统服务，窗口回调只读内存。定时刷新须用户明确开启。
	d.jobs.Go(func() {
		tick := time.NewTicker(3 * time.Second)
		defer tick.Stop()
		serviceCheck := time.NewTicker(15 * time.Second)
		defer serviceCheck.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-serviceCheck.C:
				d.worker.PollStartup()
			case <-tick.C:
				window.Post(func() {
					if ctx.Err() != nil || a.busy.Peek() || a.modalOpen() || a.files.running.Peek() || a.key.Peek() != "" {
						return
					}
					fresh := d.worker.Handle(ctx, agent.Request{Action: "status"})
					old := a.state.Peek()
					if fresh.Online != old.Online || fresh.DeployProblem != old.DeployProblem || !slices.Equal(fresh.Events, old.Events) || refreshDue(old, lastAttempt, time.Now()) {
						a.submit(agent.Request{Action: "refresh"})
					} else if fresh.StartupProblem != old.StartupProblem || fresh.StartupVersion != old.StartupVersion || fresh.Status != old.Status || fresh.FileProblem != old.FileProblem || !fresh.LastFileCheck.Equal(old.LastFileCheck) {
						next := *old
						next.StartupProblem, next.StartupVersion = fresh.StartupProblem, fresh.StartupVersion
						next.Status = fresh.Status
						next.FileProblem, next.LastFileCheck = fresh.FileProblem, fresh.LastFileCheck
						a.state.Set(&next)
					}
				})
			}
		}
	})
}
