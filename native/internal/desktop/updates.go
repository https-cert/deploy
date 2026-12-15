package desktop

import (
	"errors"
	"io/fs"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/plugins/updater"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// updateInfo 只展示插件已经取得的状态，打开设置不额外发网络请求。
type updateInfo struct {
	hint      string    // hint 说明当前安装方式下如何更新。
	enabled   bool      // enabled 由打包参数和实际安装目录是否可写共同决定。
	auto      bool      // auto 表示用户是否允许每天检查一次。
	last      time.Time // last 是上一次检查时间。
	available string    // available 不包含已跳过的版本。
}

// updateLocationHint Windows 和 Linux 按更新归档中的固定文件名替换，改名运行不能更新当前进程对应的文件。
func updateLocationHint(platform, exe string) string {
	switch platform {
	case "windows":
		if !strings.EqualFold(filepath.Base(exe), "ANSSL.exe") {
			return "请将程序放入独立目录并命名为 ANSSL.exe 后重启，即可检查更新"
		}
	case "linux":
		if filepath.Base(exe) != "anssl-native" {
			return "请恢复程序名 anssl-native 后重启，即可检查更新"
		}
	}
	return ""
}

// updateInstallHint 运行目录不可写时给出对应平台的更新入口，避免点击后才发现无法安装。
func updateInstallHint(platform string, dev bool) string {
	if dev {
		return "开发构建不检查更新，正式版可在这里检查新版本"
	}
	switch platform {
	case "darwin":
		return "请将 ANSSL.app 移至可写入的应用程序目录后重新打开"
	case "linux":
		return "请通过系统包管理器更新，或在可写入的独立目录使用解压版"
	default:
		return "请使用安装程序更新，或将便携版解压至可写入的独立目录"
	}
}

// updateErrorDetail 只在原生窗口补充操作建议，不向界面回显下载地址、临时参数或本机路径。
func updateErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	text := strings.ToLower(err.Error())
	switch {
	// MyGo 的未发布错误位于 internal/update，未导出到插件接口。
	case strings.Contains(text, "no release is published"):
		return "桌面版尚未发布公开更新，当前版本可以继续使用。"
	case strings.Contains(text, "signature"):
		return "无法验证更新包签名，请稍后重新检查，或从 ANSSL 官方渠道获取安装包。"
	case errors.Is(err, fs.ErrPermission):
		return "请确认当前用户可以写入应用的安装目录。"
	case strings.Contains(text, ": 403 "), strings.Contains(text, ": 429 "):
		return "GitHub 暂时限制了访问，请稍后再试。"
	case errors.As(err, &netErr), strings.Contains(text, "no response within"):
		return "请检查网络和 GitHub 连接后重试。"
	default:
		return "请稍后重试。如反复失败，请从 ANSSL 官方渠道获取安装包。"
	}
}

// updateControls 在正式应用中对接插件，模拟测试可以替换回调而不触碰用户的更新偏好。
type updateControls struct {
	info      *ui.Signal[updateInfo] // info 更新当前显示的版本与检查偏好。
	check     func()                 // check 打开官方带进度与签名验证的更新窗口。
	automatic func(bool)             // automatic 让插件持久化自动检查设置。
}

// registerUpdater 使用官方原生更新窗口。默认只检查，不主动下载、重启或接收预发布版。
func registerUpdater() {
	mygo.Use(updater.New(updater.Options{Language: "zh-CN", Icon: trayIcon, Interval: 24 * time.Hour, ErrorDetail: updateErrorDetail}))
	if runtime.GOOS == "darwin" {
		mygo.App.SetMenu(mygo.NewMenu([]*mygo.MenuItem{
			{Label: "ANSSL", Submenu: []*mygo.MenuItem{
				{Role: mygo.RoleAbout}, updater.MenuItem(), mygo.Separator(),
				{Role: mygo.RoleServices}, mygo.Separator(),
				{Role: mygo.RoleHide}, {Role: mygo.RoleHideOthers}, {Role: mygo.RoleUnhide}, mygo.Separator(), {Role: mygo.RoleQuit},
			}},
			{Role: mygo.RoleEditMenu}, {Role: mygo.RoleWindowMenu},
		}))
	}
}

// attachUpdater 在插件启动后订阅更新，不依赖部署账号、IIS、WebSocket 或管理员权限。
func attachUpdater() *updateControls {
	if !mygo.Updater.Enabled() {
		return &updateControls{info: ui.NewSignal(updateInfo{hint: updateInstallHint(runtime.GOOS, mygo.IsDev())})}
	}
	u := &updateControls{info: ui.NewSignal(updateInfo{}), check: updater.CheckForUpdates, automatic: updater.SetAutomaticChecks}
	syncState := func() {
		u.info.Set(updateInfo{enabled: true, auto: updater.AutomaticChecks(), last: updater.LastCheck(), available: updater.AvailableVersion()})
	}
	syncState()
	unsubscribe := updater.OnChange(syncState)
	mygo.App.OnQuit(unsubscribe)
	return u
}

// checkUpdates 从设置及托盘共用一个检查窗口，安装完成后由用户决定何时重启。
func (a *app) checkUpdates() {
	if a.updates != nil && a.updates.check != nil {
		a.updates.check()
	}
}

// updateSettings 仅在小块版本信息上使用玻璃材质，证书、指纹和参数表单保留不透明底色。
func (a *app) updateSettings() {
	u := a.updates
	if u == nil {
		return
	}
	ui.Row().Style(row, s.Padding(14, 17), s.Gap(14), s.Radius(12)).Material(glass.Glass{Tint: tint}).Children(func() {
		if brandError == nil {
			ui.Image(brandLogo).Style(s.Width(42), s.Height(42), s.NoShrink(true))
		}
		ui.Column().Style(stretch, s.Gap(5)).Children(func() {
			ui.Text("ANSSL  ·  v" + version).Style(bold)
			ui.Text(func() string {
				info := u.info.Get()
				switch {
				case info.hint != "":
					return info.hint
				case !info.enabled:
					return "当前构建或安装位置不支持应用内更新"
				case info.available != "":
					return "发现新版本  v" + info.available
				case !info.last.IsZero():
					return "最近检查  " + info.last.Local().Format("2006-01-02 15:04")
				default:
					return "安装更新前会验证签名"
				}
			}).Style(muted, single).TooltipTruncated()
		})
		ui.Show(func() bool { return u.info.Get().enabled }, func() {
			on := ui.NewSignal(u.info.Peek().auto)
			ui.Watch(func() bool { return u.info.Get().auto }, func(v, _ bool) { on.Set(v) })
			ui.Switch(on, "每天检查").Label("每天检查更新")
			ui.Watch(on.Get, func(v, _ bool) {
				if v != u.info.Peek().auto && u.automatic != nil {
					u.automatic(v)
				}
			})
			ui.Button("检查更新").Style(control).Disabled(a.busy).OnClick(a.checkUpdates)
		})
	})
}
