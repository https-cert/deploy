// Package desktop 管理跨平台桌面窗口、原生界面和异步任务。
package desktop

import (
	"cmp"
	"context"
	"os"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/management"
	"github.com/https-cert/deploy/native/internal/openapi"
	"github.com/https-cert/deploy/native/internal/platform"
)

// 正式版本来自 mygo.json 及打包参数，直接运行 Go 和界面测试沿用首发版。
var version = "0.1.0"

const (
	certificatesPage = "云端证书"
	targetsPage      = "部署目标"
	rulesPage        = "自动部署"
	eventsPage       = "部署记录"
	localPage        = "本机证书"
	auditPage        = "站点巡检"
	convertPage      = "证书转换"
	settingsPage     = "连接设置"
)

// confirmation 固定弹窗打开时的目标、指纹和规则版本，变更需重新确认。
type confirmation struct {
	title   string        // title 明确说明即将执行的操作。
	text    string        // text 说明范围以及其他目标是否受影响。
	fields  []dialogField // fields 仅包含弹窗打开时需要核对的公开信息。
	request agent.Request // request 只在确认后交给执行器。
}

// app 保存窗口交互状态。切换栏目不会丢失筛选条件和正在检查的目标。
type app struct {
	csrOpen       *ui.Signal[bool]                     // csrOpen 标记管理员申请及签发结果选择窗口。
	windowDraft   *ui.Signal[*agent.MaintenanceWindow] // windowDraft 持有打开时的时段设置，后台刷新不能丢掉编辑。
	batch         *ui.Signal[*batchSelection]          // batch 固定本次管理的筛选结果和逐项操作结论。
	report        *ui.Signal[*agent.DiagnosticReport]  // report 固定用户实际看到的本机诊断结果。
	diagnose      func()                               // diagnose 通过用户点击发起后台只读检查。
	saveReport    func(*agent.DiagnosticReport)        // saveReport 只导出当前预览的固定内容。
	imports       *fileTools                           // imports 在文件导入向导中单独保管路径和短期口令。
	importOpen    *ui.Signal[bool]                     // importOpen 显示手动选择证书文件的对话框。
	importPreview *ui.Signal[*agent.ImportPlan]        // importPreview 只展示本次已验证的公开信息和变更范围。
	removing      *ui.Signal[*localRow]                // removing 锁定本机删除确认框所核对的单个副本。
	pickingCloud  *ui.Signal[bool]                     // pickingCloud 标记转换页的可搜索证书弹窗。
	updates       *updateControls                      // updates 只在正式桌面运行时连接 MyGo 更新插件。
	justImported  *ui.Signal[string]                   // justImported 仅用于展示导入结果，不应干扰搜索或筛选。
	importCount   *ui.Signal[uint64]                   // importCount 区分先导入公钥证书再为同一指纹补充私钥的两次操作。
	localQuery    *ui.Signal[string]                   // localQuery 按本机证书域名、指纹或站点搜索。
	localFilter   *ui.Signal[string]                   // localFilter 按来源、有效期或绑定情况筛选。
	localDetail   *ui.Signal[*localRow]                // localDetail 固定打开时选中的证书及其绑定信息。
	files         *fileTools                           // files 独立处理本机文件操作，不经过部署任务协议。
	page          *ui.Signal[string]                   // page 是当前栏目。
	state         *ui.Signal[*agent.Snapshot]          // state 是执行器的不可变展示快照。
	key           *ui.Signal[string]                   // key 保存尚未提交的输入，不回填已有密钥。
	selected      *ui.Signal[string]                   // selected 标识当前操作的证书。
	associating   *ui.Signal[bool]                     // associating 标记从自动部署进入的证书选择流程。
	managing      *ui.Signal[bool]                     // managing 进入规则管理时收起一次性部署操作。
	linkedOnly    *ui.Signal[bool]                     // linkedOnly 默认只列出当前规则已关联的目标。
	targetRef     *ui.Signal[string]                   // targetRef 记录用户明确选择的目标。
	query         *ui.Signal[string]                   // query 在主域名、SAN 和标识中查找。
	filter        *ui.Signal[string]                   // filter 只影响证书页的可见结果。
	sortOrder     *ui.Signal[string]                   // sortOrder 是当前列表顺序。
	ruleQuery     *ui.Signal[string]                   // ruleQuery 用于查找已关联规则。
	siteQuery     *ui.Signal[string]                   // siteQuery 过滤本机站点和主机名。
	eventQuery    *ui.Signal[string]                   // eventQuery 过滤本机记录。
	eventFilter   *ui.Signal[string]                   // eventFilter 限定日志来源或结果。
	detail        *ui.Signal[*openapi.Certificate]     // detail 是只读证书详情弹窗。
	editing       *ui.Signal[bool]                     // editing 指示是否展开更换密钥表单。
	busy          *ui.Signal[bool]                     // busy 防止并发提交。
	activity      *ui.Signal[string]                   // activity 指明当前等待的工作。
	updated       *ui.Signal[time.Time]                // updated 是上一次成功读取证书的时间。
	message       *ui.Signal[string]                   // message 保留需要用户处理的错误。
	pending       *ui.Signal[*confirmation]            // pending 是待确认的敏感操作。
	submit        func(agent.Request)                  // submit 将耗时操作移出窗口线程。
	login         *ui.Signal[bool]                     // login 是系统中真实登记的登录启动状态。
	setLogin      func(bool) error                     // setLogin 只在用户主动操作时更新登录项。
	restart       func()                               // restart 发起管理员重启。
	tray          bool                                 // tray 标识关闭窗口后是否仍可恢复。
	unavailable   string                               // unavailable 记录初始化错误，避免覆盖损坏的配置。
}

// newApp 未配置时从连接页开始，初次启动不改动任何 Windows 设置。
func newApp() *app {
	imports := newFileTools()
	imports.mode.Set(convert.ImportPFX)
	return &app{
		csrOpen:     ui.NewSignal(false),
		windowDraft: ui.NewSignal[*agent.MaintenanceWindow](nil),
		batch:       ui.NewSignal[*batchSelection](nil),
		report:      ui.NewSignal[*agent.DiagnosticReport](nil),
		imports:     imports, importOpen: ui.NewSignal(false), importPreview: ui.NewSignal[*agent.ImportPlan](nil),
		removing: ui.NewSignal[*localRow](nil), pickingCloud: ui.NewSignal(false),
		justImported: ui.NewSignal(""), importCount: ui.NewSignal(uint64(0)),
		localQuery: ui.NewSignal(""), localFilter: ui.NewSignal(allLocal), localDetail: ui.NewSignal[*localRow](nil), files: newFileTools(),
		page: ui.NewSignal(settingsPage), state: ui.NewSignal(&agent.Snapshot{Status: "等待连接"}),
		key: ui.NewSignal(""), selected: ui.NewSignal(""), targetRef: ui.NewSignal(""),
		associating: ui.NewSignal(false), managing: ui.NewSignal(false), linkedOnly: ui.NewSignal(false),
		query: ui.NewSignal(""), filter: ui.NewSignal(allCerts), sortOrder: ui.NewSignal(defaultOrder),
		ruleQuery: ui.NewSignal(""), siteQuery: ui.NewSignal(""), eventQuery: ui.NewSignal(""), eventFilter: ui.NewSignal(allEvents),
		detail: ui.NewSignal[*openapi.Certificate](nil), editing: ui.NewSignal(false), busy: ui.NewSignal(false),
		activity: ui.NewSignal(""), updated: ui.NewSignal(time.Time{}), message: ui.NewSignal(""),
		pending: ui.NewSignal[*confirmation](nil), login: ui.NewSignal(false),
	}
}

// clearDraft 在离开连接页或隐藏窗口时清除输入及尚未确认的写操作。
func (a *app) clearDraft() {
	a.csrOpen.Set(false)
	a.windowDraft.Set(nil)
	a.batch.Set(nil)
	a.report.Set(nil)
	a.files.clear()
	a.imports.clear()
	if plan := a.importPreview.Peek(); plan != nil {
		plan.Discard()
	}
	a.importOpen.Set(false)
	a.importPreview.Set(nil)
	a.pickingCloud.Set(false)
	a.removing.Set(nil)
	a.localDetail.Set(nil)
	a.key.Set("")
	a.editing.Set(false)
	a.pending.Set(nil)
	a.detail.Set(nil)
}

// modalOpen 阻止快捷键、后台刷新和其他页面操作干扰正在核对的内容。
func (a *app) modalOpen() bool {
	return a.csrOpen.Peek() || a.windowDraft.Peek() != nil || a.batch.Peek() != nil || a.report.Peek() != nil || a.pending.Peek() != nil || a.detail.Peek() != nil || a.localDetail.Peek() != nil ||
		a.importOpen.Peek() || a.importPreview.Peek() != nil || a.pickingCloud.Peek() || a.removing.Peek() != nil
}

// navigate 不允许其他页面的按钮在确认期间改变操作对象。
func (a *app) navigate(page string) {
	if a.modalOpen() || a.unavailable != "" || a.state.Peek().StartupRecovery || page == a.page.Peek() && !a.associating.Peek() && !a.managing.Peek() {
		return
	}
	a.clearDraft()
	a.message.Set("")
	a.associating.Set(false)
	a.managing.Set(false)
	a.linkedOnly.Set(false)
	if page != localPage {
		a.justImported.Set("")
	}
	a.page.Set(page)
	if page == localPage && a.state.Peek().Local == nil {
		a.refresh()
	}
}

// choose 为新部署重置站点搜索。明确指定的引用在刷新后缺失时不得改选另一目标。
func (a *app) choose(key, ref string) {
	fromRule := a.associating.Peek() || a.managing.Peek()
	a.detail.Set(nil)
	snap := a.state.Peek()
	r := ruleFor(snap, key)
	only := fromRule && len(r.Targets) > 0
	if snap.Directory != "" {
		ref = "files"
	}
	if ref == "" && !snap.ReadOnly {
		// 默认推荐只在选择证书这一刻确定一次，后续列表重排不得悄悄改选。
		items := destinations(snap, certFor(snap, key), key)
		ref = items[0].id
		if only {
			ref = reviewRule(snap, r).ref
			if ref == "" {
				ref = r.Targets[0].LocalRef()
			}
		} else if fromRule {
			if i := availableDestination(snap, r, items); i >= 0 {
				ref = items[i].id
			}
		}
	}
	a.selected.Set(key)
	a.targetRef.Set(ref)
	a.siteQuery.Set("")
	a.navigate(targetsPage)
	a.managing.Set(fromRule)
	a.linkedOnly.Set(only)
}

// ask 用独立模态框锁定写请求，按 Esc 或点击遮罩只会取消。
func (a *app) ask(title, text string, r agent.Request, fields ...dialogField) {
	if !a.busy.Peek() && !a.modalOpen() {
		a.pending.Set(&confirmation{title: title, text: text, fields: fields, request: r})
	}
}

// Run 在 MyGo 主线程注册原生插件，随后启动单实例桌面应用。
func Run() error {
	mygo.App.SetName("ANSSL")
	version = cmp.Or(mygo.App.Version(), version)
	// 无界面命令只从标准输入取得参数，令牌不进入进程命令行。
	if len(os.Args) >= 2 && os.Args[1] == "--manage" {
		os.Exit(management.Run(context.Background(), version, os.Args[2:], os.Stdin, os.Stdout))
	}
	// SCM 和安装器维护命令不能创建窗口、托盘、更新器或桌面单实例锁。
	if handled, err := platform.RunService(os.Args[1:], version); handled {
		return err
	}
	return runDesktop()
}
