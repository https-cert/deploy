// Package agent 协调桌面界面和 deployment v2 通道，所有写操作共用本机互斥锁。
package agent

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// Config 按系统账号隔离。Windows 使用 DPAPI，macOS 和 Linux 由系统密钥服务保护。
type Config struct {
	EndpointGrants map[string]EndpointPreview `json:",omitempty"` // EndpointGrants 保存有时限的单次本机部署许可。
	Enrollments    []deploy.Enrollment        `json:",omitempty"` // Enrollments 是本账号待签发的本机 CSR，独立于云端凭据。
	Window         MaintenanceWindow          `json:",omitzero"`  // Window 限制本机接收新云端部署的时段。
	grantRevision  map[string]uint64          // grantRevision 仅在内存中区分一次下载期间的撤销与重新授权。
	Monitoring     Monitoring                 `json:",omitzero"`  // Monitoring 仅在用户明确开启后定时巡检。
	Tasks          []TaskReceipt              `json:",omitempty"` // Tasks 跨重启保存已结束任务，账号切换后清空。
	Results        []DeploymentResult         `json:",omitempty"` // Results 与最近的文本历史对齐，旧日志允许缺少此字段。
	Extensions     jsontext.Value             `json:",embed"`     // Extensions 保留同一配置版本中当前客户端不认识的扩展字段。
	AccountScope   string                     `json:",omitempty"` // AccountScope 每次更换凭据生成新标识，不从访问密钥派生。
	PendingIIS     map[string]iisChange       `json:",omitempty"` // PendingIIS 仅保留待核验的 IIS 切换，按绑定分别恢复。
	FileRules      []FileRule                 `json:",omitempty"` // FileRules 是用户明确启用的目录续签任务，与网页端 Windows 规则互不覆盖。
	LocalOnly      bool                       `json:",omitempty"` // LocalOnly 标识从未配置账号时保存的本机操作记录。
	Installed      []Receipt                  `json:",omitempty"` // Installed 按指纹记录当前密钥下最近成功的部署。
	RefreshMinutes int                        // RefreshMinutes 是云端列表的定时刷新间隔，零代表仅按需刷新。
	ID             string                     // ID 首次配置时生成，重启保持不变。
	Key            string                     // Key 是经校验的 ANSSL 凭据。
	Allowed        map[string]string          // Allowed 只记录本地授权和最后确认的 Windows 指纹，不复制云端规则。
	Events         []string                   // Events 是最近的脱敏执行记录。
}

// Request 表示桌面窗口提交给应用内执行器的一次操作。
type Request struct {
	CSRNames       string                    // CSRNames 仅在新建请求时指定管理员确认的 DNS 名。
	CSRPath        string                    // CSRPath 仅用于本次手动导出，不持久化。
	Window         MaintenanceWindow         // Window 是经管理员确认的本机维护时段。
	Batch          []deploy.LocalCertificate // Batch 固定本次核对过的机器证书，禁止按显示名称重新查找。
	Monitoring     Monitoring                // Monitoring 由本机管理员设置巡检和静默选项。
	Installed      *deploy.LocalCertificate  // Installed 固定管理员选择的已安装副本，包含公开 DER 和库名。
	OperationID    string                    // OperationID 固定管理员核验或确认的操作，不按列表下标执行。
	Certificate    openapi.Certificate       // Certificate 记录确认本机部署时选定的云端公开版本。
	Import         *ImportPlan               // Import 是仅在本机确认后可消费一次的导入预览。
	Remove         *deploy.LocalCertificate  // Remove 固定待移除副本的公开 DER、存储和私钥关联标记。
	Previous       *openapi.Rule             // Previous 在移除、停用目标或解除关联时携带原始规则和版本。
	RefreshMinutes int                       // RefreshMinutes 只用于修改本地刷新偏好。
	Action         string                    // Action 是固定的操作名。
	Key            string                    // Key 仅在更换凭据时传入。
	Target         openapi.Target            // Target 为本机用户选择的目标。
	Hash           string                    // Hash 是界面选中时的证书指纹。
	CertKey        string                    // CertKey 供本机手动部署使用。
	Rule           openapi.Rule              // Rule 是要提交给云端的完整绑定。
}

// Snapshot 只包含界面需要的公开数据，不包含私钥和账号凭据。
type Snapshot struct {
	Enrollments        []deploy.Enrollment    // Enrollments 是管理员可以继续导出或安装的公开请求。
	Window             MaintenanceWindow      // Window 由管理员窗口和服务共享。
	Batch              []CertificateOutcome   // Batch 仅用于本次批量操作的逐项回报。
	Monitoring         Monitoring             // Monitoring 是已保存的巡检偏好。
	Audit              AuditReport            // Audit 只包含本次进程最近一次巡检的公开信息。
	ExternalReferences []ProtectedCertificate // ExternalReferences 是本轮只读查询到的系统服务引用。
	ReferenceProblem   string                 // ReferenceProblem 来自外部引用枚举，不能随后台心跳清除。
	Runtime            RuntimeStatus          // Runtime 指明实际接单方和最近成功通信时间。
	ServiceRunning     bool                   // ServiceRunning 仅代表 Windows 服务管理器的运行状态。
	Results            []DeploymentResult     // Results 仅用于展示结构化操作历史。
	Protected          []ProtectedCertificate // Protected 为未完成操作或其他服务正在引用的证书。
	Pending            []RecoveryItem         // Pending 只展示当前 Windows 账号的未完成操作。
	ProtectionError    string                 // ProtectionError 非空时无法安全移除任何本机副本。
	DeployProblem      string                 // DeployProblem 提醒用户有已生效但尚未持久化或核验的部署。
	StartupProblem     string                 // StartupProblem 是最近一次核对到的 Windows 服务异常。
	StartupVersion     string                 // StartupVersion 标明后台服务实际使用的客户端版本。
	StartupRecovery    bool                   // StartupRecovery 将配置损坏的管理员窗口限制在恢复界面。
	StartupEnabled     bool                   // StartupEnabled 表示此账号已注册 Windows 开机部署服务。
	Directory          string                 // Directory 非空时代表文件部署平台，只使用当前用户目录。
	Temporary          bool                   // Temporary 标识缺少密钥服务，只在本次运行保存配置。
	FileRules          []FileRule             // FileRules 保留本机自动部署的版本与失败原因。
	LastFileCheck      time.Time              // LastFileCheck 最近一次检查目录续签的时间。
	FileProblem        string                 // FileProblem 是本次 OpenAPI 定时检查的整体错误。
	DeviceDisabled     bool                   // DeviceDisabled 是云端客户端开关，不能从 WebSocket 在线状态推断。
	Local              *deploy.LocalInventory // Local 是本机公开证书和 IIS 组件清单，nil 表示尚未读取。
	Installed          []Receipt              // Installed 是当前账号的本机部署凭据索引。
	StoreWarning       string                 // StoreWarning 标明本机写入已生效，但未能保存操作记录。
	RefreshMinutes     int                    // RefreshMinutes 来自当前 Windows 用户已保存的偏好。
	CertError          string                 // CertError 标记本次证书读取失败，不能将旧数据用于写入。
	SiteError          string                 // SiteError 区分 IIS 查询失败与本机没有 HTTPS 绑定。
	RuleError          string                 // RuleError 将规则同步故障与证书和本机查询分开。
	ReadOnly           bool                   // ReadOnly 表示当前进程不能修改 IIS 和计算机证书库。
	ID                 string                 // ID 是当前用户的设备号。
	Online             bool                   // Online 表示已收到服务端注册确认。
	Status             string                 // Status 是连接状态说明。
	Sites              []deploy.Binding       // Sites 是 IIS 绑定列表。
	Allowed            map[string]string      // Allowed 标识用户已授权的本机资源和指纹。
	Certs              []openapi.Certificate  // Certs 是可下载证书列表。
	RulesLoaded        bool                   // RulesLoaded 仅在本次查询成功后允许编辑，失败不能作为空规则。
	Rules              []openapi.Rule         // Rules 来自云端，断线时禁止编辑。
	Events             []string               // Events 是最近部署记录。
	Error              string                 // Error 为可展示的错误提示。
}

// Agent 在桌面进程中运行 Windows 任务通道或文件续签检查，隐藏窗口不影响任务。
type Agent struct {
	NotifyAudit    func(string, bool)                                                   // NotifyAudit 仅供后台服务写入不含站点名称的事件计数。
	probeTLS       func(context.Context, deploy.Binding) (deploy.TLSObservation, error) // probeTLS 默认使用系统信任核对本机 HTTPS。
	auditLock      sync.Mutex                                                           // auditLock 避免立即巡检与后台定时巡检重叠。
	audit          AuditReport                                                          // audit 在 mu 保护下按完整检查结果替换。
	channelCheck   ConnectionCheck                                                      // channelCheck 只保留最近一次通道握手的网络分类和时间偏差。
	Observer       bool                                                                 // Observer 供无界面只读检查使用，不启动通道或修改配置。
	Background     bool                                                                 // Background 只有真正由 SCM 启动的执行器才设置此标志。
	PublishStatus  func(RuntimeStatus)                                                  // PublishStatus 按固定间隔发布最少的运行状态。
	started        time.Time                                                            // started 是当前执行器开始接管通道的时间。
	contact        time.Time                                                            // contact 是最近一次与任务通道的有效通信。
	prepareBundle  bundlePreparer                                                       // prepareBundle 通过固定 OpenAPI 下载并验链。
	Journal        *JournalStore                                                        // Journal 由 Windows 平台注入，缺失时禁止系统写入。
	protected      []ProtectedCertificate                                               // protected 是最近一次锁内核对的只读删除保护快照。
	openReceipts   []TaskReceipt                                                        // openReceipts 从最近一次锁内检查的机器记录中恢复，按本机账号隔离。
	deviceChecked  time.Time                                                            // deviceChecked 是上次已认证设备开关的检查时间。
	deviceDisabled bool                                                                 // deviceDisabled 只在检查仍有效时使用。
	pending        []RecoveryItem                                                       // pending 是原 Windows 账号仍需核验的操作。
	journalProblem string                                                               // journalProblem 表明上次整机记录检查失败。
	Handoff        <-chan struct{}                                                      // Handoff 由服务在桌面请求接管时关闭，普通客户端保持 nil。
	draining       bool                                                                 // draining 受 mu 保护，进入交接后不再登记任务。
	inflight       sync.WaitGroup                                                       // inflight 覆盖任务执行、状态持久化和结果上报。
	Startup        *Startup                                                             // Startup 由 Windows 平台在第一次读取快照前绑定。
	Temporary      bool                                                                 // Temporary 只在平台初始化期间设置，不允许运行时改变存储模式。
	fileCheck      time.Time                                                            // fileCheck 受 mu 保护，记录上一次本机规则检查时间。
	fileProblem    string                                                               // fileProblem 是本机检查整体错误，避免日志反复出现相同的网络故障。
	elevated       bool                                                                 // elevated 来自进程令牌，不能由配置、窗口或云端请求更改。
	Machine        deploy.Machine                                                       // Machine 访问需要提权的系统功能。
	Save           func(Config) error                                                   // Save 原子持久化授权状态。
	Version        string                                                               // Version 是应用版本。
	mu             sync.Mutex                                                           // mu 保护快速快照和连接状态。
	write          sync.Mutex                                                           // write 防止手动、远程部署与授权变更交错。
	config         Config                                                               // config 是当前用户的私有配置。
	unsaved        bool                                                                 // unsaved 只用于系统已经完成写入、但本机记录暂未保存的部署。
	accountVersion uint64                                                               // accountVersion 在更换凭据后阻止旧账号的待确认导入。
	online         bool                                                                 // online 反映 Windows 通道注册或文件平台上次 OpenAPI 查询状态。
	status         string                                                               // status 只含脱敏连接信息。
	reload         chan struct{}                                                        // reload 触发连接使用新凭据重建。
}

// ValidRefreshMinutes 避免损坏的偏好值造成高频刷新或定时器溢出。
func ValidRefreshMinutes(minutes int) bool {
	switch minutes {
	case 0, 5, 15, 30, 60:
		return true
	}
	return false
}

// New 创建桌面执行器，允许未提权的用户连接并查看云端证书。
func New(m deploy.Machine, c Config, save func(Config) error, version string, elevated bool) *Agent {
	if !ValidRefreshMinutes(c.RefreshMinutes) {
		c.RefreshMinutes = 0
	}
	if c.Allowed == nil {
		c.Allowed = map[string]string{}
	}
	return &Agent{started: time.Now(), probeTLS: deploy.ProbeTLS, prepareBundle: downloadBundle, elevated: elevated, Machine: m, Save: save, Version: version, config: c, reload: make(chan struct{}, 1), status: "等待连接"}
}

// snapshot 拷贝可变数据，避免 JSON 编码期间与后台写入竞争。
func (a *Agent) snapshot() (Config, Snapshot) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.config
	c.EndpointGrants = maps.Clone(c.EndpointGrants)
	c.Extensions = slices.Clone(c.Extensions)
	c.Allowed = cloneAllowed(c.Allowed)
	c.grantRevision = maps.Clone(c.grantRevision)
	c.PendingIIS = maps.Clone(c.PendingIIS)
	c.Events = slices.Clone(c.Events)
	c.Results = slices.Clone(c.Results)
	c.Tasks = slices.Clone(c.Tasks)
	c.Installed = slices.Clone(c.Installed)
	c.Enrollments = slices.Clone(c.Enrollments)
	c.FileRules = slices.Clone(c.FileRules)
	s := Snapshot{Results: slices.Clone(c.Results), Installed: c.Installed, RefreshMinutes: c.RefreshMinutes, ReadOnly: !a.elevated, ID: c.ID, Allowed: c.Allowed, Online: a.online, Status: a.status, Events: c.Events}
	s.Protected, s.Pending, s.ProtectionError = slices.Clone(a.protected), slices.Clone(a.pending), a.journalProblem
	for _, p := range c.PendingIIS {
		s.Protected = append(s.Protected, ProtectedCertificate{ID: deploy.Identity{Store: p.Next.Store, Hash: p.Previous}, Reason: "旧版本换证仍待核验"}, ProtectedCertificate{ID: p.Next, Reason: "旧版本换证仍待核验"})
	}
	if a.unsaved {
		s.DeployProblem = errDeploymentRecord.Error()
		if len(s.Results) > 0 && s.Results[0].State == Applied {
			s.Results[0].State = Saving
		}
	} else if a.journalProblem != "" {
		s.DeployProblem = a.journalProblem
	} else if len(s.Pending) > 0 {
		s.DeployProblem = fmt.Sprintf("有 %d 项部署待复核，请打开连接设置。%s", len(s.Pending), s.Pending[0].Problem)
	} else if len(c.PendingIIS) != 0 {
		s.DeployProblem = "正在核对上次 IIS 部署。若持续未完成，请检查本机绑定和 TLS 握手。"
	}
	if a.Startup != nil {
		s.ServiceRunning = a.Startup.Running
		s.StartupEnabled = a.Startup.Enabled
		s.StartupProblem = a.Startup.Problem
		s.StartupVersion = a.Startup.Version
		s.StartupRecovery = a.Startup.Recovery
	}
	if files, ok := a.Machine.(fileMachine); ok {
		s.Directory = files.Directory()
		s.Temporary = a.Temporary
		s.LastFileCheck, s.FileProblem = a.fileCheck, a.fileProblem
		s.FileRules = c.FileRules
		s.RulesLoaded = true
		for _, job := range c.FileRules {
			s.Rules = append(s.Rules, job.rule(c.ID))
		}
	} else {
		now := time.Now()
		s.Runtime = a.runtimeLocked(now)
		if s.Online && !recentContact(a.contact, now) {
			s.Online, s.Status = false, "任务通道通信超时，请重新连接。"
		}
		s.DeviceDisabled = s.Runtime.DeviceDisabled
		if a.elevated {
			s.Enrollments = slices.Clone(c.Enrollments)
			for i := range s.Enrollments {
				s.Enrollments[i].CSR = slices.Clone(s.Enrollments[i].CSR)
				s.Enrollments[i].Names = slices.Clone(s.Enrollments[i].Names)
			}
			s.Window = c.Window
			s.Monitoring, s.Audit = c.Monitoring, a.audit
			s.Audit.Sites = slices.Clone(a.audit.Sites)
		}
	}
	return c, s
}

// cloneAllowed 保持不同请求的授权快照相互独立。
func cloneAllowed(source map[string]string) map[string]string {
	m := make(map[string]string, len(source))
	for k, v := range source {
		m[k] = v
	}
	return m
}

// addEvent 统一限制本机部署和恢复记录的数量。
func (c *Config) addEvent(event string) {
	if event != "" {
		c.Events = append([]string{time.Now().Format("01-02 15:04:05") + "   " + event}, c.Events...)
		c.Events = c.Events[:min(100, len(c.Events))]
		c.Results = append([]DeploymentResult{{}}, c.Results...)
		c.Results = c.Results[:min(len(c.Events), len(c.Results))]
	}
}

// commit 在持有 write 锁时保存配置和有限的脱敏日志。
func (a *Agent) commit(c Config, event string) error {
	c.LocalOnly = c.ID == "" && c.Key == ""
	c.addEvent(event)
	if a.Save == nil || a.Save(c) != nil {
		return errors.New("本机状态保存失败，请检查当前用户的数据目录")
	}
	a.mu.Lock()
	if a.config.Key != c.Key {
		a.accountVersion++
		a.audit = AuditReport{}
		a.deviceChecked = time.Time{}
		a.openReceipts = nil
		a.contact = time.Time{}
		a.channelCheck = ConnectionCheck{}
		a.online = false
	}
	if a.config.Key != c.Key || !slices.ContainsFunc(c.FileRules, func(job FileRule) bool { return job.Auto }) {
		a.fileCheck, a.fileProblem = time.Time{}, ""
	}
	a.config = c
	a.unsaved = false
	a.mu.Unlock()
	return nil
}

var errAdmin = errors.New("部署和授权需要管理员权限，请以管理员身份重新打开 ANSSL")

// reconnect 唤醒退避中的任务通道，连续请求只保留一次重连信号。
func (a *Agent) reconnect() {
	a.setStatus(false, "正在重新连接")
	select {
	case a.reload <- struct{}{}:
	default:
	}
}

// sameRule 要求减少部署范围的操作针对同一份规则，不能夹带更换证书或变更自动开关。
func sameRule(before *openapi.Rule, next openapi.Rule) bool {
	return before != nil && before.Revision != "" && before.Revision == next.Revision && before.CertKey == next.CertKey && before.ClientID == next.ClientID && before.Auto == next.Auto
}

// onlyDisabledTarget 停用单个位置不能要求用户先恢复其他已失效的授权。
func onlyDisabledTarget(before *openapi.Rule, next openapi.Rule) bool {
	if !sameRule(before, next) || len(before.Targets) != len(next.Targets) {
		return false
	}
	changed := 0
	for i, t := range next.Targets {
		prev := before.Targets[i]
		if t == prev {
			continue
		}
		if t.Kind != prev.Kind || t.Ref != prev.Ref || t.Enabled || !prev.Enabled {
			return false
		}
		changed++
	}
	return changed == 1
}

// onlyRemovedTarget 只允许从完整的既有版本中移除一项目标，不能夹带新增、启用或替换。
// 即使其余目标已撤销本机授权，也能逐项清理。服务端仍校验版本，实际执行仍需本机授权。
func onlyRemovedTarget(before *openapi.Rule, next openapi.Rule) bool {
	if !sameRule(before, next) || len(before.Targets) != len(next.Targets)+1 {
		return false
	}
	i := 0
	for i < len(next.Targets) && before.Targets[i] == next.Targets[i] {
		i++
	}
	return slices.Equal(before.Targets[i+1:], next.Targets[i:])
}

// loadRules 在一次请求中读取设备开关及其完整关联，失败时不复用旧集合进行编辑。
func (a *Agent) loadRules(ctx context.Context, api *openapi.Client, session Config, s *Snapshot) error {
	if !s.Online || s.ID == "" {
		return errors.New("任务通道尚未连接")
	}
	set, err := api.Rules(ctx, s.ID)
	if err != nil {
		s.RuleError = err.Error()
		return err
	}
	if set.Enabled != nil {
		if !a.rememberDevice(session, *set.Enabled) {
			s.RuleError = "设备已切换，请刷新后重试"
			return errors.New(s.RuleError)
		}
		s.DeviceDisabled = !*set.Enabled
		s.Runtime.DeviceKnown, s.Runtime.DeviceDisabled = true, s.DeviceDisabled
	}
	s.RulesLoaded = true
	s.Rules = set.Bindings
	return nil
}

// Handle 直接处理窗口操作。云端保存会反向请求资源发现，不能持有部署锁等待网络响应。
func (a *Agent) Handle(ctx context.Context, r Request) (s Snapshot) {
	if r.Import != nil {
		// 即使权限或写锁检查失败，本次确认的材料也不允许再次消费。
		defer r.Import.Discard()
	}
	c, s := a.snapshot()
	if a.Observer && r.Action != "status" && r.Action != "local" && r.Action != "audit" {
		s.Error = "当前为只读检查"
		return s
	}
	if s.StartupRecovery && r.Action != "status" && r.Action != "retryStartup" && r.Action != "resetStartup" {
		s.Error = "请先恢复开机部署配置"
		return s
	}
	// 窗口隐藏按钮之外，执行器也必须独立核验当前权限。
	if !a.elevated {
		// 后台服务持有配置时，普通窗口只做本机查看，不能用旧凭据另建连接。
		if s.StartupEnabled && r.Action != "status" && r.Action != "local" && r.Action != "refresh" {
			s.Error = errAdmin.Error()
			return s
		}
		switch r.Action {
		case "status", "connect", "refresh", "local", "rules", "preferences", "reconnect":
		default:
			s.Error = errAdmin.Error()
			return s
		}
	}
	api := openapi.New(c.Key)
	if s.Directory != "" {
		switch r.Action {
		case "rules":
			return s
		case "publish", "subscribe", "pauseFile", "resumeFile", "forgetFile", "unpublish":
			err := a.editFiles(ctx, c, r, fileSource{fileCloud: api})
			_, s = a.snapshot()
			if err != nil {
				s.Error = err.Error()
			}
			return s
		case "deploy", "save", "allow", "deny", "reconnect":
			s.Error = "当前平台仅支持本机证书目录部署"
			return s
		}
	}
	var err error
	switch r.Action {
	case "status":
		return s
	case "enableStartup", "disableStartup", "retryStartup", "repairStartup", "resetStartup":
		err = a.changeStartup(ctx, r.Action)
	case "migrate":
		err = a.migrate(ctx)
	case "preferences":
		a.write.Lock()
		defer a.write.Unlock()
		c, _ = a.snapshot()
		if c.ID == "" || !ValidRefreshMinutes(r.RefreshMinutes) {
			err = errors.New("请连接后选择有效的刷新间隔")
			break
		}
		c.RefreshMinutes = r.RefreshMinutes
		err = a.commit(c, "")
	case "reconnect":
		if c.Key == "" {
			err = errors.New("请先验证 Access Key")
			break
		}
		if !s.Online {
			a.reconnect()
		}
	case "rules":
		err = a.loadRules(ctx, api, c, &s)
	case "local":
		err = a.inspect(ctx, &s)
	case "batchRemove", "batchRetain", "batchAdopt", "batchCheck":
		results, batchErr := a.manageBatch(ctx, r)
		_, s = a.snapshot()
		s.Batch = results
		if batchErr != nil {
			s.Error = batchErr.Error()
		}
		return s
	case "audit":
		err = a.runAudit(ctx, false)
	case "monitoring":
		err = a.setMonitoring(r.Monitoring)
	case "maintenance":
		err = a.setWindow(r.Window)
	case "csr":
		err = a.exportCSR(ctx, r)
	case "import", "remove", "retain", "release":
		err = a.changeStore(ctx, r)
	case "refresh":
		listErr := a.inspect(ctx, &s)
		if c.Key != "" {
			s.Certs, err = api.Certificates(ctx)
			if err != nil {
				s.CertError = err.Error()
			}
			if s.Directory != "" {
				s.Online = err == nil
				s.Status = "OpenAPI 已连接"
				if err != nil {
					s.Status = "OpenAPI 连接失败"
				}
				a.setStatus(s.Online, s.Status)
			} else if err == nil && s.Online {
				err = a.loadRules(ctx, api, c, &s)
			}
		}
		err = errors.Join(listErr, err)
	case "connect":
		key := strings.TrimSpace(r.Key)
		if err = openapi.New(key).CheckAccess(ctx); err == nil {
			a.write.Lock()
			defer a.write.Unlock()
			c, _ = a.snapshot()
			if c.ID == "" {
				prefix := "anssl-win-"
				if s.Directory != "" {
					prefix = "anssl-native-"
				}
				c.ID = prefix + uuid.New().String()
			}
			if c.Key != key {
				c.Allowed = map[string]string{}
				c.grantRevision = nil
				c.AccountScope = uuid.New().String()
				c.Tasks = nil
				c.EndpointGrants = nil
				for ref, p := range c.PendingIIS {
					p.Detached = true
					c.PendingIIS[ref] = p
				}
				c.FileRules = nil
				// 手动从文件导入的副本属于本机，不能随云端身份变化而失去来源。
				c.Installed = slices.DeleteFunc(c.Installed, func(receipt Receipt) bool { return receipt.CertKey != "" })
			}
			c.Key = key
			event := "已验证并保存 Access Key"
			if a.Temporary {
				event = "已验证 Access Key · 仅本次会话"
			}
			if err = a.commit(c, event); err == nil {
				if s.Directory != "" {
					a.setStatus(true, "OpenAPI 已连接")
				} else {
					a.reconnect()
				}
			}
		}
	case "allow", "deny":
		a.write.Lock()
		defer a.write.Unlock()
		c, _ = a.snapshot()
		ref := r.Target.LocalRef()
		if ref == "" || c.ID == "" {
			err = errors.New("请先配置账号并选择有效目标")
			break
		}
		if r.Action == "deny" {
			delete(c.Allowed, ref)
			err = a.commit(c, "已撤销本机授权 · "+ref[:min(len(ref), 12)])
			break
		}
		tx, lockErr := a.beginJournal(ctx)
		if lockErr != nil {
			err = lockErr
			break
		}
		defer tx.close()
		if err = tx.conflict(ref); err != nil {
			break
		}
		c, _ = a.snapshot()
		if ref != "store" {
			var b deploy.Binding
			b, err = deploy.Find(ctx, a.Machine, ref)
			if err != nil {
				break
			}
			if b.Hash != r.Hash {
				err = errors.New("绑定已变化，请刷新后重试")
				break
			}
			c.Allowed[ref] = b.Hash
		} else {
			c.Allowed[ref] = ""
		}
		if c.grantRevision == nil {
			c.grantRevision = make(map[string]uint64)
		}
		c.grantRevision[ref]++
		err = a.commit(c, "已授权云端部署 · "+ref[:min(len(ref), 12)])
	case "save":
		if !s.Online || r.Rule.ClientID != c.ID || r.Rule.CertKey == "" {
			err = errors.New("请先连接云端并刷新规则")
			break
		}
		reduced := onlyRemovedTarget(r.Previous, r.Rule) || onlyDisabledTarget(r.Previous, r.Rule)
		if len(r.Rule.Targets) == 0 {
			reduced = r.Rule.Targets != nil && sameRule(r.Previous, r.Rule)
		}
		if !reduced && (r.Previous != nil || len(r.Rule.Targets) == 0) {
			err = errors.New("无法核对要解除的关联，请刷新后重试")
			break
		}
		if !reduced {
			for _, target := range r.Rule.Targets {
				if _, ok := c.Allowed[target.LocalRef()]; r.Rule.Auto && target.Enabled && !ok {
					err = errors.New("规则中有目标尚未授权，请在部署目标中逐项检查")
					break
				}
			}
		}
		if err == nil {
			err = api.SaveRule(ctx, r.Rule)
		}
	case "deploy":
		// 兼容仅提供证书标识的命令行请求，桌面确认的版本必须属于同一张证书。
		if r.Certificate.Key != "" && r.Certificate.Key != r.CertKey {
			err = errors.New("所选证书已变化，请刷新后重新确认")
			break
		}
		r.Certificate.Key = r.CertKey
		err = a.execute(ctx, c, r.Target, r.Certificate, "", r.Hash, "")
	case "deployInstalled":
		err = a.deployInstalled(ctx, r)
	case "reviewDeployment", "closeDeployment":
		err = a.review(ctx, r)
	default:
		err = errors.New("不支持的操作")
	}
	if r.Action != "refresh" && r.Action != "local" && r.Action != "rules" {
		_, s = a.snapshot()
	}
	if errors.Is(err, errStoreRecord) || errors.Is(err, errDeploymentRecord) {
		s.StoreWarning = err.Error()
	} else if err != nil {
		s.Error = err.Error()
	}
	return s
}

var errBusy = errors.New("正在执行其他部署，请稍后再试")
