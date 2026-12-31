package deploy

import (
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"strings"
)

// AssessmentRequest 只描述要核对的本机目标，不能携带命令、密码或私钥。
type AssessmentRequest struct {
	Target             string   `json:"target"`                      // Target 指定独立评估的目标。
	SiteID             int64    `json:"siteId,omitzero"`             // SiteID 为管理员指定的 IIS 站点。
	IP                 string   `json:"ip,omitempty"`                // IP 为本机绑定地址，含明确的通配地址。
	Port               int      `json:"port,omitzero"`               // Port 是目标 HTTPS 端口。
	Host               string   `json:"host,omitempty"`              // Host 是客户端将校验的 DNS 名或 IP。
	SNI                bool     `json:"sni,omitzero"`                // SNI 固定所选 HTTPS 绑定的主机名策略。
	HTTPPort           int      `json:"httpPort,omitzero"`           // HTTPPort 是要评估跳转的源端口。
	Certificate        Identity `json:"certificate,omitzero"`        // Certificate 为待核对的机器证书。
	Service            string   `json:"service,omitempty"`           // Service 为管理器中的准确服务名。
	IndependentConsole bool     `json:"independentConsole,omitzero"` // IndependentConsole 表示已另行确认控制台可用。
	Directory          string   `json:"directory,omitempty"`         // Directory 为专用的现有本地目录。
	ReaderSID          string   `json:"readerSid,omitempty"`         // ReaderSID 为要求只读的进程身份。
	Source             string   `json:"source,omitempty"`            // Source 区分明确授权的文件材料、云端下载与机器密钥。
}

// TargetAssessment 的阻断项来自现场检查，待核验项需要在独立环境中确认。
type TargetAssessment struct {
	Target   string   `json:"target"`   // Target 标明本次检查范围。
	ReadOnly bool     `json:"readOnly"` // ReadOnly 便于远程管理端区分评估和执行。
	Blocked  []string `json:"blocked"`  // Blocked 是已发现的冲突。
	Review   []string `json:"review"`   // Review 为无法通过只读接口判定的条件。
	Reload   string   `json:"reload"`   // Reload 描述目标专用的加载和生效验证方式。
	Recovery string   `json:"recovery"` // Recovery 描述独立回退和解除管理的条件。
}

var serviceName = regexp.MustCompile(`^[A-Za-z0-9_. $-]{1,128}$`)
var readerSID = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,15}$`)

// FileTarget 判断是否需要核对现有目标目录及读取方的有效身份。
func (r AssessmentRequest) FileTarget() bool {
	switch r.Target {
	case "nginx", "apache", "tomcat", "pfx", "pem":
		return true
	}
	return false
}

// Normalize 在查询系统前拒绝缺少归属的请求，限制监听器为明确指定的本机地址。
func (r AssessmentRequest) Normalize() (AssessmentRequest, error) {
	invalid := errors.New("请核对评估目标、服务名、站点、端口和证书参数")
	isIIS := strings.HasPrefix(r.Target, "iis-")
	if r.FileTarget() {
		if r.Directory == "" || !readerSID.MatchString(r.ReaderSID) || len(r.ReaderSID) > 184 || (r.Source != "file" && r.Source != "cloud" && r.Source != "machine") {
			return r, invalid
		}
	} else if r.Directory != "" || r.ReaderSID != "" || r.Source != "" {
		return r, invalid
	}
	if r.Target != "rdp" && r.IndependentConsole {
		return r, invalid
	}
	if r.Target != "iis-redirect" && r.HTTPPort != 0 {
		return r, invalid
	}
	if !isIIS && (r.SiteID != 0 || r.IP != "" || r.SNI || r.Port != 0) {
		return r, invalid
	}
	if r.Service != "" && (!serviceName.MatchString(r.Service) || strings.TrimSpace(r.Service) != r.Service) {
		return r, invalid
	}
	r.Host = canonicalHost(r.Host)
	switch r.Target {
	case "iis-first", "iis-hostless", "iis-ip", "iis-ccs", "iis-redirect":
		if r.SiteID <= 0 || r.Service != "" || r.Host == "" || net.ParseIP(r.IP) == nil {
			return r, invalid
		}
		r.IP = net.ParseIP(r.IP).String()
		if _, _, err := localListener(Binding{Host: r.Host, IP: r.IP, Port: r.Port}, nil); err != nil {
			return r, invalid
		}
		if r.SNI && net.ParseIP(r.Host) != nil || r.Target == "iis-hostless" && r.SNI || r.Target == "iis-first" && net.ParseIP(r.Host) != nil && (r.Host != r.IP || wildIP(r.IP)) {
			return r, invalid
		}
		if r.Target == "iis-ip" && (r.Host != r.IP || wildIP(r.IP)) {
			return r, invalid
		}
		if r.Target == "iis-redirect" && (r.HTTPPort < 1 || r.HTTPPort > 65535 || r.HTTPPort == r.Port) {
			return r, invalid
		}
	case "rdp":
		if r.Service != "" && r.Service != "TermService" {
			return r, invalid
		}
		r.Service = "TermService"
	case "sql":
		name := strings.ToUpper(r.Service)
		if name != "MSSQLSERVER" && (!strings.HasPrefix(name, "MSSQL$") || len(name) <= len("MSSQL$")) {
			return r, invalid
		}
	case "exchange":
		if r.Service != "MSExchangeTransport" && r.Service != "W3SVC" {
			return r, invalid
		}
	case "kestrel", "apache", "tomcat":
		if r.Service == "" {
			return r, invalid
		}
	case "nginx", "pem", "pfx":
		if r.Service != "" {
			return r, invalid
		}
	default:
		return r, invalid
	}
	if r.FileTarget() || r.Target == "iis-ccs" || r.Target == "iis-redirect" {
		if r.Certificate != (Identity{}) {
			return r, invalid
		}
		return r, nil
	}
	hash, err := hex.DecodeString(r.Certificate.Hash)
	if err != nil || len(hash) != 20 || r.Host == "" || r.Certificate.Store != "My" && r.Certificate.Store != "WebHosting" {
		return r, invalid
	}
	r.Certificate.Hash = strings.ToUpper(r.Certificate.Hash)
	return r, nil
}

// AssessIIS 核对所有 HTTPS 绑定，防止把宿主 IP、同名 SNI 或集中存储当作单站点空闲位置。
func (r AssessmentRequest) AssessIIS(bindings []Binding, http []Binding, started bool) TargetAssessment {
	out := TargetAssessment{Target: r.Target, ReadOnly: true, Reload: "逐项对比绑定、SSL 标志和受信 TLS，复测同端口其他主机。", Recovery: "只还原本次修改的字段，停止管理时保留站点与证书。"}
	if !started {
		out.Blocked = append(out.Blocked, "目标站点缺失、已停止或状态未知")
	}
	want := Binding{SiteID: r.SiteID, Host: r.Host, IP: r.IP, Port: r.Port}
	if r.SNI {
		want.Flags = 1
	}
	if r.Target == "iis-hostless" || r.Target == "iis-ip" || r.Target == "iis-first" && net.ParseIP(r.Host) != nil {
		want.Host = ""
	}
	matches, overlaps := 0, 0
	for _, b := range Inventory(bindings) {
		if b.Port != r.Port {
			continue
		}
		if b.SiteID == want.SiteID && b.IP == want.IP && b.Host == want.Host && b.Flags&1 == want.Flags && ((b.Flags&2 != 0) == (r.Target == "iis-ccs")) {
			matches++
			if r.Target != "iis-ccs" && (b.Hash == "" || b.State != "Started" || b.Shared) {
				out.Blocked = append(out.Blocked, "现有绑定缺少可用旧证书或存在共享")
			}
			continue
		}
		if SharedSlot(want, b) || b.Flags&2 != 0 || !r.SNI && b.Host == r.Host || r.SNI && b.Flags&1 == 0 && (wildIP(b.IP) || b.IP == want.IP) {
			overlaps++
		}
	}
	if overlaps > 0 {
		out.Blocked = append(out.Blocked, "该端口与已有绑定、SNI 选择或集中存储重叠")
	}
	if r.Target == "iis-first" {
		if matches > 0 {
			out.Blocked = append(out.Blocked, "所选 HTTPS 绑定已存在")
		}
		out.Review = append(out.Review, "在独立端口核对 HTTP.sys 注册、占用和防火墙，保存站点配置快照。")
		out.Recovery = "仅在归属、地址、标志和指纹完全一致时撤销新增绑定，复测原有 HTTP 与 HTTPS。"
	} else if matches != 1 {
		out.Blocked = append(out.Blocked, "必须精确匹配一个现有 HTTPS 绑定")
	}
	switch r.Target {
	case "iis-redirect":
		count := 0
		for _, b := range http {
			if b.Port == r.HTTPPort && b.SiteID == r.SiteID && b.IP == r.IP && canonicalHost(b.Host) == r.Host {
				count++
			}
		}
		if count != 1 {
			out.Blocked = append(out.Blocked, "没有唯一的同站点 HTTP 来源")
		}
		out.Review = append(out.Review, "核对现有重写规则、反向代理和 HTTP-01 例外，先验证临时跳转保留路径与查询串且无循环。")
		out.Reload = "仅验证选择的 HTTP 主机与端口，并分别复核目标 HTTPS 和其他站点。"
		out.Recovery = "按版本撤销本次站点级规则并复测 HTTP，解绑只解除规则管理。"
	case "iis-ccs":
		out.Review = append(out.Review, "核对共享目录、PFX 文件名、密码来源、所有受影响节点和只读身份。")
		out.Reload = "逐节点验证 SNI 和实际送达的证书，记录缓存生效时间。"
		out.Recovery = "按共享目录的版本锁还原原 PFX 并逐节点重新验证，解绑保留共享文件。"
	case "iis-hostless", "iis-ip":
		out.Review = append(out.Review, "从独立客户端验证无 SNI 握手、实际 SAN 和同端口各站点，保留空主机头。")
	}
	return out
}

// AssessApplication 对每类服务给出最小读取身份和生效检查，不自动分配权限或重启系统组件。
func (r AssessmentRequest) AssessApplication() TargetAssessment {
	out := TargetAssessment{Target: r.Target, ReadOnly: true, Recovery: "保存原服务配置和指纹，失败时恢复并按相同协议复测，解绑保留原配置。"}
	switch r.Target {
	case "rdp":
		if !r.IndependentConsole {
			out.Blocked = append(out.Blocked, "需要已验证的独立控制台")
		}
		if r.Certificate.Store != "My" {
			out.Blocked = append(out.Blocked, "RDP 需要计算机个人证书库")
		}
		out.Review = []string{"核对独立监听器、组策略和 NETWORK SERVICE 对该私钥的读取权限。"}
		out.Reload = "保留既有管理连接，用第二个 RDP 会话验证实际证书。"
		out.Recovery = "从独立控制台恢复原监听器指纹，验证新旧管理通道，解绑保留原会话。"
	case "sql":
		out.Review = []string{"用 SQL Server 配置管理器核对实例、证书用途、密钥提供程序、实例身份读取权限和可用性组副本。"}
		out.Reload = "维护窗口内逐实例加载，复测加密的 TDS 连接并校验证书和副本健康。"
	case "exchange":
		out.Blocked = []string{"服务启用可能无法直接撤销，需逐服务制定可验证的回退方案"}
		out.Review = []string{"核对 Exchange 角色、原服务分配、连接器及对应身份的单密钥读取权限。"}
		out.Reload = "单独验证选定的 IIS 或 SMTP 服务、其他角色和邮件流。"
		out.Recovery = "保留原证书和角色映射，在隔离环境验证重新分配旧证书和连接器后的邮件流。"
	case "kestrel":
		out.Review = []string{"核对端点的配置来源、证书选择器及进程身份的单密钥读取权限。"}
		out.Reload = "先验证配置重载能否更新监听器，必要时对选定实例执行滚动切换并核对 TLS。"
	default:
		if r.Source == "machine" {
			out.Blocked = append(out.Blocked, "文件部署需要单独授权的材料，不能导出本机受保护的密钥")
		}
		out.Review = []string{"核对材料的导出许可、证书和密钥匹配、同卷写入及备份目录权限。"}
		out.Recovery = "单文件按版本原子还原，PEM 成对切回原版本目录，重新校验配置、加载并复测。解绑保留最后生效版本。"
		switch r.Target {
		case "nginx":
			out.Reload = "固定安装目录和配置文件，执行 nginx -t 后按同一前缀重载，核对新连接的证书链。"
		case "apache":
			out.Reload = "对选定服务执行 httpd -n <服务名> -t，成功后单独重载并核对虚拟主机 TLS。"
		case "tomcat":
			out.Reload = "核对 Connector、SSLHostConfig、存储类型和别名，验证受支持的重新加载或维护窗口内的单实例重启。"
		case "pfx":
			out.Reload = "在内存中校验受密码保护的 PFX 与完整证书链，原子替换后由实际消费程序验证。"
		case "pem":
			out.Reload = "在同一版本目录校验链与私钥，原子切换单个引用并复核使用方实际证书。"
		}
	}
	return out
}
