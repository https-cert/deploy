package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/convert"
)

// ConnectionCheck 仅保留连接分类与时差，不向状态或报告传递原始错误、地址及请求头。
type ConnectionCheck struct {
	At         time.Time // At 是最近一次完成握手或请求失败的时刻。
	Code       int       // Code 对应下方固定的网络结果。
	ClockKnown bool      // ClockKnown 为真时服务响应中有可解析的日期。
	Skewed     bool      // Skewed 表示本地时间与 HTTPS 响应相差超过五分钟。
}

const (
	networkOK = iota + 1
	networkDNS
	networkTrust
	networkTimeout
	networkDenied
	networkHTTP
	networkFailed
)

// classifyConnection 对通道与只读连通性检查使用相同的错误分类。
func classifyConnection(res *http.Response, err error, now time.Time) ConnectionCheck {
	out := ConnectionCheck{At: now, Code: networkOK}
	var trust *tls.CertificateVerificationError
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case errors.As(err, &trust):
		out.Code = networkTrust
	case errors.As(err, &dns):
		out.Code = networkDNS
	case errors.As(err, &timeout) && timeout.Timeout():
		out.Code = networkTimeout
	case res != nil && (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden):
		out.Code = networkDenied
	case res != nil && (err != nil || res.StatusCode >= 500):
		out.Code = networkHTTP
	case err != nil || res == nil:
		out.Code = networkFailed
	}
	if res != nil {
		if date, parseErr := http.ParseTime(res.Header.Get("Date")); parseErr == nil {
			out.ClockKnown = true
			out.Skewed = now.Sub(date).Abs() > 5*time.Minute
		}
	}
	return out
}

// Environment 只使用有限枚举和布尔值，避免将服务身份、代理地址或证书材料放入注册表。
type Environment struct {
	At          time.Time       // At 是组件采样时间，与最后一次握手时间分开。
	Build       uint32          // Build 是 Windows 构建号。
	Admin       bool            // Admin 表示此进程持有管理员权限。
	Store       bool            // Store 表示机器证书库完整可读。
	IIS         bool            // IIS 表示存在 IIS 工作进程组件。
	Management  bool            // Management 表示存在 IIS 管理程序集。
	BindingRead bool            // BindingRead 表示本次能读取 IIS 配置。
	PowerShell  bool            // PowerShell 表示系统脚本成功返回。
	Proxy       bool            // Proxy 只指示当前进程对 ANSSL 是否使用环境代理。
	ProxyError  bool            // ProxyError 表示系统代理配置无法解析。
	Connection  ConnectionCheck // Connection 是当前身份下的网络检查结果。
}

// diagnosticMachine 通过本机只读接口检测各身份的实际权限。
type diagnosticMachine interface {
	// Environment 只检查当前身份可用的系统组件。
	Environment(context.Context) Environment
}

// environment 不依赖窗口已有的清单或账号信息，服务进程也可独立采样。
func (a *Agent) environment(ctx context.Context) Environment {
	var sample Environment
	if m, ok := a.Machine.(diagnosticMachine); ok {
		sample = m.Environment(ctx)
	}
	sample.At, sample.Admin = time.Now(), a.elevated
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://anssl.cn/", nil)
	proxy, err := http.ProxyFromEnvironment(req)
	sample.Proxy, sample.ProxyError = proxy != nil, err != nil
	return sample
}

// DiagnosticReport 封装预览过的纯文本，导出只包含这个固定内容。
type DiagnosticReport struct {
	text string // text 由白名单字段构建，排除设备、域名、站点、日志和原始配置。
}

// Text 返回供窗口预览的完整报告。
func (r DiagnosticReport) Text() string { return r.text }

// Save 将预览原文写入只含一个固定条目的新压缩包，拒绝覆盖已有文件。
func (r DiagnosticReport) Save(path string) error {
	if r.text == "" {
		return errors.New("请先完成环境检查")
	}
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	f, err := archive.Create("ANSSL-diagnostics.txt")
	if err != nil {
		return err
	}
	if _, err = f.Write([]byte(r.text)); err != nil {
		return err
	}
	if err = archive.Close(); err != nil {
		return err
	}
	return convert.WriteNew(path, data.Bytes())
}

// Diagnose 由桌面按钮触发，只向固定站点发出匿名 HEAD 请求，不发送报告和账号配置。
func (a *Agent) Diagnose(ctx context.Context) DiagnosticReport {
	a.PollStartup()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	sample := a.environment(ctx)
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://anssl.cn/", nil)
	client := http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if res != nil {
		res.Body.Close()
	}
	sample.Connection = classifyConnection(res, err, time.Now())
	_, s := a.snapshot()
	var service Environment
	if s.StartupEnabled && a.Startup.LastServiceCheck != nil {
		service = a.Startup.LastServiceCheck()
	}
	return buildReport(s, a.Version, sample, service)
}

// safeVersion 只接受发行版本号，拒绝输出被其他程序写入的任意服务描述文本。
func safeVersion(version string) string {
	if len(version) > 0 && len(version) <= 32 && strings.Trim(version, "0123456789.v-") == "" {
		return version
	}
	return "未知"
}

// showCheck 仅输出固定提示，忽略系统返回的具体异常内容。
func showCheck(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// writeEnvironment 在报告中区分机器组件缺失、读取失败和本账号缺少权限。
func writeEnvironment(out *strings.Builder, label string, env Environment) {
	fmt.Fprintf(out, "\n%s\n", label)
	if env.At.IsZero() {
		out.WriteString("暂无采样。请在后台服务接管后再检查。\n")
		return
	}
	fmt.Fprintf(out, "采样 %s · %s\n", env.At.Local().Format(time.DateTime), showCheck(env.Admin, "管理员权限", "普通权限，写入需提权"))
	fmt.Fprintf(out, "PowerShell %s\n", showCheck(env.PowerShell, "可运行", "不可用，请检查系统组件和脚本权限"))
	fmt.Fprintf(out, "证书库 %s\n", showCheck(env.Store, "可读", "读取异常，请检查本地计算机证书库权限"))
	switch {
	case !env.IIS:
		out.WriteString("IIS 未检测到网站服务组件\n")
	case !env.Management:
		out.WriteString("IIS 缺少管理程序集，请安装管理工具\n")
	case !env.Admin:
		out.WriteString("IIS 管理组件存在，绑定检查需提权\n")
	case !env.BindingRead:
		out.WriteString("IIS 绑定不可读，请检查权限和服务状态\n")
	default:
		out.WriteString("IIS 绑定可读\n")
	}
	if env.ProxyError {
		out.WriteString("代理配置异常，请核对进程环境变量\n")
	} else {
		fmt.Fprintf(out, "网络路径 %s\n", showCheck(env.Proxy, "使用代理", "直连"))
	}
	c := env.Connection
	if c.At.IsZero() {
		out.WriteString("网络和系统时间尚未核对\n")
		return
	}
	hint := map[int]string{
		networkOK: "HTTPS 可达", networkDNS: "域名解析失败，请检查 DNS",
		networkTrust:   "TLS 证书不受信任，请检查系统时间和信任根",
		networkTimeout: "网络超时，请检查代理或防火墙", networkDenied: "访问被拒绝，请核对账号与网络访问权限",
		networkHTTP: "服务响应异常，请检查代理与服务状态", networkFailed: "连接失败，请检查网络",
	}[c.Code]
	clock := "缺少服务器时间"
	if c.ClockKnown {
		clock = showCheck(c.Skewed, "偏差超过 5 分钟，请同步系统时钟", "与响应时间相差不超过 5 分钟")
	}
	fmt.Fprintf(out, "网络检查 %s · %s\n时钟 %s\n", c.At.Local().Format(time.DateTime), hint, clock)
}

// buildReport 不使用原始 Events、Message、Code、站点名或请求参数，故障分类只由已知状态映射。
func buildReport(s Snapshot, version string, desktop, service Environment) DiagnosticReport {
	var out strings.Builder
	fmt.Fprintf(&out, "ANSSL %s · Windows %d · %s\n", safeVersion(version), desktop.Build, runtime.GOARCH)
	if s.StartupEnabled {
		fmt.Fprintf(&out, "开机服务 %s · %s\n", safeVersion(s.StartupVersion), showCheck(s.ServiceRunning, "运行中", "未确认运行，请检查服务管理器"))
	}
	owner := s.Runtime.Owner
	if owner != "管理员窗口" && owner != "Windows 服务" {
		owner = "未知"
	}
	fmt.Fprintf(&out, "接单方 %s · 通道%s\n", owner, showCheck(s.Runtime.Connected, "在线", "未确认连接"))
	if !s.Runtime.Started.IsZero() {
		fmt.Fprintf(&out, "接单方启动 %s\n", s.Runtime.Started.Local().Format(time.DateTime))
	}
	switch {
	case !s.Runtime.DeviceKnown:
		out.WriteString("云端设备开关未知，请核对任务通道与客户端版本\n")
	case s.Runtime.DeviceDisabled:
		out.WriteString("云端已停用该设备，请在平台核对设备开关\n")
	default:
		out.WriteString("云端设备已启用\n")
	}
	if !s.Runtime.NextCheck.IsZero() {
		fmt.Fprintf(&out, "下次核验 %s\n", s.Runtime.NextCheck.Local().Format(time.DateTime))
	}
	if !s.Runtime.LastContact.IsZero() {
		fmt.Fprintf(&out, "最近通信 %s\n", s.Runtime.LastContact.Local().Format(time.DateTime))
	}
	fmt.Fprintf(&out, "待核验 %d 项\n", max(len(s.Pending), s.Runtime.Pending))
	if s.ProtectionError != "" {
		out.WriteString("整机记录不可读，请检查文件权限和客户端版本\n")
	}
	writeEnvironment(&out, "桌面进程", desktop)
	if s.StartupEnabled {
		writeEnvironment(&out, "后台服务上次采样", service)
	}
	codes := map[DeploymentState]string{Applied: "applied", Saving: "saving", Restored: "rolled_back", Unconfirmed: "pending", Manual: "manual", Failed: "failed", Closed: "closed"}
	if code, ok := codes[s.Runtime.LastResult]; ok {
		fmt.Fprintf(&out, "最近任务结果 %s\n", code)
	}
	count := 0
	for _, r := range s.Results {
		code, ok := codes[r.State]
		if !ok {
			continue
		}
		if count == 0 {
			out.WriteString("\n最近部署记录\n")
		}
		fmt.Fprintf(&out, "%s  %s  %s\n", r.At.Local().Format(time.DateTime), r.State, code)
		count++
		if count == 20 {
			break
		}
	}
	return DiagnosticReport{text: out.String()}
}
