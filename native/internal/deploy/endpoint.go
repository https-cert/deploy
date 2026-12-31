package deploy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"
	"uuid"
)

const (
	FTPS       = "ftps"     // FTPS 仅用于 IIS 的独占加密 FTP 站点。
	HTTPSystem = "http-sys" // HTTPSystem 只更新管理员明确登记的非 IIS 注册。
	WinRM      = "winrm"    // WinRM 只更新已有 HTTPS 监听器的证书。
)

// Endpoint 是本机管理员精确选择的已有端点。用户输入的主机名只用来验证证书。
type Endpoint struct {
	Kind     string `json:"kind"`               // Kind 限定协议类型。
	SiteID   int64  `json:"siteId,omitempty"`   // SiteID 为 FTP 站点 ID。
	AppID    string `json:"appId,omitempty"`    // AppID 必须匹配 HTTP.sys 注册者的完整 GUID。
	Host     string `json:"host"`               // Host 为预期的服务端证书名称，不能包含通配符。
	IP       string `json:"ip"`                 // IP 对应注册 IP，通配监听用 0.0.0.0 或 ::。
	Port     int    `json:"port"`               // Port 只允许显式指定。
	Implicit bool   `json:"implicit,omitempty"` // Implicit 表示一连接就启动 TLS 的 FTPS。
	SNI      bool   `json:"sni,omitempty"`      // SNI 区分 HTTP.sys 的主机名和 IP 注册。
}

// Normalize 把目标归一化并拒绝跨类型参数，只允许在本机真实分配的地址验证。
func (s Endpoint) Normalize() (Endpoint, error) {
	s.Host = canonicalHost(s.Host)
	ip := net.ParseIP(s.IP)
	if ip == nil || ip.IsMulticast() || ip.IsLinkLocalUnicast() || s.Host == "" || s.Port < 1 || s.Port > 65535 {
		return Endpoint{}, errors.New("请选择本机监听地址、端口和证书名称")
	}
	s.IP = ip.String()
	if _, _, err := localListener(Binding{IP: s.IP, Port: s.Port, Host: s.Host}, nil); err != nil {
		return Endpoint{}, err
	}
	switch s.Kind {
	case FTPS:
		if s.SiteID <= 0 || s.AppID != "" || s.SNI || s.Implicit != (s.Port == 990) {
			return Endpoint{}, errors.New("请选择独立的 IIS FTP 站点，990 端口须使用隐式 FTPS")
		}
	case HTTPSystem, WinRM:
		s.AppID = strings.ToLower(s.AppID)
		if len(s.AppID) == 38 && s.AppID[0] == '{' && s.AppID[37] == '}' {
			s.AppID = s.AppID[1:37]
		}
		id, err := uuid.Parse(s.AppID)
		if err != nil || id.String() != s.AppID || s.AppID == "00000000-0000-0000-0000-000000000000" || s.AppID == "4dc3e181-e14b-4a21-b022-59fc669b0914" || s.SiteID != 0 || s.Implicit {
			return Endpoint{}, errors.New("请选择明确登记的非 IIS HTTP.sys 应用标识")
		}
		if s.SNI && (s.Kind == WinRM || net.ParseIP(s.Host) != nil || s.IP != "0.0.0.0") {
			return Endpoint{}, errors.New("HTTP.sys SNI 注册需要主机名和 IPv4 通配地址 0.0.0.0")
		}
	default:
		return Endpoint{}, errors.New("未知的本机服务类型")
	}
	return s, nil
}

// OverlapsSNI 复核相同端口的主机名归属。试绑时 Host 为空，要求整个端口都没有其他注册。
func (s Endpoint) OverlapsSNI(registered string) bool {
	if s.Host == "" {
		return true
	}
	raw, wildcard := strings.CutPrefix(registered, "*.")
	name := canonicalHost(raw)
	if name == "" {
		// 未知的注册格式也不能当作空闲。
		return true
	}
	if wildcard {
		return strings.HasSuffix(s.Host, "."+name)
	}
	return name == s.Host
}

// Matches 验证实测绑定来自所选配置，防止沿用其他端口或另一个应用的授权。
func (s Endpoint) Matches(b Binding) bool {
	if s != b.Service || s.Host == "" || b.Host != s.Host || b.IP != s.IP || b.Port != s.Port || b.Policy == "" || (b.Flags&1 != 0) != s.SNI {
		return false
	}
	switch s.Kind {
	case FTPS:
		return s.SiteID > 0 && b.SiteID == s.SiteID && s.AppID == "" && !s.SNI
	case HTTPSystem, WinRM:
		return s.AppID != "" && s.SiteID == 0 && b.SiteID == 0 && !s.Implicit
	}
	return false
}

// ftpHandshake 仅发送标准 AUTH TLS，从不登录或传输文件。读取上限和连接期限覆盖多行欢迎词。
func ftpHandshake(ctx context.Context, d *tls.Dialer, address string) (tls.ConnectionState, error) {
	work, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := d.NetDialer.DialContext(work, "tcp", address)
	if err != nil {
		return tls.ConnectionState{}, errors.New("无法连接所选本机 FTP 端口")
	}
	defer raw.Close()
	stop := context.AfterFunc(work, func() { _ = raw.Close() })
	defer stop()
	deadline, _ := work.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return tls.ConnectionState{}, err
	}
	input := bufio.NewReader(io.LimitReader(raw, 16<<10))
	reader := textproto.NewReader(input)
	if _, _, err = reader.ReadResponse(220); err != nil {
		return tls.ConnectionState{}, errors.New("未收到 FTP 就绪响应")
	}
	if _, err = io.WriteString(raw, "AUTH TLS\r\n"); err != nil {
		return tls.ConnectionState{}, errors.New("无法请求 FTPS")
	}
	if _, _, err = reader.ReadResponse(234); err != nil || input.Buffered() != 0 {
		return tls.ConnectionState{}, errors.New("FTP 服务未接受 AUTH TLS")
	}
	conn := tls.Client(raw, d.Config)
	if err := conn.HandshakeContext(work); err != nil {
		return tls.ConnectionState{}, errors.New("FTPS 证书或 TLS 握手未通过校验")
	}
	return conn.ConnectionState(), nil
}
