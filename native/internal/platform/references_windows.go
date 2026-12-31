package platform

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	httpAPI        = windows.NewLazySystemDLL("httpapi.dll")
	httpInitialize = httpAPI.NewProc("HttpInitialize")
	httpTerminate  = httpAPI.NewProc("HttpTerminate")
	httpQuery      = httpAPI.NewProc("HttpQueryServiceConfiguration")
)

const (
	httpConfig = 2 // httpConfig 只初始化配置查询，不启动 HTTP 监听器。
	httpSSL    = 1 // httpSSL 对应 HttpServiceConfigSSLCertInfo。
	httpSNI    = 5 // httpSNI 对应 HttpServiceConfigSslSniCertInfo。
	httpCCS    = 6 // httpCCS 对应按端口生效的 HttpServiceConfigSslCcsCertInfo。
	queryNext  = 1 // queryNext 按 Windows 返回的序号枚举已注册证书。
)

// sslParams 与 Windows http.h 的 HTTP_SERVICE_CONFIG_SSL_PARAM 保持 ABI 一致。
type sslParams struct {
	HashSize         uint32       // HashSize 是证书指纹的字节数。
	Hash             *byte        // Hash 指向调用缓冲区中的证书指纹。
	App              windows.GUID // App 是注册者的应用标识。
	Store            *uint16      // Store 为空时 HTTP.sys 使用 MY。
	CheckMode        uint32       // CheckMode 指示客户端证书检查策略。
	Freshness        uint32       // Freshness 是吊销缓存刷新间隔。
	RetrievalTimeout uint32       // RetrievalTimeout 是查询吊销信息的超时。
	CTL              *uint16      // CTL 标记可用的签发者控制列表。
	CTLStore         *uint16      // CTLStore 是控制列表存储。
	Flags            uint32       // Flags 是注册附加标志。
}

// sslKeyIP 是 IP 注册键，IPv4 和 IPv6 的地址均由 Windows 管理。
type sslKeyIP struct {
	Address *windows.RawSockaddrAny // Address 指向 SOCKADDR，枚举时作为输出使用。
}

// sslKeySNI 使用 128 字节、8 字节对齐的 SOCKADDR_STORAGE 保存 IP 和端口。
type sslKeySNI struct {
	Address [16]uint64 // Address 仅在按主机名精确查询时作为输入。
	Host    *uint16    // Host 是 UTF-16 的 SNI 主机名。
}

// sslKeyCCS 对应 HTTP_SERVICE_CONFIG_SSL_CCS_KEY，集中式证书存储按端口登记。
type sslKeyCCS struct {
	Address [16]uint64 // Address 是只含地址和端口的 SOCKADDR_STORAGE。
}

// sslKey 约束 http.h 规定的三种查询布局。集中存储仅检查占用，不参与证书切换。
type sslKey interface {
	sslKeyIP | sslKeySNI | sslKeyCCS
}

// sslQuery 将 HTTP_SERVICE_CONFIG_SSL_QUERY 和 SNI、CCS 查询按各自键大小布局。
type sslQuery[K sslKey] struct {
	Mode  uint32 // Mode 为精确匹配或顺序枚举。
	Key   K      // Key 精确匹配时必须提供完整的注册键。
	Token uint32 // Token 为从零开始的枚举编号。
}

// sslRegistration 是 HttpQueryServiceConfiguration 返回的配置头。
type sslRegistration[K sslKey] struct {
	Key    K         // Key 表示端点。
	Params sslParams // Params 只在原输出缓冲区存活时解引用。
}

// httpConfigSession 限制 API 初始化生命周期。初始化失败时禁止把查询结果当成空列表。
func httpConfigSession() (func(), error) {
	for _, proc := range []*windows.LazyProc{httpInitialize, httpTerminate, httpQuery} {
		if err := proc.Find(); err != nil {
			return nil, err
		}
	}
	if status, _, _ := httpInitialize.Call(1, httpConfig, 0); status != 0 {
		return nil, syscall.Errno(status)
	}
	return func() { httpTerminate.Call(httpConfig, 0) }, nil
}

// queryRegistration 按系统需要的长度分配结果，遇到并发配置变化导致的大小不匹配时拒绝操作。
func queryRegistration[K sslKey](kind uintptr, query *sslQuery[K]) (*sslRegistration[K], error) {
	var size uint32
	status, _, _ := httpQuery.Call(0, kind, uintptr(unsafe.Pointer(query)), unsafe.Sizeof(*query), 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	if syscall.Errno(status) != windows.ERROR_INSUFFICIENT_BUFFER && syscall.Errno(status) != windows.ERROR_MORE_DATA {
		if status == 0 {
			return nil, errors.New("HTTP.sys 配置长度为空")
		}
		return nil, syscall.Errno(status)
	}
	minimum := uint32(unsafe.Sizeof(sslRegistration[K]{}))
	if size < minimum || size > 1<<20 {
		return nil, errors.New("HTTP.sys 配置大小异常")
	}
	buf := make([]byte, size)
	status, _, _ = httpQuery.Call(0, kind, uintptr(unsafe.Pointer(query)), unsafe.Sizeof(*query), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&size)), 0)
	if status != 0 {
		return nil, syscall.Errno(status)
	}
	if size < minimum || size > uint32(len(buf)) {
		return nil, errors.New("HTTP.sys 配置读取不完整")
	}
	return (*sslRegistration[K])(unsafe.Pointer(&buf[0])), nil
}

// identity 只复制 HTTP.sys 的证书标识，不返回系统缓冲区地址。
func (p *sslParams) identity() (deploy.Identity, error) {
	if p.HashSize != 20 || p.Hash == nil {
		return deploy.Identity{}, errors.New("HTTP.sys 存在无法解析的证书指纹")
	}
	id := deploy.Identity{Store: "My", Hash: strings.ToUpper(hex.EncodeToString(unsafe.Slice(p.Hash, p.HashSize)))}
	if p.Store != nil {
		id.Store = windows.UTF16PtrToString(p.Store)
		if id.Store == "" {
			return deploy.Identity{}, errors.New("HTTP.sys 证书库名称为空")
		}
	}
	return id, nil
}

// enumerateSSL 使用官方 API 同时覆盖非 IIS 程序注册的 IP 与 SNI 证书，避免解析本地化命令输出。
func enumerateSSL[K sslKeyIP | sslKeySNI](ctx context.Context, kind uintptr) ([]deploy.Identity, error) {
	var entries []deploy.Identity
	for token := uint32(0); ; token++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item, err := queryRegistration(kind, &sslQuery[K]{Mode: queryNext, Token: token})
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		id, err := item.Params.identity()
		if err != nil {
			return nil, err
		}
		entries = append(entries, id)
	}
}

// installedService 只在系统明确报告服务注册项不存在时返回未安装，拒绝把拒绝访问当成空结果。
func installedService(name string) (bool, error) {
	service, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, service.Close()
}

// httpReferences 同时核对按 IP 与主机名注册的证书，任意一个命名空间失败都中止移除。
func httpReferences(ctx context.Context) ([]deploy.Identity, error) {
	installed, err := installedService("HTTP")
	if err != nil {
		return nil, errors.New("无法核对 HTTP.sys 安装状态")
	}
	if !installed {
		return nil, nil
	}
	end, err := httpConfigSession()
	if err != nil {
		return nil, fmt.Errorf("无法初始化 HTTP.sys 配置查询: %w", err)
	}
	defer end()
	ip, err := enumerateSSL[sslKeyIP](ctx, httpSSL)
	if err != nil {
		return nil, fmt.Errorf("读取 HTTP.sys IP 注册失败: %w", err)
	}
	sni, err := enumerateSSL[sslKeySNI](ctx, httpSNI)
	if err != nil {
		return nil, fmt.Errorf("读取 HTTP.sys SNI 注册失败: %w", err)
	}
	return append(ip, sni...), nil
}

// References 仅核对计算机证书库的外部引用，未安装 IIS FTP 时跳过对应查询。
func (Machine) References(ctx context.Context) ([]deploy.Identity, []deploy.Identity, error) {
	ssl, err := httpReferences(ctx)
	if err != nil {
		return nil, nil, err
	}
	ftpInstalled, err := installedService("FTPSVC")
	if err != nil {
		return nil, nil, errors.New("无法核对 IIS FTP 服务安装状态")
	}
	if !ftpInstalled {
		return ssl, nil, nil
	}
	var ftp []deploy.Identity
	if err = invoke(ctx, "ftp", deploy.Binding{}, "", &ftp); err != nil {
		return nil, nil, fmt.Errorf("无法核对 IIS FTP 证书引用: %w", err)
	}
	return ssl, ftp, nil
}

// availableRegistration 在已打开的 HTTP 配置会话中检查 IP、SNI、集中式证书存储三类注册。
func availableRegistration(ctx context.Context, r deploy.Endpoint) (bool, error) {
	anyAddress := net.ParseIP(r.IP).IsUnspecified()
	for i := uint32(0); ; i++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		item, err := queryRegistration(httpSSL, &sslQuery[sslKeyIP]{Mode: queryNext, Token: i})
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return false, err
		}
		ip, port, err := httpAddress(unsafe.Pointer(item.Key.Address))
		if err != nil {
			return false, err
		}
		if port == r.Port && (ip.IsUnspecified() || anyAddress || ip.String() == r.IP) {
			return false, nil
		}
	}
	err := excludeOverlap(ctx, r)
	if errors.Is(err, errTLSOverlap) {
		return false, nil
	}
	return err == nil, err
}
