package platform

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

//go:embed endpoint.ps1
var endpointScript string

// registeredMachine 只操作管理员在本机选择的一个端点。继承现有机器密钥检查和 TLS 校验。
type registeredMachine struct {
	Machine                 // Machine 复用既有 Windows 证书库能力。
	service deploy.Endpoint // service 为不可扩大的固定选择器。
}

// EndpointMachine 只接受本机已有服务。每次重新打开恢复记录时重新核对权限和监听地址。
func (m Machine) EndpointMachine(service deploy.Endpoint) (deploy.Machine, error) {
	normalized, err := service.Normalize()
	if err != nil || normalized != service || !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("请使用管理员权限核对本机服务参数")
	}
	return registeredMachine{Machine: m, service: service}, nil
}

// Trial FTP 不使用 HTTP.sys，不能用另一个协议的验收标记放行私钥。
func (m registeredMachine) Trial(ctx context.Context, id deploy.Identity, der []byte) error {
	if m.service.Kind == deploy.FTPS {
		return checkStoredKey(ctx, id, der)
	}
	return m.Machine.Trial(ctx, id, der)
}

// List 只返回所选端点，失败或多义的结果不能作为空的可写目标。
func (m registeredMachine) List(ctx context.Context) ([]deploy.Binding, error) {
	b, err := m.read(ctx)
	if err != nil {
		return nil, err
	}
	return []deploy.Binding{b}, nil
}

// serviceConfig 只把类型明确的本机参数交给固定管理脚本。写入前脚本复核完整策略。
func (m registeredMachine) serviceConfig(ctx context.Context, b deploy.Binding, next string) (deploy.Binding, error) {
	action := "read"
	if next != "" {
		action = "switch"
	}
	var row deploy.Binding
	arg := map[string]any{"action": action, "service": m.service, "current": b.Hash, "next": next, "store": b.Store, "info": b.Info, "policy": b.Policy}
	if err := invokeScript(ctx, endpointScript, action, arg, &row); err != nil {
		return row, errors.New("无法核对本机服务的独占监听、证书来源或配置写入权限")
	}
	return row, nil
}

// read 同时核对配置来源和 HTTP.sys 有效注册。禁止由通用接口修改 IIS 或 WinRM 控制的证书。
func (m registeredMachine) read(ctx context.Context) (deploy.Binding, error) {
	s := m.service
	var b deploy.Binding
	var err error
	switch s.Kind {
	case deploy.FTPS:
		b, err = m.serviceConfig(ctx, b, "")
	case deploy.WinRM, deploy.HTTPSystem:
		if err = m.excludeIIS(ctx); err != nil {
			return b, err
		}
		active, err := m.registration(ctx, deploy.Binding{}, "")
		if err != nil {
			return b, err
		}
		if s.Kind == deploy.WinRM {
			b, err = m.serviceConfig(ctx, b, "")
			if err != nil || !strings.EqualFold(b.Hash, active.Hash) || !strings.EqualFold(b.Store, active.Store) {
				return b, errors.New("WinRM 监听器与 HTTP.sys 的有效证书不一致")
			}
			b.Policy = active.Policy + "|" + b.Policy
		} else {
			if err = m.excludeWinRM(ctx); err != nil {
				return b, err
			}
			b = active
		}
	default:
		return b, errors.New("未知的服务类型")
	}
	if err != nil {
		return b, err
	}
	b.State, b.KeyState = "Started", "ready"
	b.Service, b.Host, b.IP, b.Port, b.SiteID = s, s.Host, s.IP, s.Port, s.SiteID
	b.BoundHash = b.Hash
	if s.SNI {
		b.Flags = 1
	}
	return b, nil
}

// excludeIIS 使用实际 IIS 配置排除同端口的共享槽，管理组件缺失时停止。
func (m registeredMachine) excludeIIS(ctx context.Context) error {
	items, err := m.Machine.List(ctx)
	if err != nil {
		return err
	}
	s := m.service
	want := deploy.Binding{Host: s.Host, IP: s.IP, Port: s.Port}
	if s.SNI {
		want.Flags = 1
	}
	for _, b := range deploy.Inventory(items) {
		if deploy.SharedSlot(want, b) || b.Port == s.Port && (b.Flags&2 != 0 || b.Flags&1 != 0 && b.Host == "") {
			return errors.New("该监听器归 IIS 管理或存在共享证书槽")
		}
	}
	return nil
}

// excludeWinRM 防止绕过系统的监听器配置直接覆盖 WinRM 的有效注册。
func (m registeredMachine) excludeWinRM(ctx context.Context) error {
	if m.service.Port == 5986 {
		return errors.New("请从 WinRM 专用入口管理 HTTPS 监听器")
	}
	installed, err := installedService("WinRM")
	if err != nil {
		return errors.New("无法确认 WinRM 是否已安装")
	}
	if !installed {
		return nil
	}
	_, err = m.serviceConfig(ctx, deploy.Binding{}, "")
	return err
}

// Switch 最后复核监听器、服务策略和旧证书。通用 HTTP.sys 更新禁止删除后重建。
func (m registeredMachine) Switch(ctx context.Context, b deploy.Binding, next string) error {
	current, err := deploy.Find(ctx, m, b.Ref)
	if err != nil {
		return err
	}
	if !deploy.SameBinding(current, b) || b.Hash != current.Hash {
		return deploy.ErrIISConflict
	}
	if m.service.Kind == deploy.HTTPSystem {
		_, err = m.registration(ctx, b, next)
		return err
	}
	if m.service.Kind == deploy.WinRM {
		_, policy, ok := strings.Cut(b.Policy, "|")
		if !ok {
			return deploy.ErrIISConflict
		}
		b.Policy = policy
	}
	_, err = m.serviceConfig(ctx, b, next)
	return err
}

// httpAddress 仅允许标准 TCP IPv4 与非作用域 IPv6，避免把其他地址结构解释为本机地址。
func httpAddress(raw unsafe.Pointer) (net.IP, int, error) {
	if raw == nil {
		return nil, 0, errors.New("缺少服务地址")
	}
	address := (*windows.RawSockaddrInet4)(raw)
	port := int(bits.ReverseBytes16(address.Port))
	switch address.Family {
	case windows.AF_INET:
		return net.IP(address.Addr[:]), port, nil
	case windows.AF_INET6:
		ip := (*windows.RawSockaddrInet6)(raw)
		if ip.Scope_id == 0 {
			return net.IP(ip.Addr[:]), port, nil
		}
	}
	return nil, 0, errors.New("不支持的 HTTP.sys 地址")
}

// policyDigest 覆盖 HTTP.sys 的客户端证书策略、CTL、吊销缓存和全部注册标志。
func (p *sslParams) policyDigest() string {
	ctl, store := "", ""
	if p.CTL != nil {
		ctl = windows.UTF16PtrToString(p.CTL)
	}
	if p.CTLStore != nil {
		store = windows.UTF16PtrToString(p.CTLStore)
	}
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%d/%d/%d/%d/%s\x00%s", p.CheckMode, p.Freshness, p.RetrievalTimeout, p.Flags, ctl, store)))
}

var errTLSOverlap = errors.New("端口存在集中式证书存储或同名 SNI 注册，请核对实际证书来源")

// excludeOverlap 由持有 HTTP 配置会话的调用方执行，在同一会话内检查集中存储及 SNI 优先级。
func excludeOverlap(ctx context.Context, service deploy.Endpoint) error {
	for i := uint32(0); ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, err := queryRegistration(httpCCS, &sslQuery[sslKeyCCS]{Mode: queryNext, Token: i})
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return err
		}
		_, port, err := httpAddress(unsafe.Pointer(&row.Key.Address))
		if err != nil {
			return err
		}
		if port == service.Port {
			return errTLSOverlap
		}
	}
	// 已明确选择的 SNI 注册由 matchRegistration 按精确名称、端口、应用 ID 复核。
	if service.SNI {
		return nil
	}
	for i := uint32(0); ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, err := queryRegistration(httpSNI, &sslQuery[sslKeySNI]{Mode: queryNext, Token: i})
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return nil
		}
		if err != nil {
			return err
		}
		_, port, err := httpAddress(unsafe.Pointer(&row.Key.Address))
		if err != nil || row.Key.Host == nil {
			return errors.New("无法确认 SNI 服务的监听地址")
		}
		if port == service.Port && service.OverlapsSNI(windows.UTF16PtrToString(row.Key.Host)) {
			return errTLSOverlap
		}
	}
}

// registration 限定查询类型，SNI 主机只用于与系统返回的注册核对。
func (m registeredMachine) registration(ctx context.Context, b deploy.Binding, next string) (deploy.Binding, error) {
	end, err := httpConfigSession()
	if err != nil {
		return deploy.Binding{}, err
	}
	defer end()
	if err = excludeOverlap(ctx, m.service); err != nil {
		return deploy.Binding{}, err
	}
	if m.service.SNI {
		return matchRegistration[sslKeySNI](ctx, httpSNI, m.service, b, next)
	}
	return matchRegistration[sslKeyIP](ctx, httpSSL, m.service, b, next)
}

// matchRegistration 拒绝通配地址和精确地址重叠或应用归属变化。只更新查询得到的同一条记录。
func matchRegistration[K sslKeyIP | sslKeySNI](ctx context.Context, kind uintptr, s deploy.Endpoint, want deploy.Binding, next string) (deploy.Binding, error) {
	var b deploy.Binding
	var selected *sslRegistration[K]
	for i := uint32(0); ; i++ {
		if err := ctx.Err(); err != nil {
			return b, err
		}
		row, err := queryRegistration(kind, &sslQuery[K]{Mode: queryNext, Token: i})
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return b, err
		}
		var addr unsafe.Pointer
		switch key := any(&row.Key).(type) {
		case *sslKeyIP:
			addr = unsafe.Pointer(key.Address)
		case *sslKeySNI:
			if key.Host == nil {
				return b, errors.New("SNI 注册缺少主机名")
			}
			if !strings.EqualFold(strings.TrimSuffix(windows.UTF16PtrToString(key.Host), "."), s.Host) {
				continue
			}
			addr = unsafe.Pointer(&key.Address)
		}
		ip, port, err := httpAddress(addr)
		if err != nil {
			return b, err
		}
		if port != s.Port {
			continue
		}
		if ip.String() != s.IP {
			if s.SNI || ip.IsUnspecified() || net.ParseIP(s.IP).IsUnspecified() {
				return b, errors.New("监听地址存在重叠或映射冲突")
			}
			continue
		}
		if selected != nil || !strings.EqualFold(strings.Trim(row.Params.App.String(), "{}"), s.AppID) {
			return b, errors.New("HTTP.sys 端点重复或应用归属不匹配")
		}
		selected = row
	}
	if selected == nil {
		return b, errors.New("未找到明确登记的本机 HTTP.sys 端点")
	}
	id, err := selected.Params.identity()
	if err != nil {
		return b, err
	}
	b.Site = "HTTP.sys"
	b.Info = net.JoinHostPort(s.IP, strconv.Itoa(s.Port))
	if s.SNI {
		b.Info += "/" + s.Host
	}
	b.Hash, b.Store, b.Policy = id.Hash, id.Store, selected.Params.policyDigest()
	if next == "" {
		return b, nil
	}
	if s.Kind != deploy.HTTPSystem || !s.Matches(want) || !id.Equal(deploy.Identity{Store: want.Store, Hash: want.Hash}) || b.Policy != want.Policy {
		return b, deploy.ErrIISConflict
	}
	update := httpAPI.NewProc("HttpUpdateServiceConfiguration")
	if update.Find() != nil {
		return b, errors.New("系统缺少原子更新 HTTP.sys 的能力")
	}
	digest, err := hex.DecodeString(next)
	if err != nil || len(digest) != 20 {
		return b, deploy.ErrKeyUnavailable
	}
	// 再按完整地址精确查询，避免在枚举后沿用并发变更前的快照。
	current, err := queryRegistration(kind, &sslQuery[K]{Key: selected.Key})
	if err != nil {
		return b, err
	}
	actual, err := current.Params.identity()
	if err != nil || !actual.Equal(id) || current.Params.App != selected.Params.App || current.Params.policyDigest() != b.Policy {
		return b, deploy.ErrIISConflict
	}
	if err = ctx.Err(); err != nil {
		return b, err
	}
	// 复用系统返回的完整参数结构，仅替换指纹，不重置原有访问策略。
	input := *current
	input.Params.Hash = &digest[0]
	status, _, _ := update.Call(0, kind, uintptr(unsafe.Pointer(&input)), unsafe.Sizeof(input), 0)
	runtime.KeepAlive(current)
	runtime.KeepAlive(selected)
	runtime.KeepAlive(digest)
	if status != 0 {
		return b, fmt.Errorf("HTTP.sys 拒绝证书更新: %w", syscall.Errno(status))
	}
	return b, nil
}
