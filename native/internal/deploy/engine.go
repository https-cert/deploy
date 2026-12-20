// Package deploy 只处理本机已有的 IIS HTTPS 绑定和计算机证书库。
package deploy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha1" // IIS 的 CertificateHash 使用 Windows SHA-1 指纹。
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
	"software.sslmate.com/src/go-pkcs12"
)

// Binding 是发现时的绑定快照，写入前还会重新比对。
type Binding struct {
	SiteID    int64  // SiteID 是 IIS 站点 ID。
	Site      string // Site 用于显示站点名称。
	Info      string // Info 是原始 IP:端口:主机名，保留 IPv6 方括号。
	Host      string // Host 是握手和 SAN 校验使用的主机名。
	IP        string // IP 是 IIS 监听地址。
	Port      int    // Port 是 HTTPS 监听端口。
	Flags     int    // Flags 保留 SNI 等全部 SSL 标志位。
	Store     string // Store 是本机证书库名称。
	Hash      string // Hash 是可用于回滚的 Windows 证书指纹。
	BoundHash string // BoundHash 保留实际绑定的指纹，即使旧私钥缺失也能准确显示引用。
	Expires   string // Expires 是当前证书的到期日期。
	Ref       string // Ref 为与证书版本无关的稳定资源引用。
	Reason    string // Reason 非空的目标禁止变更。
}

// Inventory 给每条绑定分配稳定引用，并识别实际共享的 HTTP.sys 证书槽。
func Inventory(items []Binding) []Binding {
	for i := range items {
		b := &items[i]
		b.Host = strings.TrimSuffix(strings.ToLower(b.Host), ".")
		b.Hash = strings.ToUpper(b.Hash)
		if b.Store == "" {
			b.Store = "My"
		}
		b.Ref = fmt.Sprintf("iis-%x", sha256.Sum256(fmt.Appendf(nil, "%d\x00%s\x00%d\x00%s", b.SiteID, b.Info, b.Flags, strings.ToLower(b.Store))))
		switch {
		case b.Flags&2 != 0:
			b.Reason = "集中式证书存储暂不支持"
		case b.Host == "" || strings.Contains(b.Host, "*"):
			b.Reason = "需要明确的绑定主机名"
		case b.SiteID <= 0 || b.Info == "" || b.Port < 1 || b.Port > 65535 || net.ParseIP(b.IP) == nil && b.IP != "*":
			b.Reason = "绑定信息不完整"
		case !strings.EqualFold(b.Store, "My") && !strings.EqualFold(b.Store, "WebHosting"):
			b.Reason = "证书库暂不支持"
		case len(b.Hash) != 40:
			b.Reason = "未找到可回滚的原证书"
		}
	}
	for i, b := range items {
		for j, c := range items[:i] {
			if b.Port != c.Port || b.Flags&1 != c.Flags&1 {
				continue
			}
			if b.Flags&1 != 0 && b.Host == c.Host || b.Flags&1 == 0 && (wildIP(b.IP) || wildIP(c.IP) || b.IP == c.IP) {
				items[i].Reason = "与「" + c.Site + "」共用 HTTPS 证书绑定"
				items[j].Reason = "与「" + b.Site + "」共用 HTTPS 证书绑定"
			}
		}
	}
	return items
}

// wildIP 判断未限定网卡的地址。
func wildIP(ip string) bool { return ip == "*" || net.ParseIP(ip).IsUnspecified() }

// Matches 只用于推荐，提交前以实际下载的叶证书再校验。
func Matches(cert openapi.Certificate, host string) bool {
	names := append([]string{cert.Domain}, cert.Domains...)
	return host != "" && (&x509.Certificate{DNSNames: names}).VerifyHostname(host) == nil
}

// Machine 隔离所有需要 Windows 管理员权限的操作。
type Machine interface {
	// List 读取最新绑定，不依赖 GUI 的旧列表。
	List(context.Context) ([]Binding, error)
	// Import 将密钥和证书链导入计算机存储。
	Import(context.Context, string, *Bundle) error
	// Switch 仅在原始绑定快照仍匹配时更新指纹。
	Switch(context.Context, Binding, string) error
	// Verify 直接访问本机指定监听器，验证 TLS 实际返回的证书。
	Verify(context.Context, Binding, []byte) error
}

// Bundle 只在部署期间持有密钥，不参与序列化。
type Bundle struct {
	Leaf  *x509.Certificate   // Leaf 是已校验证书。
	Chain []*x509.Certificate // Chain 仅含经验证的中间证书。
	Key   any                 // Key 是已匹配的私钥。
	Hash  string              // Hash 是导入 Windows 时使用的指纹。
}

// PFX 生成一次性密码保护的内存证书包，仅含叶证书和对应私钥。
func (b *Bundle) PFX() ([]byte, string, error) {
	password := rand.Text()
	data, err := pkcs12.Modern2023.Encode(b.Key, b.Leaf, nil, password)
	return data, password, err
}

// Parse 校验任务指定的完整链版本、密钥配对、有效期、受信任链、服务器用途和域名。
func Parse(m openapi.Material, expected, host string, roots *x509.CertPool) (*Bundle, error) {
	pair, err := tls.X509KeyPair([]byte(m.FullChain), []byte(m.PrivateKey))
	if err != nil {
		return nil, errors.New("证书和私钥无效或不匹配")
	}
	digest := sha256.New()
	pool := x509.NewCertPool()
	for i, der := range pair.Certificate {
		digest.Write(der)
		if i > 0 {
			ca, err := x509.ParseCertificate(der)
			if err != nil || !ca.IsCA {
				return nil, errors.New("中间证书无效")
			}
			pool.AddCert(ca)
		}
	}
	if expected != "" && !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), expected) {
		return nil, errors.New("证书版本已变化，请重新发起部署")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA {
		return nil, errors.New("网站证书无效")
	}
	return checkedBundle(leaf, pool, pair.PrivateKey, host, roots)
}

// CheckPair 校验实际叶证书与私钥的公钥相同，写入受管文件之前再核对一次。
func CheckPair(leaf *x509.Certificate, key any) error {
	signer, ok := key.(crypto.Signer)
	if !ok || leaf == nil || leaf.IsCA {
		return errors.New("需要有效的网站证书和私钥")
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(pub, leaf.RawSubjectPublicKeyInfo) {
		return errors.New("私钥与所选证书不匹配")
	}
	return nil
}

// checkedBundle 统一云端部署和手动导入的叶证书用途、私钥配对和信任路径校验。
func checkedBundle(leaf *x509.Certificate, pool *x509.CertPool, key any, host string, roots *x509.CertPool) (*Bundle, error) {
	if err := CheckPair(leaf, key); err != nil {
		return nil, err
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: pool})
	if err != nil {
		return nil, errors.New("证书域名、有效期、用途或信任链校验失败")
	}
	if len(chains[0]) < 2 {
		return nil, errors.New("不支持自签名叶证书")
	}
	return &Bundle{Leaf: leaf, Chain: chains[0][1 : len(chains[0])-1], Key: key, Hash: fmt.Sprintf("%X", sha1.Sum(leaf.Raw))}, nil
}

// Find 确保每次执行都解析到唯一且可变更的当前绑定。
func Find(ctx context.Context, m Machine, ref string) (Binding, error) {
	items, err := m.List(ctx)
	if err != nil {
		return Binding{}, err
	}
	for _, b := range Inventory(items) {
		if b.Ref == ref {
			if b.Reason != "" {
				return Binding{}, errors.New(b.Reason)
			}
			return b, nil
		}
	}
	return Binding{}, errors.New("IIS 绑定已改变或不存在，请重新授权")
}

// StageIIS 在任何系统写入前记录已验证的旧绑定和新证书，不向记录层传递私钥。
type StageIIS func(Binding, Identity, []byte) error

// ErrIISUnconfirmed 表示切换后无法确认是否恢复旧绑定，调用方必须保留预写记录供后续核对。
var ErrIISUnconfirmed = errors.New("无法确认 IIS 最终绑定，请检查站点")

// Deploy 串行调用。expectedHash 非空时必须与授权时或上次成功部署后的指纹匹配。
func Deploy(ctx context.Context, m Machine, target openapi.Target, material openapi.Material, version, expectedHash string, roots *x509.CertPool, stage StageIIS) (Identity, error) {
	b := Binding{Store: "My"}
	var err error
	switch target.Kind {
	case "iis":
		b, err = Find(ctx, m, target.Ref)
		if err != nil {
			return Identity{}, err
		}
	case "store":
		if target.Ref != "" {
			return Identity{}, errors.New("证书库目标不能指定资源引用")
		}
	default:
		return Identity{}, errors.New("不支持的部署类型")
	}
	bundle, err := Parse(material, version, b.Host, roots)
	if err != nil {
		return Identity{}, err
	}
	result := Identity{Store: b.Store, Hash: bundle.Hash}
	// 即使其他人刚好换成同一张证书，也不能把这次手动变更当作已授权的重复部署。
	if expectedHash != "" && !strings.EqualFold(b.Hash, expectedHash) {
		return Identity{}, errors.New("IIS 证书已被手动更换，请在本机重新授权")
	}
	if b.Hash == bundle.Hash {
		return result, m.Verify(ctx, b, bundle.Leaf.Raw)
	}
	if target.Kind == "iis" && stage != nil {
		if err := stage(b, result, bundle.Leaf.Raw); err != nil {
			return Identity{}, err
		}
	}
	if err = m.Import(ctx, b.Store, bundle); err != nil {
		return Identity{}, err
	}
	if target.Kind == "store" {
		return result, nil
	}
	err = m.Switch(ctx, b, bundle.Hash)
	if err == nil {
		err = m.Verify(ctx, b, bundle.Leaf.Raw)
	}
	if err == nil {
		return result, nil
	}
	// 写请求超时也可能已经生效。使用独立上下文，避免断线取消回滚；只恢复本次写入的值。
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	current, check := Find(rollback, m, b.Ref)
	if check != nil {
		return Identity{}, fmt.Errorf("%w，%w", err, ErrIISUnconfirmed)
	}
	if current.Hash == b.Hash {
		return Identity{}, fmt.Errorf("%w，原证书仍在使用", err)
	}
	if current.Hash != bundle.Hash {
		return Identity{}, fmt.Errorf("%w，绑定又被修改，已停止回滚", err)
	}
	if m.Switch(rollback, current, b.Hash) != nil {
		return Identity{}, fmt.Errorf("%w，回滚失败，%w", err, ErrIISUnconfirmed)
	}
	restored, e := Find(rollback, m, b.Ref)
	if e != nil || restored.Hash != b.Hash {
		return Identity{}, fmt.Errorf("%w，已尝试回滚，%w", err, ErrIISUnconfirmed)
	}
	return Identity{}, fmt.Errorf("%w，已恢复原绑定", err)
}

// VerifyTLS 直连本机，使用目标主机名验证系统信任链和 SNI，不经过公网 CDN。
func VerifyTLS(ctx context.Context, b Binding, der []byte) error {
	ip := b.IP
	if wildIP(ip) {
		ip = "127.0.0.1"
		if b.IP == "::" {
			ip = "::1"
		}
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{ServerName: b.Host, MinVersion: tls.VersionTLS12}}
	for range 3 {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(b.Port)))
		if err == nil {
			state := conn.(*tls.Conn).ConnectionState()
			conn.Close()
			if len(state.PeerCertificates) > 0 && sha256.Sum256(state.PeerCertificates[0].Raw) == sha256.Sum256(der) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	return errors.New("本机 TLS 握手未返回预期证书")
}
