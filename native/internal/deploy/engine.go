// Package deploy 处理计算机证书库、已有 IIS 绑定和显式选定的本机服务。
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
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/https-cert/deploy/native/internal/openapi"
	"golang.org/x/net/idna"
	"software.sslmate.com/src/go-pkcs12"
)

// Binding 是发现时的绑定快照，写入前还会重新比对。
type Binding struct {
	Service   Endpoint `json:",omitzero"`  // Service 仅在管理员用本机命令选择额外服务时填写。
	Policy    string   `json:",omitempty"` // Policy 固定服务配置与所有者，用于避免覆盖并发变更。
	State     string   // State 来自 IIS 站点的实际状态，只有 Started 允许写入。
	KeyState  string   // KeyState 区分仅有指纹、证书缺失和私钥不可用。
	Shared    bool     // Shared 表示该 HTTP.sys 证书槽还有其他使用者。
	SiteID    int64    // SiteID 是 IIS 站点 ID。
	Site      string   // Site 用于显示站点名称。
	Info      string   // Info 是原始 IP:端口:主机名，保留 IPv6 方括号。
	Host      string   // Host 是握手和 SAN 校验使用的主机名。
	IP        string   // IP 是 IIS 监听地址。
	Port      int      // Port 是 HTTPS 监听端口。
	Flags     int      // Flags 保留 SNI 等全部 SSL 标志位。
	Store     string   // Store 是本机证书库名称。
	Hash      string   // Hash 是可用于回滚的 Windows 证书指纹。
	BoundHash string   // BoundHash 保留实际绑定的指纹，即使旧私钥缺失也能准确显示引用。
	Expires   string   // Expires 是当前证书的到期日期。
	Ref       string   // Ref 为与证书版本无关的稳定资源引用。
	Reason    string   // Reason 非空的目标禁止变更。
}

// Inventory 给每条绑定分配稳定引用，并识别实际共享的 HTTP.sys 证书槽。
func Inventory(items []Binding) []Binding {
	for i := range items {
		b := &items[i]
		b.Host = canonicalHost(b.Host)
		b.BoundHash = strings.ToUpper(b.BoundHash)
		b.Shared = false
		b.Reason = ""
		b.Hash = strings.ToUpper(b.Hash)
		// IIS 和 HTTP.sys 可能使用全大写库名。统一为证书库接口接受的形式，同时保持旧 Ref。
		switch {
		case b.Store == "" || strings.EqualFold(b.Store, "My"):
			b.Store = "My"
		case strings.EqualFold(b.Store, "WebHosting"):
			b.Store = "WebHosting"
		}
		b.Ref = fmt.Sprintf("iis-%x", sha256.Sum256(fmt.Appendf(nil, "%d\x00%s\x00%d\x00%s", b.SiteID, b.Info, b.Flags, strings.ToLower(b.Store))))
		if b.Service.Kind != "" {
			b.Ref = fmt.Sprintf("%s-%x", b.Service.Kind, sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%t", b.Ref, b.Host, b.Service.AppID, b.Policy, b.IP, b.Port, b.Service.Implicit)))
		}
		switch {
		case b.Service.Kind != "" && !b.Service.Matches(*b):
			b.Reason = "本机服务绑定或归属与选择不符"
		case b.Flags&2 != 0:
			b.Reason = "集中式证书存储暂不支持"
		case b.Host == "" || strings.Contains(b.Host, "*"):
			b.Reason = "需要明确的绑定主机名"
		case b.SiteID <= 0 && b.Service.Kind == "" || b.Info == "" || b.Port < 1 || b.Port > 65535 || net.ParseIP(b.IP) == nil && b.IP != "*":
			b.Reason = "绑定信息不完整"
		case b.Store != "My" && b.Store != "WebHosting":
			b.Reason = "证书库暂不支持"
		case b.State != "Started":
			b.Reason = "站点已停止或运行状态未知"
		case b.KeyState == "missing":
			b.Reason = "绑定指向的证书不存在"
		case b.KeyState == "no-key":
			b.Reason = "原证书私钥不可用"
		case b.Hash == "" && b.BoundHash == "":
			b.Reason = "绑定缺少证书指纹"
		case len(b.Hash) != 40 || b.BoundHash != "" && b.BoundHash != b.Hash:
			b.Reason = "未找到可回滚的原证书"
		}
	}
	markShared(items)
	return items
}

// bindingSlot 区分按主机名和按 IP 注册的证书，IP 槽另有全端口索引用于通配地址。
type bindingSlot struct {
	port int    // port 是 HTTP.sys 注册端口。
	sni  bool   // sni 为真时只按规范化主机名查找。
	name string // name 是主机名、规范化 IP 或通配符。
}

// slotKey 合并同一 IP 的不同写法，包括 IPv4 映射形式的 IPv6。
func slotKey(b Binding) bindingSlot {
	if b.Flags&1 != 0 {
		return bindingSlot{port: b.Port, sni: true, name: b.Host}
	}
	ip := net.ParseIP(b.IP)
	name := ip.String()
	if b.IP == "*" || ip.IsUnspecified() {
		name = "*"
	}
	return bindingSlot{port: b.Port, name: name}
}

// slotOwners 仅需最后两个命中的下标加一，就能为任一成员找到另一个不同的绑定。
type slotOwners struct {
	latest int // latest 为最后一个成员，0 表示没有。
	prior  int // prior 用于排除当前项自身。
}

// other 返回最后一个与自身不同的成员，顺序与逐对比较时的提示一致。
func (owners slotOwners) other(self int) int {
	if self == owners.latest {
		return owners.prior
	}
	return owners.latest
}

// markShared 两次线性遍历标记共享槽。非 SNI 的通配地址与同端口全部 IP 槽互斥。
func markShared(items []Binding) {
	keys := make([]bindingSlot, len(items))
	slots := make(map[bindingSlot]slotOwners, len(items))
	ports := map[int]slotOwners{}
	for i, b := range items {
		key := slotKey(b)
		keys[i] = key
		slots[key] = slotOwners{latest: i + 1, prior: slots[key].latest}
		if !key.sni {
			ports[key.port] = slotOwners{latest: i + 1, prior: ports[key.port].latest}
		}
	}
	for i, key := range keys {
		other := slots[key].other(i + 1)
		if !key.sni {
			if key.name == "*" {
				other = ports[key.port].other(i + 1)
			} else {
				wildcard := bindingSlot{port: key.port, name: "*"}
				other = max(other, slots[wildcard].latest)
			}
		}
		if other > 0 {
			items[i].Shared = true
			items[i].Reason = "与「" + items[other-1].Site + "」共用 HTTPS 证书绑定"
		}
	}
}

// SharedSlot 区分同一张证书的不同绑定和实际共用的 HTTP.sys 槽。
func SharedSlot(b, c Binding) bool {
	if b.Service.Kind == FTPS || c.Service.Kind == FTPS {
		return b.Service.Kind == c.Service.Kind && b.SiteID != 0 && b.SiteID == c.SiteID
	}
	left, right := slotKey(b), slotKey(c)
	if left.port != right.port || left.sni != right.sni {
		return false
	}
	return left.name == right.name || !left.sni && (left.name == "*" || right.name == "*")
}

// canonicalHost 只规范化逻辑主机名，保留原始 BindingInformation 生成的稳定授权引用。
func canonicalHost(name string) string {
	if name == "" || strings.Contains(name, "*") {
		return ""
	}
	if ip := net.ParseIP(name); ip != nil {
		return ip.String()
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return ""
	}
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if strings.Contains(ascii, "..") || strings.HasSuffix(ascii, ".") {
		return ""
	}
	return ascii
}

// wildIP 判断未限定网卡的地址。
func wildIP(ip string) bool { return ip == "*" || net.ParseIP(ip).IsUnspecified() }

// CertificateName 让列表、详情和下载使用与 IIS 一致的域名规则，只允许完整的最左侧通配符。
func CertificateName(raw string) string {
	suffix, wild := strings.CutPrefix(raw, "*.")
	name := canonicalHost(suffix)
	if !wild {
		return name
	}
	if name == "" || net.ParseIP(name) != nil {
		return ""
	}
	return "*." + name
}

// Matches 只用于推荐，提交前以实际下载的叶证书再校验。
func Matches(cert openapi.Certificate, host string) bool {
	host = canonicalHost(host)
	if host == "" {
		return false
	}
	var names x509.Certificate
	for _, raw := range append([]string{cert.Domain}, cert.Domains...) {
		name := CertificateName(raw)
		if name == "" {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			names.IPAddresses = append(names.IPAddresses, ip)
			continue
		}
		names.DNSNames = append(names.DNSNames, name)
	}
	return names.VerifyHostname(host) == nil
}

// Machine 隔离所有需要 Windows 管理员权限的操作。
type Machine interface {
	// List 读取最新绑定，不依赖 GUI 的旧列表。
	List(context.Context) ([]Binding, error)
	// Import 将密钥和证书链导入计算机存储。
	Import(context.Context, string, *Bundle) error
	// Switch 仅在原始绑定快照仍匹配时更新指纹。
	Switch(context.Context, Binding, string) error
	// Verify 核实指定监听器实际返回的证书，DER 为空时按绑定原指纹核对旧证书。
	Verify(context.Context, Binding, []byte) error
}

// Bundle 只在部署期间持有密钥，不参与序列化。
type Bundle struct {
	Issuers []string            // Issuers 记录下载材料中已验证的中间证书摘要，不包含根证书。
	Leaf    *x509.Certificate   // Leaf 是已校验证书。
	Chain   []*x509.Certificate // Chain 仅含经验证的中间证书。
	Key     any                 // Key 是已匹配的私钥。
	Hash    string              // Hash 是导入 Windows 时使用的指纹。
}

// PFX 生成一次性密码保护的内存证书包，仅含叶证书和对应私钥。
func (b *Bundle) PFX() ([]byte, string, error) {
	password := rand.Text()
	data, err := pkcs12.Modern2023.Encode(b.Key, b.Leaf, nil, password)
	return data, password, err
}

// Parse 校验任务指定的完整链版本、密钥配对、有效期、受信任链、服务器用途和域名。
func Parse(m openapi.Material, expected, host string, roots *x509.CertPool) (*Bundle, error) {
	return ParseVersion(m, openapi.PublicVersion{Chain: expected}, host, roots)
}

// CheckVersion 对照公开版本逐项复算下载的 DER 摘要。仅 TLS 送达链可省略末尾的自签根。
func CheckVersion(chain []*x509.Certificate, expected openapi.PublicVersion) error {
	if len(chain) == 0 {
		return errors.New("下载的证书链为空")
	}
	if expected.Leaf != "" && !strings.EqualFold(issuerDigest(chain[0].Raw), expected.Leaf) {
		return errors.New("下载的叶证书与确认版本不一致，请刷新后重试")
	}
	if expected.Chain != "" && !strings.EqualFold(chainDigest(chain), expected.Chain) {
		return errors.New("证书版本已变化，请重新发起部署")
	}
	if expected.Presented != "" && !strings.EqualFold(chainDigest(withoutRoot(chain)), expected.Presented) {
		return errors.New("下载的证书链与目标 TLS 版本不一致，请刷新后重试")
	}
	return nil
}

// ParseVersion 在使用本机信任库补链前核对云端提供的材料，避免用系统补齐的证书替代下载版本。
func ParseVersion(m openapi.Material, expected openapi.PublicVersion, host string, roots *x509.CertPool) (*Bundle, error) {
	pair, err := tls.X509KeyPair([]byte(m.FullChain), []byte(m.PrivateKey))
	if err != nil {
		return nil, errors.New("证书和私钥无效或不匹配")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA {
		return nil, errors.New("网站证书无效")
	}
	chain := []*x509.Certificate{leaf}
	pool := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		ca, err := x509.ParseCertificate(der)
		if err != nil || !ca.IsCA {
			return nil, errors.New("中间证书无效")
		}
		pool.AddCert(ca)
		chain = append(chain, ca)
	}
	if err := CheckVersion(chain, expected); err != nil {
		return nil, err
	}
	return checkedBundle(leaf, pool, pair.PrivateKey, host, roots, pair.Certificate[1:]...)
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
func checkedBundle(leaf *x509.Certificate, pool *x509.CertPool, key any, host string, roots *x509.CertPool, provided ...[]byte) (*Bundle, error) {
	if err := CheckPair(leaf, key); err != nil {
		return nil, err
	}
	return verifiedPath(leaf, pool, key, host, roots, provided...)
}

// verifiedPath 仅在已核对私钥或已签名 CSR 公钥后调用，返回经过系统信任校验的精确中间链。
func verifiedPath(leaf *x509.Certificate, pool *x509.CertPool, key any, host string, roots *x509.CertPool, provided ...[]byte) (*Bundle, error) {
	if host != "" {
		if host = canonicalHost(host); host == "" {
			return nil, errors.New("站点域名无效")
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: pool})
	if err != nil {
		return nil, errors.New("证书域名、有效期、用途或信任链校验失败")
	}
	// 系统可能同时信任多条路径，优先选择确实包含任务提供的中间证书的完整可信路径。
	for _, chain := range chains {
		if len(chain) < 2 || len(provided) > len(chain)-1 {
			continue
		}
		var issuers []string
		matched := true
		for i, der := range provided {
			if !bytes.Equal(chain[i+1].Raw, der) {
				matched = false
				break
			}
			if i+1 < len(chain)-1 {
				issuers = append(issuers, issuerDigest(der))
			}
		}
		if matched {
			return &Bundle{Leaf: leaf, Chain: chain[1 : len(chain)-1], Issuers: issuers, Key: key, Hash: fmt.Sprintf("%X", sha1.Sum(leaf.Raw))}, nil
		}
	}
	return nil, errors.New("未找到与目标中间证书一致的可信路径，请检查证书链及顺序")
}
