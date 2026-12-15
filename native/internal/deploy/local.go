package deploy

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1" // Windows 和 IIS 使用此指纹定位已安装证书。
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"
)

// FileStore 标识用户目录中的 PEM 副本，绝不映射到系统信任根。
const FileStore = "PEM"

// LiveName 用证书标识的固定摘要生成部署路径。续签后路径不变，云端字符串不会直接成为文件名。
func LiveName(key string) string {
	return fmt.Sprintf("live-%x", sha256.Sum256([]byte(key)))[:37]
}

// Identity 按实际存储和叶证书指纹识别本机副本，域名相同的不同版本必须分开显示。
type Identity struct {
	Store string // Store 是 My、WebHosting 或当前用户的 PEM 目录。
	Hash  string // Hash 为 Windows 使用的十六进制指纹。
}

// Equal 使用 Windows 证书库和指纹的大小写无关标识。
func (id Identity) Equal(other Identity) bool {
	return id.Store != "" && id.Hash != "" && strings.EqualFold(id.Store, other.Store) && strings.EqualFold(id.Hash, other.Hash)
}

// LocalCertificate 只包含公有 X.509 材料和私钥关联标志，不读取密钥值。
type LocalCertificate struct {
	ID        Identity  // ID 可和真实 IIS 绑定及本机部署记录精确比对。
	Name      string    // Name 优先取通用名，缺失时使用 SAN 或序列号。
	Names     []string  // Names 保留域名和 IP 备用名称。
	Issuer    string    // Issuer 为签发机构。
	Algorithm string    // Algorithm 是叶证书公钥算法。
	NotBefore time.Time // NotBefore 为本地时区的生效时刻。
	NotAfter  time.Time // NotAfter 为本地时区的到期时刻。
	HasKey    bool      // HasKey 表示 Windows 私钥关联或受管目录中的私钥文件。
	Active    bool      // Active 表示稳定部署路径仍指向这个文件版本。
	Website   bool      // Website 限制本机移除范围，不管理根、CA、客户端身份或代码签名证书。
	DER       []byte    // DER 仅供用户主动导出公开证书。
}

// LocalInventory 将 Windows 管理控制台、IIS 组件与实际绑定数量分别处理。
type LocalInventory struct {
	Links          map[string]string  // Links 仅含本机活动部署链接名和指纹，不含私钥。
	Items          []LocalCertificate // Items 只来自当前平台显式管理的证书位置。
	Problem        string             // Problem 允许一处证书库读取失败时仍展示另一处可读数据。
	IIS            bool               // IIS 表示存在本机 IIS 工作进程组件。
	Administration bool               // Administration 表示存在读取 IIS 绑定所需的管理程序集。
	Manager        bool               // Manager 表示可启动本机 IIS 管理控制台。
}

// ParseLocal 只解析公开证书，不进行网络校验或按有效期丢弃历史版本。
func ParseLocal(store string, der []byte, hasKey bool) (LocalCertificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return LocalCertificate{}, err
	}
	names := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	first := ""
	if len(names) > 0 {
		first = names[0]
	}
	algorithm := c.PublicKeyAlgorithm.String()
	switch key := c.PublicKey.(type) {
	case *rsa.PublicKey:
		algorithm = fmt.Sprintf("RSA%d", key.N.BitLen())
	case *ecdsa.PublicKey:
		algorithm = fmt.Sprintf("EC%d", key.Curve.Params().BitSize)
	}
	return LocalCertificate{
		ID:   Identity{Store: store, Hash: fmt.Sprintf("%X", sha1.Sum(c.Raw))},
		Name: cmp.Or(c.Subject.CommonName, first, c.Subject.String(), c.SerialNumber.Text(16)), Names: names,
		Issuer: cmp.Or(c.Issuer.CommonName, c.Issuer.String(), "未知"), Algorithm: algorithm,
		NotBefore: c.NotBefore.Local(), NotAfter: c.NotAfter.Local(), HasKey: hasKey, Website: websiteLeaf(c), DER: c.Raw,
	}, nil
}

// websiteLeaf 只识别有明确网站名称的非 CA 证书，明确限制用途时必须允许 TLS 服务器身份验证。
func websiteLeaf(c *x509.Certificate) bool {
	if c == nil || c.IsCA || len(c.DNSNames)+len(c.IPAddresses) == 0 {
		return false
	}
	return len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
}

// ForImport 手动导入公开证书只保存叶证书，不赋予信任。带私钥时仅接受已验证的服务器证书链。
func ForImport(leaf *x509.Certificate, chain []*x509.Certificate, key any, roots *x509.CertPool) (*Bundle, error) {
	if !websiteLeaf(leaf) {
		return nil, fmt.Errorf("请选择包含网站域名或 IP 的 TLS 服务器证书，不支持 CA 或其他用途的证书")
	}
	if key == nil {
		return &Bundle{Leaf: leaf, Hash: fmt.Sprintf("%X", sha1.Sum(leaf.Raw))}, nil
	}
	pool := x509.NewCertPool()
	for _, ca := range chain {
		if ca == nil || !ca.IsCA {
			return nil, fmt.Errorf("证书链中包含无效的中间证书")
		}
		pool.AddCert(ca)
	}
	return checkedBundle(leaf, pool, key, "", roots)
}
