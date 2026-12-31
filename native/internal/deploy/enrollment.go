package deploy

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Enrollment 只持久化本机密钥的随机编号、用户确认的名称和公开请求，私钥始终由 Windows 保管。
type Enrollment struct {
	ID    string    // ID 是为此次申请独立生成的随机标识，不能由文件指定。
	Names []string  // Names 是规范化且去重后的 DNS 列表。
	At    time.Time // At 是管理员发起请求的时间。
	CSR   []byte    // CSR 为空时表示已经预写意图，需在原机器上恢复生成。
}

// nameSeparator 只用于拆分管理员输入。签发结果的每个 SAN 必须是单独的完整名称。
func nameSeparator(r rune) bool {
	return unicode.IsSpace(r) || r == ',' || r == '，' || r == '、'
}

// RequestNames 复用 IIS 的 IDNA 规范化，支持完整左侧通配标签，禁止把地址、URL 或无效标点作为 DNS 名。
func RequestNames(input string) ([]string, error) {
	fields := strings.FieldsFunc(input, nameSeparator)
	if len(fields) == 0 || len(fields) > 100 {
		return nil, errors.New("请填写 1 到 100 个 DNS 名，用空格或逗号分隔")
	}
	names := make([]string, 0, len(fields))
	for _, field := range fields {
		raw, wild := strings.CutPrefix(field, "*.")
		host := canonicalHost(raw)
		if host == "" || strings.HasPrefix(host, ".") || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
			return nil, errors.New("请输入有效的完整域名，仅允许最左侧使用 *. 通配符")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, errors.New("域名标签长度或连字符位置无效")
			}
		}
		if wild {
			host = "*." + host
		}
		if len(host) > 253 {
			return nil, errors.New("域名超过 DNS 长度限制")
		}
		if !slices.Contains(names, host) {
			names = append(names, host)
		}
	}
	return names, nil
}

// CreateCSR 通过机器签名接口生成 PKCS#10，请求中仅包含 DNS、公开密钥和签名。
func CreateCSR(names []string, signer crypto.Signer) ([]byte, error) {
	canonical, err := RequestNames(strings.Join(names, ","))
	if err != nil || signer == nil || !slices.Equal(canonical, names) {
		return nil, errors.New("请重新核对申请域名和本机密钥")
	}
	template := &x509.CertificateRequest{DNSNames: names, SignatureAlgorithm: x509.ECDSAWithSHA256}
	if len(names[0]) <= 64 {
		template.Subject.CommonName = names[0]
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		return nil, errors.New("机器密钥未能签署证书请求")
	}
	return der, nil
}

// Request 校验保存的签名和完整名称集合，拒绝把其他申请的结果装到当前容器。
func (e Enrollment) Request() (*x509.CertificateRequest, error) {
	req, err := x509.ParseCertificateRequest(e.CSR)
	if err != nil || req.CheckSignature() != nil || req.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		len(req.DNSNames) == 0 || !slices.Equal(req.DNSNames, e.Names) || len(req.IPAddresses)+len(req.EmailAddresses)+len(req.URIs) != 0 {
		return nil, errors.New("本机证书请求缺失或校验失败，请重新核对申请")
	}
	return req, nil
}

// IssuedCertificate 在预览及安装前核对原请求公钥、全部 DNS 名、用途、证书链顺序和系统信任。
func (e Enrollment) IssuedCertificate(certs []*x509.Certificate, roots *x509.CertPool) (*Bundle, error) {
	req, err := e.Request()
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 || !websiteLeaf(certs[0]) {
		return nil, errors.New("请选择签发的网站证书和中间证书链")
	}
	leaf := certs[0]
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) {
		return nil, errors.New("签发证书的公钥与本机 CSR 不匹配")
	}
	for _, name := range leaf.DNSNames {
		if strings.IndexFunc(name, nameSeparator) >= 0 {
			return nil, errors.New("签发证书包含无效的 DNS 名称")
		}
	}
	names, err := RequestNames(strings.Join(leaf.DNSNames, ","))
	if err != nil || len(leaf.DNSNames) != len(names) || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 ||
		!slices.Equal(slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(e.Names))) {
		return nil, errors.New("签发证书的名称与本机申请不一致，请核对完整 SAN 列表")
	}
	pool := x509.NewCertPool()
	var provided [][]byte
	for _, ca := range certs[1:] {
		if ca == nil || !ca.IsCA {
			return nil, errors.New("请按网站证书、中间证书的顺序提供公开链")
		}
		pool.AddCert(ca)
		provided = append(provided, ca.Raw)
	}
	b, err := verifiedPath(leaf, pool, nil, "", roots, provided...)
	if err != nil || len(b.Chain) > len(provided) {
		return nil, errors.New("请核对有效期、服务器用途和系统信任，并提供完整的中间证书链")
	}
	return b, nil
}
