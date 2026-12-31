package deploy

import (
	"bytes"
	"context"
	"crypto/sha1" // 仅用于比对 Windows 证书库现有的 SHA-1 指纹。
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

const verifyTimeout = 15 * time.Second
const verifyInterval = 500 * time.Millisecond

// VerifyTLS 只连接本机绑定 IP 和原端口，校验主机名、用途、有效期和系统信任链。
func VerifyTLS(ctx context.Context, b Binding, der []byte) error {
	return verifyTLS(ctx, b, der, nil, nil)
}

// localListener 限定连接到本机地址。绑定中的域名仅用于 SNI，不能触发对公网地址的探测。
func localListener(b Binding, roots *x509.CertPool) (*tls.Dialer, string, error) {
	host := canonicalHost(b.Host)
	if host == "" {
		return nil, "", errors.New("本机核验缺少网站域名")
	}
	ip := b.IP
	if wildIP(ip) {
		ip = "127.0.0.1"
		if b.IP == "::" {
			ip = "::1"
		}
	}
	addr := net.ParseIP(ip)
	if addr == nil || b.Port < 1 || b.Port > 65535 {
		return nil, "", errors.New("绑定监听地址无效")
	}
	if !addr.IsLoopback() {
		addrs, err := net.InterfaceAddrs()
		local := false
		for _, iface := range addrs {
			if network, ok := iface.(*net.IPNet); ok && network.IP.Equal(addr) {
				local = true
				break
			}
		}
		if err != nil || !local {
			return nil, "", errors.New("绑定地址未分配给本机网卡")
		}
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return &d, net.JoinHostPort(ip, strconv.Itoa(b.Port)), nil
}

// handshake 在系统验证失败时也返回已收到的公开证书，调用方必须同时判断验证错误。
func handshake(ctx context.Context, d *tls.Dialer, address string) (tls.ConnectionState, error) {
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) && len(verify.UnverifiedCertificates) > 0 {
			if !time.Now().Before(verify.UnverifiedCertificates[0].NotAfter) {
				return tls.ConnectionState{PeerCertificates: verify.UnverifiedCertificates}, errors.New("该证书已过期")
			}
			return tls.ConnectionState{PeerCertificates: verify.UnverifiedCertificates}, errors.New("有效期、域名或信任链校验失败")
		}
		return tls.ConnectionState{}, errors.New("无法与本机监听器完成受信任的 TLS 握手")
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

// TLSObservation 分别记录 IIS 定位指纹、实际传输的 DER 摘要和系统选择的可信路径。
type TLSObservation struct {
	Hash      string // Hash 为叶证书的 Windows 定位指纹。
	Leaf      string // Leaf 是 SHA-256 叶证书摘要。
	Presented string // Presented 只计算服务端实际发送的证书，省略可选的末尾自签根。
	Verified  string // Verified 为系统构建的首条有效路径，握手不可信时为空。
}

// withoutRoot 只省略末尾自签根，交叉签发的证书即使名称相同也属于中间链。
func withoutRoot(chain []*x509.Certificate) []*x509.Certificate {
	if len(chain) > 0 {
		root := chain[len(chain)-1]
		if root.IsCA && bytes.Equal(root.RawIssuer, root.RawSubject) && root.CheckSignatureFrom(root) == nil {
			return chain[:len(chain)-1]
		}
	}
	return chain
}

// chainDigest 按 OpenAPI 约定的 DER 顺序计算摘要，由调用方决定是否计入自签根。
func chainDigest(chain []*x509.Certificate) string {
	if len(chain) == 0 {
		return ""
	}
	h := sha256.New()
	for _, cert := range chain {
		h.Write(cert.Raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// observeTLS 即使信任检查失败，仍保留已收到的公开证书摘要用于本机对照。
func observeTLS(state tls.ConnectionState) TLSObservation {
	peers := state.PeerCertificates
	if len(peers) == 0 {
		return TLSObservation{}
	}
	sum := sha1.Sum(peers[0].Raw)
	result := TLSObservation{Hash: strings.ToUpper(hex.EncodeToString(sum[:])), Leaf: issuerDigest(peers[0].Raw), Presented: chainDigest(withoutRoot(peers))}
	if len(state.VerifiedChains) > 0 {
		result.Verified = chainDigest(withoutRoot(state.VerifiedChains[0]))
	}
	return result
}

// ProbeTLS 在原本机监听器上只握手一次，独立报告送达的路径和系统信任结果。
func ProbeTLS(ctx context.Context, b Binding) (TLSObservation, error) {
	d, address, err := localListener(b, nil)
	if err != nil {
		return TLSObservation{}, err
	}
	state, err := handshake(ctx, d, address)
	return observeTLS(state), err
}

// verifyTLS 限制每次连接及整个核验过程。测试通过独立信任池连接回环端口。
func verifyTLS(parent context.Context, b Binding, der []byte, issuers []string, roots *x509.CertPool) error {
	if len(der) == 0 && len(b.Hash) != 40 {
		return errors.New("本机核验缺少预期证书")
	}
	d, address, err := localListener(b, roots)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, verifyTimeout)
	defer cancel()
	var last = errors.New("本机 TLS 握手未返回预期证书")
	for ctx.Err() == nil {
		var state tls.ConnectionState
		var err error
		if b.Service.Kind == FTPS && !b.Service.Implicit {
			state, err = ftpHandshake(ctx, d, address)
		} else {
			state, err = handshake(ctx, d, address)
		}
		peers := state.PeerCertificates
		if len(peers) > 0 && expectedLeaf(peers[0].Raw, der, b.Hash) {
			if err != nil {
				return errors.New("已收到预期证书，但" + err.Error())
			}
			return matchIssuers(peers[1:], issuers)
		}
		if len(peers) == 0 && err != nil {
			last = err
		} else {
			last = errors.New("本机 TLS 仍在返回其他证书")
		}
		deadline, _ := ctx.Deadline()
		if time.Until(deadline) <= verifyInterval {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(verifyInterval):
		}
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	return last
}

// expectedLeaf 新证书精确比较原始 DER。核对旧证书时使用与 IIS 相同的存储指纹。
func expectedLeaf(actual, der []byte, hash string) bool {
	if len(der) != 0 {
		return bytes.Equal(actual, der)
	}
	sum := sha1.Sum(actual)
	return strings.EqualFold(hex.EncodeToString(sum[:]), hash)
}

// VerifyChainTLS 保持正常的系统信任校验，再核对握手中实际提供的中间链。
func VerifyChainTLS(ctx context.Context, b Binding, leaf []byte, issuers []string) error {
	return verifyTLS(ctx, b, leaf, issuers, nil)
}

// issuerDigest 只对公开证书 DER 计算摘要，保留证书链顺序。
func issuerDigest(der []byte) string {
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:])
}

// matchIssuers 将实际发送的中间证书和任务指定的路径分开核对。
func matchIssuers(peers []*x509.Certificate, expected []string) error {
	if len(expected) == 0 {
		return nil
	}
	peers = withoutRoot(peers)
	if len(peers) != len(expected) {
		return ErrChainPath
	}
	for i, hash := range expected {
		if issuerDigest(peers[i].Raw) != hash {
			return ErrChainPath
		}
	}
	return nil
}

// ErrChainPath 表示新叶证书可信，但服务器发送的中间证书与任务不完全相同。
var ErrChainPath = errors.New("网站叶证书有效，实际发送的中间证书与目标链不一致")
