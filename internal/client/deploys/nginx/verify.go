package nginx

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/https-cert/deploy/internal/client/deploys/shared"
	"github.com/https-cert/deploy/internal/config"
)

// probe 只向用户指定的实例地址建立新连接，不解析业务域名或访问公共 CDN。
type probe struct {
	address string // address 是本机配置指定的 IP 和 HTTPS 端口。
	name    string // name 是证书覆盖的具体 SNI 域名，不能是通配符。
}

// newProbe 普通域名直接使用部署域名。未提供匹配的具体主机名时，不猜测泛域名对应的站点。
func newProbe(cfg config.NginxConfig, domain string, leaf *x509.Certificate) *probe {
	if cfg.VerifyAddress == "" {
		return nil
	}
	name := shared.NormalizeCertificateDomain(domain)
	if strings.HasPrefix(name, "*.") {
		name = cfg.VerifyServerName
	}
	if name == "" || strings.Contains(name, "*") || leaf.VerifyHostname(name) != nil {
		return nil
	}
	return &probe{address: cfg.VerifyAddress, name: name}
}

var errMismatch = errors.New("Nginx 返回的证书指纹不匹配")

// handshake 用已校验的叶证书指纹固定对端身份，兼容私有 CA，不依赖系统根证书库。
func (p *probe) handshake(ctx context.Context, leaf *x509.Certificate, restrictKey bool) error {
	ctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	want := sha256.Sum256(leaf.Raw)
	cfg := &tls.Config{
		ServerName:         p.name,
		InsecureSkipVerify: true, // 由 VerifyConnection 严格校验叶证书和 SNI，不接受任意证书。
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != want {
				return errMismatch
			}
			return state.PeerCertificates[0].VerifyHostname(p.name)
		},
	}
	if restrictKey {
		// TLS 1.3 不再按套件区分证书算法；双证书站点可借助 TLS 1.2 定向协商另一张证书。
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		switch leaf.PublicKeyAlgorithm {
		case x509.RSA:
			cfg.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}
		case x509.ECDSA:
			cfg.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
		default:
			return errMismatch
		}
	}
	conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", p.address)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// verify 在平滑切换期间允许短暂返回旧证书，每次均执行新握手，不复用 TLS 会话。
func (p *probe) verify(ctx context.Context, leaf *x509.Certificate, timeout time.Duration) error {
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		err := p.handshake(checkCtx, leaf, false)
		if err == nil {
			return nil
		}
		if errors.Is(err, errMismatch) && p.handshake(checkCtx, leaf, true) == nil {
			return nil
		}
		if checkCtx.Err() == nil || last == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-checkCtx.Done():
			return fmt.Errorf("Nginx TLS 生效验证失败: %w", last)
		case <-time.After(250 * time.Millisecond):
		}
	}
}
