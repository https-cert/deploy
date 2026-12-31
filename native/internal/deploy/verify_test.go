package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
)

// TestIDNASharedSlot 在纯内存中对比同一个域名的两种写法，覆盖推荐和共享绑定识别。
func TestIDNASharedSlot(t *testing.T) {
	b, c := testSite(), testSite()
	b.Host, b.Info = "例子.example", "*:443:例子.example"
	c.Host, c.Info, c.SiteID = "xn--fsqu00a.example", "*:443:xn--fsqu00a.example", 2
	r := Inventory([]Binding{b, c})
	cert := openapi.Certificate{Domain: c.Host}
	t.Logf("中文匹配 %v，ASCII 匹配 %v，同时出现时报告共享绑定 %v", Matches(cert, b.Host), Matches(cert, c.Host), r[0].Reason != "" || r[1].Reason != "")
	if !Matches(cert, b.Host) || !Matches(cert, c.Host) || !r[0].Shared || !r[1].Shared || r[0].Ref == r[1].Ref {
		t.Fatal("域名匹配、共享检测或稳定引用错误")
	}
}

// TestDeliveredChain 用两张同名同公钥的中间证书模拟仅证书链更新，校验两版材料后通过真实回环 TLS 验证所见证书链。
func TestDeliveredChain(t *testing.T) {
	// gen 为临时根、中间和站点证书分别生成签名密钥，不访问系统证书库。
	gen := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	rootKey, issuerKey, siteKey := gen(), gen(), gen()
	now := time.Now()
	// issue 为测试证书生成可验证的签名，两个中间证书共享公钥但序列号不同。
	issue := func(serial int64, name string, isCA bool, key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true}
		if isCA {
			template.KeyUsage = x509.KeyUsageCertSign
		} else {
			template.DNSNames = []string{name}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent = template
		}
		raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	root := issue(1, "Test Root", true, rootKey, nil, rootKey)
	oldCA := issue(2, "Test Issuer", true, issuerKey, root, rootKey)
	newCA := issue(3, "Test Issuer", true, issuerKey, root, rootKey)
	b := testSite()
	leaf := issue(4, b.Host, false, siteKey, oldCA, issuerKey)
	raw, err := x509.MarshalPKCS8PrivateKey(siteKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	t.Run("机器密钥签发结果", func(t *testing.T) {
		e := Enrollment{Names: []string{b.Host}}
		e.CSR, err = CreateCSR(e.Names, siteKey)
		if err != nil {
			t.Fatal(err)
		}
		certs := []*x509.Certificate{leaf, oldCA}
		bundle, err := e.IssuedCertificate(certs, roots)
		if err != nil || bundle.Key != nil || len(bundle.Chain) != 1 || len(bundle.Issuers) != 1 {
			t.Fatal("签发结果验证失败", err)
		}
		if _, err = e.IssuedCertificate(certs[:1], roots); err == nil {
			t.Fatal("缺少中间证书仍通过")
		}
		if _, err = e.IssuedCertificate(certs, x509.NewCertPool()); err == nil {
			t.Fatal("未知根仍通过")
		}
		wrongName := issue(5, "wrong.example.org", false, siteKey, oldCA, issuerKey)
		if _, err = e.IssuedCertificate([]*x509.Certificate{wrongName, oldCA}, roots); err == nil {
			t.Fatal("错误 SAN 仍通过")
		}
		invalid := issue(6, b.Host+",", false, siteKey, oldCA, issuerKey)
		if _, err = e.IssuedCertificate([]*x509.Certificate{invalid, oldCA}, roots); err == nil {
			t.Fatal("把签发证书 SAN 中的非法标点当作了输入分隔符")
		}
		e.CSR, err = CreateCSR(e.Names, gen())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.IssuedCertificate(certs, roots); err == nil {
			t.Fatal("错误公钥仍通过")
		}
		e.CSR[len(e.CSR)-1] ^= 1
		if _, err = e.Request(); err == nil {
			t.Fatal("接受了被篡改的申请")
		}
	})
	// version 模拟 ANSSL 服务端按叶证书和中间链顺序生成版本值。
	version := func(ca *x509.Certificate) (openapi.Material, string) {
		digest := sha256.New()
		var full []byte
		for _, cert := range []*x509.Certificate{leaf, ca} {
			digest.Write(cert.Raw)
			full = append(full, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		return openapi.Material{Domain: b.Host, FullChain: string(full), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))}, hex.EncodeToString(digest.Sum(nil))
	}
	m1, v1 := version(oldCA)
	m2, v2 := version(newCA)
	first, err := Parse(m1, v1, b.Host, roots)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Parse(m2, v2, b.Host, roots)
	if err != nil {
		t.Fatal(err)
	}
	if first.Hash != second.Hash || v1 == v2 || len(second.Chain) != 1 || !second.Chain[0].Equal(newCA) {
		t.Fatal("未构成仅中间链变化的输入")
	}

	// newServer 监听随机回环端口，用临时根签发的链完成实际 TLS 握手。
	newServer := func(t *testing.T, selectCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) Binding {
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: selectCert}
		server.StartTLS()
		t.Cleanup(server.Close)
		site := b
		addr := server.Listener.Addr().(*net.TCPAddr)
		site.IP, site.Port = addr.IP.String(), addr.Port
		site.Info = fmt.Sprintf("%s:%d:%s", site.IP, site.Port, site.Host)
		site.Hash, site.BoundHash = first.Hash, first.Hash
		return Inventory([]Binding{site})[0]
	}
	oldChain := &tls.Certificate{Certificate: [][]byte{leaf.Raw, oldCA.Raw}, PrivateKey: siteKey}
	t.Run("叶证书不变但中间链更新", func(t *testing.T) {
		var seen atomic.Int32
		// oldOnly 固定提供旧中间链，两条链都通过本次临时根的信任验证。
		oldOnly := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			seen.Add(1)
			return oldChain, nil
		}
		site := newServer(t, oldOnly)
		dialer, address, err := localListener(site, roots)
		if err != nil {
			t.Fatal(err)
		}
		state, err := handshake(t.Context(), dialer, address)
		observed := observeTLS(state)
		if err != nil || observed.Presented != v1 || observed.Verified != v1 || observed.Presented == v2 || observed.Leaf != issuerDigest(leaf.Raw) {
			t.Fatal("未分开计算送达和信任路径", observed, err)
		}
		seen.Store(0)
		machine := &auditTLSMachine{roots: roots, fakeMachine: &fakeMachine{b: site}}
		_, err = runDeployment(t.Context(), machine, openapi.Target{Kind: "iis", Ref: site.Ref}, m2, v2, site.Hash, roots, nil)
		t.Logf("网站始终发送旧中间证书，实际握手 %d 次，部署调用 %v，部署返回 %v", seen.Load(), machine.calls, err)
		if !errors.Is(err, ErrChainPath) || seen.Load() != 1 || !slices.Equal(machine.calls, []string{"issuers", "verify"}) {
			t.Fatal("同叶证书时未补中间链、重复导入私钥或误报目标链成功")
		}
	})
	t.Run("第四次握手生效", func(t *testing.T) {
		nextKey := gen()
		nextLeaf := issue(5, b.Host, false, nextKey, newCA, issuerKey)
		newChain := &tls.Certificate{Certificate: [][]byte{nextLeaf.Raw, newCA.Raw}, PrivateKey: nextKey}
		var attempts atomic.Int32
		// rotate 在前三次握手返回旧证书，第四次开始返回新证书，隔离机器负载的影响。
		rotate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if attempts.Add(1) <= 3 {
				return oldChain, nil
			}
			return newChain, nil
		}
		site := newServer(t, rotate)
		start := time.Now()
		firstErr := verifyTLS(t.Context(), site, nextLeaf.Raw, second.Issuers, roots)
		elapsed := time.Since(start)
		total := attempts.Load()
		if total != 4 || firstErr != nil || elapsed > verifyTimeout {
			t.Fatal("未在时限内等待第四次握手", firstErr, total, elapsed)
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if err := verifyTLS(canceled, site, nextLeaf.Raw, nil, roots); !errors.Is(err, context.Canceled) || attempts.Load() != 4 {
			t.Fatal("已取消的任务发生握手", err)
		}
	})
}

// auditTLSMachine 保存用例独立的临时根，只将验证替换为真实的 TLS 连接实现。
type auditTLSMachine struct {
	*fakeMachine                // fakeMachine 只操作内存绑定。
	roots        *x509.CertPool // roots 不改写进程或系统信任。
}

// EnsureIssuers 仅记录已确认的中间 CA 补齐动作，不能调用导入私钥路径。
func (m *auditTLSMachine) EnsureIssuers(ctx context.Context, b *Bundle) error {
	if len(b.Chain) != 1 || b.Chain[0].SerialNumber.Int64() != 3 {
		return errors.New("不是目标中间链")
	}
	m.calls = append(m.calls, "issuers")
	return ctx.Err()
}

// VerifyChain 仅通过随机回环端口和独立信任池核对实际送达的链。
func (m *auditTLSMachine) VerifyChain(ctx context.Context, b Binding, der []byte, issuers []string) error {
	m.calls = append(m.calls, "verify")
	return verifyTLS(ctx, b, der, issuers, m.roots)
}

// TestProbeBoundAddress 使用回环自签发站点验证只读巡检不会把收到证书等同于系统信任。
func TestProbeBoundAddress(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	b := Binding{IP: addr.IP.String(), Port: addr.Port, Host: "audit.example.test"}
	observed, err := ProbeTLS(t.Context(), b)
	if err == nil || !expectedLeaf(server.Certificate().Raw, nil, observed.Hash) || observed.Leaf == "" || observed.Verified != "" {
		t.Fatal("受信状态和实际指纹必须分别记录", observed, err)
	}
	b.IP = "192.0.2.254"
	if _, _, err := localListener(b, nil); err == nil {
		t.Fatal("允许连接非本机绑定地址")
	}
	b.IP = "::"
	if _, address, err := localListener(b, nil); err != nil || !strings.HasPrefix(address, "[::1]:") {
		t.Fatal(address, err)
	}
}
