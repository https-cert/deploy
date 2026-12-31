package deploy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/net/dns/dnsmessage"
)

// pebbleLab 只运行于测试二进制，每个测试 CA 独占临时 HTTPS、挑战和 DNS 端口。
type pebbleLab struct {
	client  *acme.Client   // client 只信任这次启动的测试服务。
	roots   *x509.CertPool // roots 只用于验证测试订单签发的证书。
	control string         // control 是独立挑战服务器的回环地址。
	dns     string         // dns 为测试专用的 DNS 监听地址。
	http    string         // http 是 HTTP-01 测试监听地址。
}

// labKey 为测试服务、临时 ACME 账户和每笔 CSR 分别生成新密钥。
func labKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// startLab 限制所有监听器使用 IPv4 回环，显式开启真实挑战校验，不借用系统 DNS 或用户信任库。
func startLab(t *testing.T, bin string) pebbleLab {
	t.Helper()
	dir := t.TempDir()
	var ports []net.Listener
	for range 5 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, l)
		defer l.Close()
	}
	api, management := ports[0].Addr().String(), ports[1].Addr().String()
	lab := pebbleLab{control: "http://" + ports[2].Addr().String(), dns: ports[3].Addr().String(), http: "http://" + ports[4].Addr().String(), roots: x509.NewCertPool()}
	key := labKey(t)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(serverCert)
	material, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(material)
	cfg, err := json.Marshal(map[string]any{"pebble": map[string]any{"listenAddress": api, "managementListenAddress": management, "certificate": "test.pem", "privateKey": "test.key", "httpPort": ports[4].Addr().(*net.TCPAddr).Port, "tlsPort": 0, "keyAlgorithm": "ecdsa", "retryAfter": map[string]int{"authz": 1, "order": 1}, "profiles": map[string]any{"default": map[string]any{"description": "local", "validityPeriod": 7776000}}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"test.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"test.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: material}),
		"lab.json": cfg,
	} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range ports {
		if err = l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// launch 只启动明示目录下的两个 Pebble 工具，测试结束后关闭全部进程。
	launch := func(name string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), filepath.Join(bin, name), args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PEBBLE_VA_ALWAYS_VALID=", "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	launch("pebble-challtestsrv", "-management", ports[2].Addr().String(), "-dnsserver", lab.dns, "-defaultIPv6=", "-http01", ports[4].Addr().String(), "-https01=", "-tlsalpn01=", "-doh=")
	launch("pebble", "-config", "lab.json", "-dnsserver", lab.dns)
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, Timeout: 4 * time.Second}
	t.Cleanup(httpClient.CloseIdleConnections)
	lab.client = &acme.Client{DirectoryURL: "https://" + api + "/dir", Key: labKey(t), HTTPClient: httpClient}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+management+"/roots/0", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := httpClient.Do(req)
		if err == nil {
			root, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || !lab.roots.AppendCertsFromPEM(root) {
				t.Fatal("无法读取本地测试 CA 的公开根证书", res.StatusCode, err)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("本地测试 CA 未启动", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := lab.client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	return lab
}

// controlChallenge 仅修改本轮创建的独立测试服务器的记录，不连接外部 DNS 服务。
func (lab pebbleLab) controlChallenge(t *testing.T, action string, body map[string]string) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res, err := lab.client.HTTPClient.Post(lab.control+action, "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("挑战操作失败", action, res.StatusCode)
	}
}

// prove 使用正式 ACME 客户端库完成一次 HTTP-01 或 DNS-01，并验证挑战已清理。
func (lab pebbleLab) prove(t *testing.T, ctx context.Context, url, kind string) {
	t.Helper()
	az, err := lab.client.GetAuthorization(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	var test *acme.Challenge
	for _, ch := range az.Challenges {
		if ch.Type == kind {
			test = ch
			break
		}
	}
	if test == nil {
		t.Fatal("未提供所选挑战", kind)
	}
	if kind == "dns-01" {
		key := "_acme-challenge." + az.Identifier.Value + "."
		value, err := lab.client.DNS01ChallengeRecord(test.Token)
		if err != nil {
			t.Fatal(err)
		}
		lab.controlChallenge(t, "/set-txt", map[string]string{"host": key, "value": value})
		defer func() {
			lab.controlChallenge(t, "/clear-txt", map[string]string{"host": key})
			lab.checkTXT(t, key, "")
		}()
		lab.checkTXT(t, key, value)
	} else {
		content, err := lab.client.HTTP01ChallengeResponse(test.Token)
		if err != nil {
			t.Fatal(err)
		}
		lab.controlChallenge(t, "/add-http01", map[string]string{"token": test.Token, "content": content})
		defer func() {
			lab.controlChallenge(t, "/del-http01", map[string]string{"token": test.Token})
			res, err := lab.client.HTTPClient.Get(lab.http + lab.client.HTTP01ChallengePath(test.Token))
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			after, err := io.ReadAll(io.LimitReader(res.Body, 4096))
			if err != nil || bytes.Contains(after, []byte(content)) {
				t.Error("HTTP-01 清理未确认", err)
			}
		}()
	}
	if _, err = lab.client.Accept(ctx, test); err != nil {
		t.Fatal(err)
	}
	if _, err = lab.client.WaitAuthorization(ctx, url); err != nil {
		t.Fatal(err)
	}
}

// checkTXT 直接读取测试 DNS 的应答。该夹具对空结果返回无答案的成功报文，系统解析器可能将其视为转介。
func (lab pebbleLab) checkTXT(t *testing.T, key, expected string) {
	t.Helper()
	name, err := dnsmessage.NewName(key)
	if err != nil {
		t.Fatal(err)
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 92}, Questions: []dnsmessage.Question{question}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("udp4", lab.dns, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	var msg dnsmessage.Message
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if err = msg.Unpack(buf[:n]); err != nil || !msg.Response || msg.Truncated || msg.ID != q.ID || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 || msg.Questions[0] != question {
		t.Fatal("本地测试 DNS 应答异常", err)
	}
	if expected == "" {
		if len(msg.Answers) != 0 {
			t.Fatal("TXT 挑战未清理")
		}
		return
	}
	if len(msg.Answers) != 1 {
		t.Fatal("TXT 挑战记录数异常")
	}
	record, ok := msg.Answers[0].Body.(*dnsmessage.TXTResource)
	if !ok || strings.Join(record.TXT, "") != expected {
		t.Fatal("TXT 挑战不一致")
	}
}

// TestStandalonePebble 通过 ANSSL_TEST_PEBBLE_BIN 显式启用两个隔离测试 CA，检查真实签发、泛域名、跨 CA 信任和命名一致性。
func TestStandalonePebble(t *testing.T) {
	bin := os.Getenv("ANSSL_TEST_PEBBLE_BIN")
	if bin == "" {
		t.Skip("需要本地 Pebble 和 pebble-challtestsrv 可执行文件目录")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("请指定 Pebble 所在绝对路径")
	}
	var previous *x509.CertPool
	for _, kind := range []string{"http-01", "dns-01"} {
		t.Run(kind, func(t *testing.T) {
			lab := startLab(t, bin)
			names := []string{"node.anssl.test"}
			if kind == "dns-01" {
				names = []string{"*.node.anssl.test"}
			}
			if !strings.HasSuffix(names[0], ".test") {
				t.Fatal("只允许测试名称")
			}
			flag := false
			plan, err := (RenewalRequest{Directory: lab.client.DirectoryURL, Owner: "local", CloudManaged: &flag, Challenge: kind, Names: names}).Assess(time.Now())
			if err != nil || len(plan.Blocked) > 0 {
				t.Fatal(plan, err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			order, err := lab.client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
			if err != nil {
				t.Fatal(err)
			}
			if len(order.AuthzURLs) != 1 {
				t.Fatal("缺少独立授权")
			}
			lab.prove(t, ctx, order.AuthzURLs[0], kind)
			ready, err := lab.client.WaitOrder(ctx, order.URI)
			if err != nil {
				t.Fatal(err)
			}
			e := Enrollment{Names: names}
			e.CSR, err = CreateCSR(names, labKey(t))
			if err != nil {
				t.Fatal(err)
			}
			chain, _, err := lab.client.CreateCertFromOrder(ctx, ready, e.CSR, true)
			if err != nil {
				t.Fatal(err)
			}
			var certs []*x509.Certificate
			for _, der := range chain {
				c, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				certs = append(certs, c)
			}
			if _, err = e.IssuedCertificate(certs, lab.roots); err != nil {
				t.Fatal(err)
			}
			if previous != nil {
				if _, err = e.IssuedCertificate(certs, previous); err == nil {
					t.Fatal("错误接受另一家 CA 签发的证书")
				}
			}
			previous = lab.roots
		})
	}
}
