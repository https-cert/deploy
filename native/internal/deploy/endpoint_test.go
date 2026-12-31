package deploy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestEndpointSelector 保证端口、应用、服务类型与机器地址不能互相替代，也不解析远程主机地址。
func TestEndpointSelector(t *testing.T) {
	ftp := Endpoint{Kind: FTPS, Host: "Example.ORG.", IP: "127.0.0.1", SiteID: 4, Port: 21}
	http := Endpoint{Kind: HTTPSystem, Host: "example.org", IP: "0.0.0.0", AppID: "{8F6A8EDC-5B6A-4D7D-97AF-43EF11F10086}", Port: 9443, SNI: true}
	for _, s := range []Endpoint{ftp, http} {
		got, err := s.Normalize()
		if err != nil || got.Host != "example.org" {
			t.Fatal(got, err)
		}
		if again, err := got.Normalize(); err != nil || got != again {
			t.Fatal("规范化不稳定")
		}
	}
	for _, kind := range []string{"cross-host", "port", "inherited", "implicit", "reserved", "mixed", "sni-winrm", "sni-ipv6", "public", "wildcard", "missing-app"} {
		t.Run(kind, func(t *testing.T) {
			s := ftp
			switch kind {
			case "cross-host":
				s.IP = "192.0.2.101"
			case "port":
				s.Port = 65536
			case "inherited":
				s.SiteID = 0
			case "implicit":
				s.Port = 990
			case "reserved":
				s = http
				s.AppID = "4dc3e181-e14b-4a21-b022-59fc669b0914"
			case "mixed":
				s.AppID = http.AppID
			case "sni-winrm":
				s = http
				s.Kind = WinRM
			case "sni-ipv6":
				s = http
				s.IP = "::"
			case "public":
				s.IP = "224.0.0.1"
			case "wildcard":
				s.Host = "*.example.org"
			case "missing-app":
				s = http
				s.AppID = ""
			}
			if _, err := s.Normalize(); err == nil {
				t.Fatal("错误放行", kind)
			}
		})
	}
}

// TestRegistrationNames 覆盖回环试绑、国际化域名和已有 HTTP.sys 通配注册。
func TestRegistrationNames(t *testing.T) {
	s := Endpoint{Host: "www.xn--fsqu00a.test"}
	for _, name := range []string{"WWW.例子.TEST.", "*.例子.test", "*", ""} {
		if !s.OverlapsSNI(name) {
			t.Fatalf("遗漏与监听端点重叠的注册 %q", name)
		}
	}
	if s.OverlapsSNI("www.example.test") || s.OverlapsSNI("*.other.test") || !(Endpoint{}).OverlapsSNI("another.example.test") {
		t.Fatal("主机名与整端口检查的范围错误")
	}
}

// TestFTPSHandshake 使用真实回环连接检查显式、隐式和拒绝升级三种响应。服务端要求第一条指令为 AUTH TLS。
func TestFTPSHandshake(t *testing.T) {
	mat, _, roots := testBundle(t)
	cert, err := tls.X509KeyPair([]byte(mat.FullChain), []byte(mat.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"explicit", "implicit", "refused"} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan error, 1)
			// serve 只接收一次连接，不允许登录或传输文件。
			serve := func() error {
				c, err := l.Accept()
				if err != nil {
					return err
				}
				defer c.Close()
				if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					return err
				}
				if name != "implicit" {
					if _, err = io.WriteString(c, "220-Local FTPS\r\n220 Ready\r\n"); err != nil {
						return err
					}
					command, err := bufio.NewReader(c).ReadString('\n')
					if err != nil || command != "AUTH TLS\r\n" {
						return errors.New("不是预期的 FTPS 升级请求")
					}
					if name == "refused" {
						_, err = io.WriteString(c, "534 Refused\r\n")
						return err
					}
					if _, err = io.WriteString(c, "234 Proceed\r\n"); err != nil {
						return err
					}
				}
				return tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}).Handshake()
			}
			go func() { done <- serve() }()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			b := Binding{Host: "example.net", IP: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Service: Endpoint{Kind: FTPS, Implicit: name == "implicit"}}
			if name == "refused" {
				d, addr, err := localListener(b, roots)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = ftpHandshake(ctx, d, addr); err == nil {
					t.Fatal("错误接受明文回退")
				}
			} else if err := verifyTLS(ctx, b, cert.Certificate[0], nil, roots); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
