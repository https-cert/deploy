package deploy

import (
	"crypto/x509"
	"encoding/asn1"
	"net"
	"testing"
)

// TestWebsiteLeaf 限定手动操作范围，带网站名称的 CA、代码签名或客户端证书也不能进入删除流程。
func TestWebsiteLeaf(t *testing.T) {
	dns := []string{"www.example.org"}
	for _, test := range []struct {
		name string            // name 标识证书用途。
		cert *x509.Certificate // cert 模拟已解析的公开字段。
		want bool              // want 表示是否可在本机页面作为网站证书管理。
	}{
		{"空对象", nil, false},
		{"无网站名称", &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, false},
		{"签发机构", &x509.Certificate{DNSNames: dns, IsCA: true}, false},
		{"代码签名", &x509.Certificate{DNSNames: dns, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, false},
		{"客户端", &x509.Certificate{DNSNames: dns, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, false},
		{"未识别用途", &x509.Certificate{DNSNames: dns, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3}}}, false},
		{"网站名称", &x509.Certificate{DNSNames: dns}, true},
		{"通配符", &x509.Certificate{DNSNames: []string{"*.example.org"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, true},
		{"IPv6 地址", &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("2001:db8::1")}}, true},
	} {
		if got := websiteLeaf(test.cert); got != test.want {
			t.Errorf("%s 的网站证书识别错误，得到 %v", test.name, got)
		}
	}
}
