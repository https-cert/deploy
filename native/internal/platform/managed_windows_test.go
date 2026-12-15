package platform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestMemoryStore 在独立的 CryptoAPI 内存库中检验同域名不同版本的导入与精确删除，不打开任何系统证书库。
func TestMemoryStore(t *testing.T) {
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_CREATE_NEW_FLAG, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(store, 0)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var versions [][]byte
	for serial := int64(1); serial <= 2; serial++ {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{"test.example.org"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := addPublic(store, der); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, der)
	}
	if err := addPublic(store, versions[0]); err == nil {
		t.Fatal("重复导入未被阻止")
	}
	if err := removeExact(store, versions[0], true); err == nil {
		t.Fatal("私钥状态不匹配时允许移除")
	}
	if err := removeExact(store, versions[0], false); err != nil {
		t.Fatal(err)
	}
	if err := removeExact(store, versions[0], false); err == nil {
		t.Fatal("已删除的副本仍然存在")
	}
	item, err := exactContext(store, versions[1], false)
	if err != nil {
		t.Fatal("同域名的新版本丢失", err)
	}
	windows.CertFreeCertificateContext(item)
}
