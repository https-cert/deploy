package convert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// sample 只包含当前测试临时生成的材料和独立输出目录。
type sample struct {
	dir   string // dir 由测试框架负责回收。
	leaf  []byte // leaf 为网站公有证书 DER。
	chain []byte // chain 为完整的 PEM 证书链。
	key   []byte // key 为仅用于本次测试的临时私钥。
}

// makeSample 临时签发叶证书，便于验证 EC 私钥和中间证书在转换过程中保持一致。
func makeSample(t *testing.T) sample {
	t.Helper()
	generate := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	rootKey, key := generate(), generate()
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Test issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now, NotAfter: now.Add(time.Hour)}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(11), DNSNames: []string{"example.org"}, NotBefore: now, NotAfter: now.Add(time.Minute)}, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})...)
	return sample{t.TempDir(), leaf, chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})}
}

// write 在测试目录中准备指定输入。
func (s sample) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(s.dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// output 读取已经生成的公开或加密输出。
func output(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestPFXRoundTrip 验证实际 PFX 可解码、含完整证书链，导出的 PEM 只包含公有证书。
func TestPFXRoundTrip(t *testing.T) {
	s := makeSample(t)
	pass := rand.Text()
	j := Job{Mode: ToPFX, Source: s.write(t, "chain.pem", s.chain), Key: s.write(t, "server.key", s.key), Password: pass, Output: filepath.Join(s.dir, "server.pfx")}
	if err := Run(t.Context(), j); err != nil {
		t.Fatal(err)
	}
	data := output(t, j.Output)
	key, leaf, chain, err := pkcs12.DecodeChain(data, pass)
	if err != nil || key == nil || len(chain) != 1 || !bytes.Equal(s.leaf, leaf.Raw) {
		t.Fatal("PFX 材料不一致")
	}
	read := Job{Mode: FromPFX, Source: j.Output, Password: "invalid", Output: filepath.Join(s.dir, "out.pem")}
	if err := Run(t.Context(), read); err == nil || strings.Contains(err.Error(), read.Password) {
		t.Fatal("错误密码未拒绝或明文出现在提示中")
	}
	read.Password = pass
	if err := Run(t.Context(), read); err != nil || !bytes.Equal(output(t, read.Output), s.chain) {
		t.Fatal("公开证书链未完整保留", err)
	}
}

// TestPublicFormats 验证 PEM、DER 互转和本机导出，不允许向已有文件写入。
func TestPublicFormats(t *testing.T) {
	s := makeSample(t)
	first, _ := pem.Decode(s.chain)
	pemData := pem.EncodeToMemory(first)
	j := Job{Mode: ToDER, Source: s.write(t, "server.crt", pemData), Output: filepath.Join(s.dir, "server.der")}
	if err := Run(t.Context(), j); err != nil || !bytes.Equal(output(t, j.Output), s.leaf) {
		t.Fatal("DER 编码失败", err)
	}
	for _, job := range []Job{{Mode: ToPEM, Source: j.Output, Output: filepath.Join(s.dir, "cert.pem")}, {Mode: ToPEM, PublicDER: s.leaf, Output: filepath.Join(s.dir, "public.pem")}} {
		if err := Run(t.Context(), job); err != nil || !bytes.Equal(output(t, job.Output), pemData) {
			t.Fatal("PEM 公共证书导出失败", err)
		}
		s.write(t, filepath.Base(job.Output), []byte("original"))
		if err := Run(t.Context(), job); err == nil || string(output(t, job.Output)) != "original" {
			t.Fatal("覆盖了已有文件")
		}
	}
}

// TestBadInputs 验证不匹配密钥、证书链、非法格式、错误输出路径和取消任务都不会留下结果。
func TestBadInputs(t *testing.T) {
	s := makeSample(t)
	other := makeSample(t)
	chain, key := s.write(t, "chain.pem", s.chain), s.write(t, "server.key", s.key)
	_, ca := pem.Decode(other.chain)
	path := filepath.Join(s.dir, "fail.pfx")
	valid := Job{Mode: ToPFX, Source: chain, Key: key, Output: path, Password: rand.Text()}
	for i, j := range []Job{
		{Mode: ToPFX, Source: chain, Key: s.write(t, "wrong.key", other.key), Password: rand.Text(), Output: path},
		{Mode: ToPFX, Source: chain, Key: key, Password: "short", Output: path},
		{Mode: ToPFX, Source: s.write(t, "mixed.pem", append(bytes.Clone(s.chain), ca...)), Key: key, Password: rand.Text(), Output: path},
		{Mode: ToPFX, PublicDER: s.leaf, Key: key, Password: rand.Text(), Output: path},
		{Mode: ToDER, Source: chain, Output: filepath.Join(s.dir, "bad.der")},
		{Mode: ToPEM, Source: key, Output: filepath.Join(s.dir, "bad.pem")},
		{Mode: ToPEM, Source: key, Output: filepath.Join(s.dir, "bad.cmd")},
		{Mode: FromPFX, Source: chain, Output: filepath.Join(s.dir, "bad.pem")},
		{Mode: ToPEM, Source: s.write(t, "big.der", make([]byte, maxFile+1)), Output: filepath.Join(s.dir, "bad.pem")},
		valid,
	} {
		ctx, cancel := context.WithCancel(t.Context())
		if j.Source == valid.Source && j.Key == valid.Key && j.Password == valid.Password {
			cancel()
		}
		err := Run(ctx, j)
		cancel()
		if err == nil {
			t.Fatalf("错误输入 %d 未拒绝", i)
		}
		if _, err := os.Stat(j.Output); !os.IsNotExist(err) {
			t.Fatalf("错误输入 %d 产生了输出", i)
		}
	}
}
