package convert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
	"software.sslmate.com/src/go-pkcs12"
)

// fakeCloud 只返回临时测试材料，记录读取次数以确认本地操作不发起下载。
type fakeCloud struct {
	info  openapi.Certificate // info 是刷新时的证书版本。
	raw   openapi.Material    // raw 是单次模拟下载材料。
	calls int                 // calls 统计详情查询和材料获取。
}

// TestDeploymentVersion 使用同一叶证书和两种完整链，分别在详情和下载时模拟续签。
func TestDeploymentVersion(t *testing.T) {
	sample, source, roots := cloudFixture(t)
	_, tail := pem.Decode(sample.chain)
	root, _ := pem.Decode(tail)
	leaf := fmt.Sprintf("%x", sha256.Sum256(sample.leaf))
	full := fmt.Sprintf("%x", sha256.Sum256(append(bytes.Clone(sample.leaf), root.Bytes...)))
	version := openapi.PublicVersion{Leaf: leaf, Chain: full, Presented: leaf}
	for _, name := range []string{"完整链", "详情已续签", "下载链发生变化", "详情省略主域名", "仅命令行标识", "旧后端", "旧后端已续签", "域名变化", "叶证书摘要不符", "送达链摘要不符", "详情域名变化"} {
		t.Run(name, func(t *testing.T) {
			cloud := *source
			cloud.info.Version = version
			pick := cloud.info
			wantCalls, success := 2, true
			switch name {
			case "完整链":
				pick.Version.Chain = strings.ToUpper(full)
				pick.Domain = strings.ToUpper(pick.Domain) + "."
			case "详情已续签":
				cloud.info.Version.Chain = leaf
				wantCalls, success = 1, false
			case "下载链发生变化":
				cloud.raw.FullChain = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sample.leaf}))
				success = false
			case "详情省略主域名":
				cloud.info.Domain = ""
			case "仅命令行标识":
				pick = openapi.Certificate{Key: pick.Key}
				cloud.info.Domain = ""
			case "旧后端", "旧后端已续签":
				pick.Version, cloud.info.Version = openapi.PublicVersion{}, openapi.PublicVersion{}
				if name == "旧后端已续签" {
					cloud.info.NotAfter = time.Now().Add(time.Hour).Format(time.RFC3339)
					wantCalls, success = 1, false
				}
			case "域名变化":
				cloud.raw.Domain, success = "another.example.org", false
			case "叶证书摘要不符":
				pick.Version.Leaf, cloud.info.Version.Leaf, success = full, full, false
			case "送达链摘要不符":
				pick.Version.Presented, cloud.info.Version.Presented, success = full, full, false
			case "详情域名变化":
				cloud.info.Domain = "new.example.org"
				wantCalls, success = 1, false
			}
			bundle, err := PrepareDeployment(t.Context(), pick, &cloud, roots)
			if (err == nil) != success || cloud.calls != wantCalls || !success && bundle != nil {
				t.Fatal("版本核对或下载次数不符", err, cloud.calls)
			}
			if success && (bundle == nil || !bytes.Equal(bundle.Leaf.Raw, sample.leaf) || bundle.Key == nil) {
				t.Fatal("下载结果与确认版本不符")
			}
			if pick.Domain != "" {
				cloud.calls = 0
				job := Job{Cloud: pick, Mode: CloudPFX}
				if _, err := job.readCloud(t.Context(), &cloud); (err == nil) != success || cloud.calls != wantCalls {
					t.Fatal("转换或导入的版本核对与部署不一致", err, cloud.calls)
				}
			}
		})
	}
}

// Detail 不发起真实网络连接。
func (api *fakeCloud) Detail(context.Context, string) (openapi.Certificate, error) {
	api.calls++
	return api.info, nil
}

// Download 返回只有当前测试可见的临时数据。
func (api *fakeCloud) Download(context.Context, string) (openapi.Material, error) {
	api.calls++
	return api.raw, nil
}

// cloudFixture 模拟 OpenAPI 列表、详情和 JSON 下载，临时 CA 仅在本测试内信任。
func cloudFixture(t *testing.T) (sample, *fakeCloud, *x509.CertPool) {
	t.Helper()
	s := makeSample(t)
	_, issuer := pem.Decode(s.chain)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(issuer) {
		t.Fatal("无法构建临时信任链")
	}
	c, err := x509.ParseCertificate(s.leaf)
	if err != nil {
		t.Fatal(err)
	}
	info := openapi.Certificate{Domain: "example.org", Key: "cert_sample", Status: "normal", Algorithm: "EC256", NotAfter: c.NotAfter.Format(time.RFC3339), NotBefore: c.NotBefore.Format(time.RFC3339)}
	return s, &fakeCloud{info: info, raw: openapi.Material{Domain: info.Domain, FullChain: string(s.chain), PrivateKey: string(s.key)}}, pool
}

// TestCloudConversion 三种格式均选用相同版本的证书，只有加密 PFX 才包含私钥。
func TestCloudConversion(t *testing.T) {
	s, cloud, roots := cloudFixture(t)
	for _, mode := range []string{CloudPEM, CloudDER, CloudPFX} {
		j := Job{Mode: mode, Cloud: cloud.info, Output: filepath.Join(s.dir, "cloud"+Extension(mode))}
		if mode == CloudPFX {
			j.Password = rand.Text()
		}
		hash, err := Save(t.Context(), j, cloud)
		if err != nil {
			t.Fatal(err)
		}
		data := output(t, j.Output)
		if sha256.Sum256(data) != hash || bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Fatal("文件摘要错误或含有明文密钥")
		}
		switch mode {
		case CloudPEM:
			if !bytes.Equal(data, s.chain) {
				t.Fatal("未完整导出公开链")
			}
		case CloudDER:
			if !bytes.Equal(data, s.leaf) {
				t.Fatal("DER 输出包含了额外内容")
			}
		case CloudPFX:
			key, cert, ca, err := pkcs12.DecodeChain(data, j.Password)
			if err != nil || key == nil || !bytes.Equal(cert.Raw, s.leaf) || len(ca) != 1 {
				t.Fatal("PFX 不能读取或证书链不完整", err)
			}
		}
		// 用户确认直接导入时不创建文件，也无需设置输出密码。
		j.Output, j.Password = "", ""
		bundle, err := Prepare(t.Context(), j, cloud, roots)
		if err != nil || !bytes.Equal(bundle.Leaf.Raw, s.leaf) || (bundle.Key != nil) != (mode == CloudPFX) {
			t.Fatal("直接导入与选择的内容不符", err)
		}
	}
	if cloud.calls != 12 {
		t.Fatalf("云端请求次数异常 %d", cloud.calls)
	}
}

// TestCloudSelectionIdentity 详情接口只有 SAN 列表，仍需用下载返回的域名和证书本身核对包含通配符的选择。
func TestCloudSelectionIdentity(t *testing.T) {
	_, cloud, roots := cloudFixture(t)
	job := Job{Mode: CloudPEM, Cloud: cloud.info}
	cloud.info.Domain = ""
	cloud.info.Domains = []string{job.Cloud.Domain}
	if _, err := Prepare(t.Context(), job, cloud, roots); err != nil {
		t.Fatal("详情缺少主域名时未能核对实际下载内容", err)
	}
	cloud.raw.Domain, job.Cloud.Domain = "other.example.org", "other.example.org"
	if _, err := Prepare(t.Context(), job, cloud, roots); err == nil {
		t.Fatal("接受了与所选域名不匹配的下载内容")
	}
	wild := &x509.Certificate{DNSNames: []string{"*.example.org"}}
	if !coversDomain(wild, "*.EXAMPLE.ORG") || !coversDomain(wild, "www.example.org") || coversDomain(wild, "example.org") || coversDomain(wild, "*.other.example.org") {
		t.Fatal("未准确区分通配符域名和具体主机")
	}
	idn := &x509.Certificate{DNSNames: []string{"*.xn--fsqu00a.org"}}
	if !coversDomain(idn, "*.例子.org.") || !coversDomain(idn, "www.例子.org") || coversDomain(idn, "a.b.例子.org") || coversDomain(idn, "*.*.例子.org") {
		t.Fatal("证书下载与 IIS 识别的国际化域名范围不一致")
	}
}

// TestCloudChanges 不接受过期选择、跨证书结果、不匹配的密钥，失败时不创建输出。
func TestCloudChanges(t *testing.T) {
	s, cloud, _ := cloudFixture(t)
	j := Job{Mode: CloudPFX, Cloud: cloud.info, Password: rand.Text(), Output: filepath.Join(s.dir, "fail.pfx")}
	for _, edit := range []func(*fakeCloud){
		func(c *fakeCloud) { c.info.Key = "cert_other" },
		func(c *fakeCloud) { c.info.Status = "revoked" },
		func(c *fakeCloud) { c.info.NotAfter = "" },
		func(c *fakeCloud) { c.raw.Domain = "other.example.org" },
		func(c *fakeCloud) { c.raw.PrivateKey = string(makeSample(t).key) },
		func(c *fakeCloud) { c.raw.FullChain = "broken" },
	} {
		next := *cloud
		edit(&next)
		if _, err := Save(t.Context(), j, &next); err == nil || strings.Contains(err.Error(), j.Password) {
			t.Fatal("错误的云端材料被写出或口令进入错误信息")
		}
	}
	if _, err := os.Stat(j.Output); !os.IsNotExist(err) {
		t.Fatal("失败后残留了文件")
	}
	if _, err := Save(t.Context(), j, nil); err == nil {
		t.Fatal("缺少账号仍尝试导出")
	}
	j.Mode = ToPFX
	if _, err := Save(t.Context(), j, cloud); err == nil || cloud.calls != 0 {
		t.Fatal("本地模式使用了残留的云端选择")
	}
}

// TestManualAndSavedImport 验证本地 PEM、DER、P12、公开链及从转换结果继续导入的行为。
func TestManualAndSavedImport(t *testing.T) {
	s, api, roots := cloudFixture(t)
	certFile, keyFile := s.write(t, "server.pem", s.chain), s.write(t, "server.key", s.key)
	pfx := Job{Mode: ToPFX, Source: certFile, Key: keyFile, Password: rand.Text(), Output: filepath.Join(s.dir, "out.pfx")}
	digest, err := Save(t.Context(), pfx, api)
	if err != nil {
		t.Fatal(err)
	}
	saved := Job{Mode: ImportPFX, Source: pfx.Output, Expected: digest, Password: pfx.Password}
	for _, job := range []Job{
		{Mode: ImportPair, Source: certFile, Key: keyFile},
		{Mode: ToPFX, Source: certFile, Key: keyFile},
		{Mode: ImportPublic, Source: certFile},
		{Mode: ImportPublic, Source: s.write(t, "single.cer", s.leaf)},
		{Mode: FromPFX, Source: pfx.Output, Password: pfx.Password}, saved,
		{Mode: ImportPFX, Source: s.write(t, "copy.p12", output(t, pfx.Output)), Password: pfx.Password},
	} {
		b, err := Prepare(t.Context(), job, api, roots)
		if err != nil || !bytes.Equal(b.Leaf.Raw, s.leaf) || (b.Key != nil) != WithKey(job.Mode) || len(b.Chain) != 0 {
			t.Fatalf("导入 %s 出错或包含了根证书 %v", job.Mode, err)
		}
	}
	if api.calls != 0 {
		t.Fatal("本地操作访问了云端")
	}
	if _, err = Prepare(t.Context(), saved, nil, x509.NewCertPool()); err == nil {
		t.Fatal("导入了未经信任的带私钥证书")
	}
	bad := saved
	bad.Password = "incorrect"
	if _, err = Prepare(t.Context(), bad, nil, roots); err == nil {
		t.Fatal("错误的 PFX 口令被接受")
	}
	s.write(t, "out.pfx", []byte("changed"))
	if _, err = Prepare(t.Context(), saved, nil, roots); err == nil || !strings.Contains(err.Error(), "已变化") {
		t.Fatal("已被替换的结果仍能导入")
	}
	_, ca := pem.Decode(s.chain)
	if _, err = Prepare(t.Context(), Job{Mode: ImportPublic, Source: s.write(t, "ca.pem", ca)}, nil, roots); err == nil {
		t.Fatal("错误地允许导入根证书")
	}
}
