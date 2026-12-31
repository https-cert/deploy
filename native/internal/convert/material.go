package convert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	"software.sslmate.com/src/go-pkcs12"
)

// CloudReader 只用于明确选定的云端输入，不允许转换页自行指定下载地址。
type CloudReader interface {
	// Detail 在下载前重新确认所选证书的状态。
	Detail(context.Context, string) (openapi.Certificate, error)
	// Download 通过固定的开放平台接口取得原始证书材料。
	Download(context.Context, string) (openapi.Material, error)
}

// material 是转换和导入共享的短期内存结果。公开格式不会携带私钥。
type material struct {
	chain []*x509.Certificate // chain 第一张是叶证书，后接中间证书。
	key   any                 // key 仅在明确选择含私钥的格式时存在。
}

// FromCloud 只按明确的云端模式下载，不能凭某个残留字段意外触发网络访问。
func FromCloud(mode string) bool {
	return mode == CloudPFX || mode == CloudDER || mode == CloudPEM
}

// WithKey 让确认信息和实际导入的内容一致，PFX 转公开证书链不保留原私钥。
func WithKey(mode string) bool {
	return mode == ToPFX || mode == CloudPFX || mode == ImportPFX || mode == ImportPair
}

// confirmedCloud 在获取私钥之前复查公开版本。无界面命令只有证书标识时，以这次详情为准。
func confirmedCloud(ctx context.Context, pick openapi.Certificate, api CloudReader) (openapi.Certificate, openapi.Material, error) {
	var empty openapi.Material
	if api == nil || !openapi.ValidKey(pick.Key) || pick.Status != "" && pick.Status != "normal" {
		return pick, empty, errors.New("请选择有效的云端证书")
	}
	info, err := api.Detail(ctx, pick.Key)
	if err != nil {
		return pick, empty, err
	}
	if info.Key != pick.Key || info.Status != "normal" || !sameSelection(pick, info) {
		return pick, empty, errors.New("云端证书状态或版本有变化，请刷新后重新选择")
	}
	raw, err := api.Download(ctx, pick.Key)
	if err != nil {
		return pick, empty, err
	}
	// 部分后端仅在列表和下载结果中提供主域名。
	domain := deploy.CertificateName(raw.Domain)
	if domain == "" || pick.Domain != "" && domain != deploy.CertificateName(pick.Domain) || info.Domain != "" && domain != deploy.CertificateName(info.Domain) {
		return pick, empty, errors.New("下载的证书域名与所选记录不一致")
	}
	info.Domain = domain
	return info, raw, nil
}

// sameSelection 有公开摘要时要求逐项吻合。兼容只返回有效期和算法的旧后端。
func sameSelection(pick, info openapi.Certificate) bool {
	if pick.Domain != "" && info.Domain != "" && deploy.CertificateName(pick.Domain) != deploy.CertificateName(info.Domain) {
		return false
	}
	if pick.Domain != "" && (info.NotAfter != pick.NotAfter || info.NotBefore != pick.NotBefore || info.Algorithm != pick.Algorithm) {
		return false
	}
	return (pick.Version.Chain == "" || strings.EqualFold(pick.Version.Chain, info.Version.Chain)) &&
		(pick.Version.Leaf == "" || strings.EqualFold(pick.Version.Leaf, info.Version.Leaf)) &&
		(pick.Version.Presented == "" || strings.EqualFold(pick.Version.Presented, info.Version.Presented))
}

// PrepareDeployment 复用云端任务的完整链校验，保留指定的中间证书路径以供 IIS 握手核对。
func PrepareDeployment(ctx context.Context, pick openapi.Certificate, api CloudReader, roots *x509.CertPool) (*deploy.Bundle, error) {
	info, raw, err := confirmedCloud(ctx, pick, api)
	if err != nil {
		return nil, err
	}
	bundle, err := deploy.ParseVersion(raw, info.Version, "", roots)
	if err != nil {
		return nil, err
	}
	if err := checkCloudLeaf(bundle.Leaf, info); err != nil {
		return nil, err
	}
	return bundle, nil
}

// checkCloudLeaf 以实际证书核对下载时可能变化的版本和域名，不信任下载响应的展示字段。
func checkCloudLeaf(leaf *x509.Certificate, info openapi.Certificate) error {
	if leaf.IsCA || !coversDomain(leaf, info.Domain) || !sameTime(leaf.NotAfter, info.NotAfter) || !sameTime(leaf.NotBefore, info.NotBefore) {
		return errors.New("下载的证书与所选域名或有效期不一致，请刷新后重试")
	}
	return nil
}

// readCloud 核对选择时的标识、有效期及下载的叶证书，避免列表打开期间续签后误取其他版本。
func (j Job) readCloud(ctx context.Context, api CloudReader) (material, error) {
	var empty material
	if j.Cloud.Domain == "" || j.Source != "" || j.Key != "" || j.PublicDER != nil {
		return empty, errors.New("请连接 ANSSL 并选择一张有效的云端证书")
	}
	info, raw, err := confirmedCloud(ctx, j.Cloud, api)
	if err != nil {
		return empty, err
	}
	chain, err := certificates([]byte(raw.FullChain))
	if err != nil {
		return empty, err
	}
	if err := checkCloudLeaf(chain[0], info); err != nil {
		return empty, err
	}
	if err := deploy.CheckVersion(chain, info.Version); err != nil {
		return empty, err
	}
	m := material{chain: chain}
	if WithKey(j.Mode) {
		key := []byte(raw.PrivateKey)
		defer clear(key)
		m.key, err = matchKey(chain, key)
		if err != nil {
			return empty, err
		}
	}
	return m, nil
}

// coversDomain 主域名可以是通配符，通配符本身需在 SAN 中原样出现。
func coversDomain(leaf *x509.Certificate, domain string) bool {
	domain = deploy.CertificateName(domain)
	if domain == "" {
		return false
	}
	if strings.HasPrefix(domain, "*.") {
		return slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(name, domain) })
	}
	return leaf.VerifyHostname(domain) == nil
}

// sameTime 部分旧证书列表不含日期，有值时以同一绝对时间为准。
func sameTime(actual time.Time, value string) bool {
	if value == "" {
		return true
	}
	expected, err := time.Parse(time.RFC3339, value)
	return err == nil && expected.Equal(actual)
}

// read 在后台按用户选择的输入类型解析。文件转换与直接导入使用同一套格式和证书配对检查。
func (j Job) read(ctx context.Context, api CloudReader) (material, error) {
	var empty material
	if FromCloud(j.Mode) {
		return j.readCloud(ctx, api)
	}
	if j.Cloud.Key != "" {
		return empty, errors.New("请重新选择证书来源")
	}
	if j.PublicDER != nil {
		if j.Mode != ToPEM || j.Source != "" || j.Key != "" {
			return empty, errors.New("本机证书只支持导出公开 PEM")
		}
		return publicDER(j.PublicDER)
	}
	data, err := readLocal(j.Source)
	if err != nil {
		return empty, fmt.Errorf("证书文件读取失败，%w", err)
	}
	if j.Expected != ([32]byte{}) && j.Expected != sha256.Sum256(data) {
		clear(data)
		return empty, errors.New("转换后文件已变化，请重新选择并核对证书")
	}
	if j.Mode == ToPEM || j.Mode == ImportPublic && !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN ")) {
		// X.509 引用了输入字节，DER 不包含密钥，必须保留到写出或导入完成。
		return publicDER(data)
	}
	defer clear(data)
	switch j.Mode {
	case ImportPFX, FromPFX:
		key, leaf, ca, err := pkcs12.DecodeChain(data, j.Password)
		if err != nil || leaf == nil {
			return empty, errors.New("无法打开 PFX，请检查密码和文件格式")
		}
		m := material{chain: append([]*x509.Certificate{leaf}, ca...)}
		if j.Mode == ImportPFX {
			if key == nil {
				return empty, errors.New("此 PFX 未包含可用私钥")
			}
			m.key = key
		}
		return m, nil
	case ToDER, ToPFX, ImportPair, ImportPublic:
		chain, err := certificates(data)
		if err != nil {
			return empty, err
		}
		if j.Mode == ToDER && len(chain) != 1 {
			return empty, errors.New("DER 仅支持单张证书，请选择单张 PEM 证书")
		}
		m := material{chain: chain}
		if WithKey(j.Mode) {
			key, err := readLocal(j.Key)
			if err != nil {
				return empty, fmt.Errorf("私钥文件读取失败，%w", err)
			}
			defer clear(key)
			m.key, err = matchKey(chain, key)
			if err != nil {
				return empty, err
			}
		}
		return m, nil
	}
	return empty, errors.New("请选择转换方式")
}

// publicDER 只接受单张二进制 X.509 公开证书。
func publicDER(data []byte) (material, error) {
	c, err := x509.ParseCertificate(data)
	if err != nil {
		return material{}, errors.New("请选择 DER 编码的单张证书")
	}
	return material{chain: []*x509.Certificate{c}}, nil
}

// Prepare 在写入前返回同一份已校验内容，避免确认后再次读取被换掉的文件。正式调用只使用系统根。
func Prepare(ctx context.Context, j Job, api CloudReader, roots *x509.CertPool) (*deploy.Bundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if j.PublicDER != nil || j.Output != "" || j.EnrollmentID != "" {
		return nil, errors.New("导入和另存为操作需要分别确认")
	}
	m, err := j.read(ctx, api)
	if err != nil {
		return nil, err
	}
	if WithKey(j.Mode) != (m.key != nil) {
		return nil, errors.New("所选内容与导入方式不一致")
	}
	return deploy.ForImport(m.chain[0], m.chain[1:], m.key, roots)
}
