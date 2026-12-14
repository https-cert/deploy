package nginx

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/https-cert/deploy/internal/client/deploys/shared"
)

// certificatePath 兼容旧归档中仅含叶证书的 cert.pem。后端默认给两个文件写入相同完整链。
func certificatePath(dir string) string {
	cert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return "cert.pem"
	}
	full, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil || bytes.Equal(full, cert) {
		return "cert.pem"
	}
	leaf, rest := pem.Decode(cert)
	if leaf == nil || len(bytes.TrimSpace(rest)) != 0 {
		return "cert.pem"
	}
	first, rest := pem.Decode(full)
	if first == nil || first.Type != "CERTIFICATE" || !bytes.Equal(first.Bytes, leaf.Bytes) || len(bytes.TrimSpace(rest)) == 0 {
		return "cert.pem"
	}
	// 不允许另一个域名的证书或无关中间证书替代已经完成域名和密钥校验的材料。
	child, err := x509.ParseCertificate(first.Bytes)
	if err != nil {
		return "cert.pem"
	}
	for len(bytes.TrimSpace(rest)) != 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return "cert.pem"
		}
		parent, err := x509.ParseCertificate(block.Bytes)
		if err != nil || child.CheckSignatureFrom(parent) != nil {
			return "cert.pem"
		}
		child, rest = parent, tail
	}
	return "fullchain.pem"
}

// snippetContent 默认保留本地已有片段，包括旧版模板和用户调整过的 TLS 策略。
// 首次发布只写证书引用，归档中同名的配置文件不参与模板选择。
func snippetContent(targetDir, domain, certFile string, minimal bool) ([]byte, error) {
	if err := shared.ValidateSafeDomainName(domain); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(targetDir); err == nil && !info.IsDir() {
		return nil, fmt.Errorf("Nginx 证书目录必须是普通目录")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if strings.ContainsAny(targetDir, "$\r\n") {
		return nil, fmt.Errorf("Nginx 证书路径不能包含变量或换行")
	}
	path := filepath.Join(targetDir, domain+".ssl.conf")
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("Nginx SSL 片段必须是普通文件")
		}
		if !minimal {
			old, err := os.ReadFile(path)
			// 只更新能逐字确认为客户端生成的精简模板，兼容不同版本归档的证书链文件名。
			if err != nil || (!bytes.Equal(old, minimalSnippet(targetDir, "cert.pem")) && !bytes.Equal(old, minimalSnippet(targetDir, "fullchain.pem"))) {
				return old, err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return minimalSnippet(targetDir, certFile), nil
}

// minimalSnippet 始终引用最终绝对路径，双引号兼容带空格的目录。
func minimalSnippet(targetDir, certFile string) []byte {
	dir := strings.ReplaceAll(filepath.ToSlash(targetDir), `"`, `\"`)
	return fmt.Appendf(nil, "# 由 ANSSL 管理，TLS 策略由站点配置。\nssl_certificate \"%s/%s\";\nssl_certificate_key \"%s/privateKey.key\";\n", dir, certFile, dir)
}

// GenerateNginxSSLConfig 保留直接生成片段的兼容入口。
func GenerateNginxSSLConfig(nginxPath, folderName, safeDomain string) error {
	dir, err := shared.SafeJoinUnderBase(nginxPath, folderName)
	if err != nil {
		return err
	}
	content, err := snippetContent(dir, safeDomain, certificatePath(dir), false)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, safeDomain+".ssl.conf"), content, 0644)
}
