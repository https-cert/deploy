package convert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// ValidCSRPath 在申请机器密钥之前检查输出路径，文件写入时仍须排他创建。
func ValidCSRPath(path string) bool {
	return allowedPath(path) && strings.EqualFold(filepath.Ext(path), ".csr")
}

// SaveCSR 只写出可公开提交给 CA 的 PKCS#10 请求，不包含机器容器名或私钥。
func SaveCSR(path string, e deploy.Enrollment) error {
	if !ValidCSRPath(path) {
		return errors.New("请选择本机的 .csr 新文件")
	}
	if _, err := e.Request(); err != nil {
		return err
	}
	return WriteNew(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: e.CSR}))
}

// PrepareIssued 复用本地公开证书读取和长度限制，不接收 PFX、私钥路径或云端下载。
func PrepareIssued(ctx context.Context, path string, e deploy.Enrollment, roots *x509.CertPool) (*deploy.Bundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := (Job{Mode: ImportPublic, Source: path}).read(ctx, nil)
	if err != nil {
		return nil, err
	}
	return e.IssuedCertificate(m.chain, roots)
}
