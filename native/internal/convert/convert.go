// Package convert 在内存中处理本地文件或用户主动选择的云端证书，不从 Windows 读取私钥。
package convert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/https-cert/deploy/native/internal/openapi"
	"software.sslmate.com/src/go-pkcs12"
)

const (
	ToPFX        = "PEM + 私钥 → PFX"
	FromPFX      = "PFX → PEM 证书链"
	ToDER        = "PEM → DER"
	ToPEM        = "DER → PEM"
	CloudPFX     = "加密 PFX（含私钥）"
	CloudPEM     = "PEM 证书链（公开）"
	CloudDER     = "DER 证书（公开）"
	ImportPFX    = "PFX / P12（含私钥）"
	ImportPair   = "PEM 证书和私钥"
	ImportPublic = "仅公开证书（PEM / DER）"
	maxFile      = 8 << 20
)

// Job 仅在本机文件任务存续期间持有输入。不得传入云端请求或配置序列化。
type Job struct {
	EnrollmentID string              // EnrollmentID 只用于把本机签发结果与已保存的 CSR 精确配对。
	Cloud        openapi.Certificate // Cloud 是用户选择时的公开元数据，绝不携带账号密钥。
	Expected     [32]byte            // Expected 在从转换结果继续导入时校验输入文件没有被替换。
	Mode         string              // Mode 指定转换方向，决定读取哪些文件。
	Source       string              // Source 是手动选择的证书或 PFX 路径。
	Key          string              // Key 仅在组装 PFX 时使用，为已有 PEM 密钥文件路径。
	Password     string              // Password 只用于加密或打开 PFX，不写入错误和日志。
	PublicDER    []byte              // PublicDER 直接导出本机证书时只允许公开 DER 数据。
	Output       string              // Output 是新建的结果文件，禁止覆盖任何文件。
}

// Extension 给文件选择器和实际写入共用同一组后缀。
func Extension(mode string) string {
	switch mode {
	case ToPFX, CloudPFX:
		return ".pfx"
	case FromPFX, ToPEM, CloudPEM:
		return ".pem"
	case ToDER, CloudDER:
		return ".der"
	}
	return ""
}

// allowedPath 排除网络共享、设备名和备用数据流，避免把文件选择解释为系统资源。
func allowedPath(path string) bool {
	return filepath.IsAbs(path) && filepath.IsLocal(filepath.Base(path)) && !strings.HasPrefix(filepath.VolumeName(path), `\\`) && !strings.Contains(strings.TrimPrefix(path, filepath.VolumeName(path)), ":")
}

// readLocal 只读普通文件，限制单个材料的大小，错误消息不带文件名或内部解析内容。
func readLocal(path string) ([]byte, error) {
	if !allowedPath(path) {
		return nil, errors.New("请选择本地文件")
	}
	meta, err := os.Lstat(path)
	if err != nil || !meta.Mode().IsRegular() {
		return nil, errors.New("文件不可读，请重新选择普通文件")
	}
	in, err := os.Open(path)
	if err != nil {
		return nil, errors.New("无法打开文件，请检查读取权限")
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() || !os.SameFile(meta, info) {
		return nil, errors.New("文件已变化，请重新选择")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxFile+1))
	if err != nil || len(data) == 0 || len(data) > maxFile {
		clear(data)
		return nil, errors.New("文件为空、读取失败或超过 8 MiB")
	}
	return data, nil
}

// certificates 拒绝夹带其他 PEM 块、无法解析的证书或顺序错误的证书链。
func certificates(data []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		if len(chain) >= 32 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("请选择只包含证书的 PEM 文件，最多 32 张")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("PEM 证书块损坏")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("无法解析 PEM 证书")
		}
		if n := len(chain); n > 0 {
			prev := chain[n-1]
			if prev.Equal(cert) || !bytes.Equal(prev.RawIssuer, cert.RawSubject) || prev.CheckSignatureFrom(cert) != nil {
				return nil, errors.New("证书链不匹配，请按网站证书、中间证书的顺序排列")
			}
		}
		chain = append(chain, cert)
		rest = bytes.TrimSpace(next)
	}
	if len(chain) == 0 {
		return nil, errors.New("未找到 PEM 证书")
	}
	return chain, nil
}

// matchKey 只接受单个未加密的 PEM 私钥，与网站证书配对后才用于导入或加密。
func matchKey(chain []*x509.Certificate, rawKey []byte) (any, error) {
	key, tail := pem.Decode(rawKey)
	if key == nil || len(bytes.TrimSpace(tail)) != 0 || bytes.Count(rawKey, []byte("-----BEGIN ")) != 1 {
		return nil, errors.New("请选择单个 PEM 私钥文件")
	}
	defer clear(key.Bytes)
	switch key.Type {
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
	default:
		return nil, errors.New("仅支持未加密的 PEM 私钥文件")
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0].Raw}), rawKey)
	if err != nil {
		return nil, errors.New("私钥与证书不匹配，或密钥格式不支持")
	}
	return pair.PrivateKey, nil
}

// encodePFX 保留原始链中的中间证书，只有另存为文件时才需要用户提供加密密码。
func encodePFX(chain []*x509.Certificate, key any, password string) ([]byte, error) {
	if utf8.RuneCountInString(password) < 8 || strings.TrimSpace(password) == "" || strings.ContainsRune(password, 0) {
		return nil, errors.New("请设置至少 8 个字符的 PFX 密码")
	}
	data, err := pkcs12.Modern2023.Encode(key, chain[0], chain[1:], password)
	if err != nil {
		return nil, errors.New("生成 PFX 失败，请检查密钥算法和密码字符")
	}
	return data, nil
}

// encodePublic 只重新编码 X.509 证书，不复制 PEM 头中的附加内容或私钥。
func encodePublic(certs ...*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, cert := range certs {
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return buf.Bytes()
}

// Run 提供不带云端访问能力的本地转换入口。
func Run(ctx context.Context, j Job) error {
	_, err := Save(ctx, j, nil)
	return err
}

// Save 所有检查通过后再新建文件。返回本次实际写入数据的摘要，供后续导入时确认文件未变。
func Save(ctx context.Context, j Job, api CloudReader) ([32]byte, error) {
	var empty [32]byte
	ext := Extension(j.Mode)
	if ext == "" || !allowedPath(j.Output) || !strings.EqualFold(filepath.Ext(j.Output), ext) {
		return empty, errors.New("请使用指定后缀并选择本地保存位置")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	m, err := j.read(ctx, api)
	if err != nil {
		return empty, err
	}
	var data []byte
	switch j.Mode {
	case ToPFX, CloudPFX:
		data, err = encodePFX(m.chain, m.key, j.Password)
	case ToDER, CloudDER:
		data = m.chain[0].Raw
	default:
		data = encodePublic(m.chain...)
	}
	if err != nil {
		return empty, err
	}
	defer clear(data)
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	if err = WriteNew(j.Output, data); err != nil {
		return empty, err
	}
	return sha256.Sum256(data), nil
}

// WriteNew 排他创建证书或诊断文件，失败时只清理本次创建的未完成输出。
func WriteNew(path string, data []byte) error {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return errors.New("无法打开输出目录")
	}
	defer dir.Close()
	name := filepath.Base(path)
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return errors.New("文件已存在，请选择新的文件名")
	}
	if err != nil {
		return errors.New("无法创建文件，请检查目录权限")
	}
	stat, _ := file.Stat()
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if errors.Join(err, file.Close()) != nil {
		if current, e := dir.Lstat(name); e == nil && stat != nil && os.SameFile(stat, current) {
			_ = dir.Remove(name)
		}
		return errors.New("写入失败，请检查磁盘空间和目录权限")
	}
	return nil
}
