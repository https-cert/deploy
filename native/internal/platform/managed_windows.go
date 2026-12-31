package platform

import (
	"bytes"
	"context"
	"crypto/sha1" // Windows 系统证书库使用 SHA-1 查找副本，找到后再比较完整 DER。
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

var ncrypt = windows.NewLazySystemDLL("ncrypt.dll")
var freeKey = ncrypt.NewProc("NCryptFreeObject")

// checkMachineKey 用当前身份静默打开提供程序并比较公钥，禁止自动修复关联或导出私钥。
func checkMachineKey(item *windows.CertContext) error {
	const flags = windows.CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | windows.CRYPT_ACQUIRE_SILENT_FLAG |
		windows.CRYPT_ACQUIRE_COMPARE_KEY_FLAG | windows.CRYPT_ACQUIRE_NO_HEALING
	var key windows.Handle
	var spec uint32
	var release bool
	if err := windows.CryptAcquireCertificatePrivateKey(item, flags, nil, &key, &spec, &release); err != nil {
		return errors.New("无法使用证书对应的机器私钥，请检查密钥关联、服务身份和读取权限")
	}
	if release {
		if spec == windows.CERT_NCRYPT_KEY_SPEC {
			freeKey.Call(uintptr(key))
		} else {
			_ = windows.CryptReleaseContext(key, 0)
		}
	}
	return nil
}

// checkStoredKey 重新核对原副本与私钥，避免把属性存在误判为密钥可用。
func checkStoredKey(ctx context.Context, id deploy.Identity, der []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id.Store != "My" && id.Store != "WebHosting" {
		return errors.New("不支持此证书库")
	}
	public, err := deploy.ParseLocal(id.Store, der, true)
	if err != nil || !public.Website || !public.ID.Equal(id) {
		return errors.New("证书信息与原操作不一致")
	}
	store, err := openStore(id.Store, windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		return errors.New("无法读取绑定使用的计算机证书库")
	}
	defer windows.CertCloseStore(store, 0)
	item, err := exactContext(store, der, true)
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(item)
	return checkMachineKey(item)
}

// CheckStored 在机器 CA 库逐一核对受信任链上的目标中间证书，防止从用户缓存补链导致误报。
func (Machine) CheckStored(ctx context.Context, id deploy.Identity, der []byte, issuers []string) error {
	if err := checkStoredKey(ctx, id, der); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("目标证书无法解析")
	}
	chains, err := leaf.Verify(x509.VerifyOptions{})
	if err != nil {
		return errors.New("目标证书有效期、用途或信任链校验失败")
	}
	if len(issuers) == 0 {
		return ctx.Err()
	}
	store, err := openStore("CA", windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		return errors.New("无法打开计算机中间证书库")
	}
	defer windows.CertCloseStore(store, 0)
	for _, chain := range chains {
		if len(chain) < len(issuers)+2 {
			continue
		}
		found := true
		for i, digest := range issuers {
			raw := chain[i+1].Raw
			if fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
				found = false
				break
			}
			cert, err := matchingContext(store, raw)
			if err != nil || cert == nil {
				found = false
				break
			}
			windows.CertFreeCertificateContext(cert)
		}
		if found {
			return ctx.Err()
		}
	}
	return errors.New("计算机中间证书库与预期链不一致，请核对后复查")
}

// CheckInstalled 按完整 DER 确认机器副本仍关联私钥，并让 Windows 验证域名、用途、有效期和信任。
func (Machine) CheckInstalled(ctx context.Context, b deploy.Binding, c deploy.LocalCertificate) error {
	if err := checkStoredKey(ctx, c.ID, c.DER); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(c.DER)
	if err != nil || b.Host == "" {
		return errors.New("本机证书或站点主机名无效")
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: b.Host}); err != nil {
		return errors.New("证书有效期、主机名、用途或系统信任校验失败，请检查证书链")
	}
	return ctx.Err()
}

// CheckBindingKey 按 IIS 的库名和原指纹静默打开机器密钥，避免将空关联或不可读的私钥用作回滚目标。
func (Machine) CheckBindingKey(ctx context.Context, id deploy.Identity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	hash, err := hex.DecodeString(id.Hash)
	if err != nil || len(hash) != sha1.Size || id.Store != "My" && id.Store != "WebHosting" {
		return errors.New("IIS 证书库或指纹无效")
	}
	store, err := openStore(id.Store, windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		return errors.New("无法读取 IIS 绑定使用的计算机证书库")
	}
	defer windows.CertCloseStore(store, 0)
	item, err := findThumbprint(store, hash)
	if err != nil {
		return err
	}
	if item == nil {
		return deploy.ErrKeyUnavailable
	}
	defer windows.CertFreeCertificateContext(item)
	return checkMachineKey(item)
}

// findThumbprint 使用 Windows 的 SHA-1 索引查找指定副本。找不到时返回空值，调用方负责释放匹配的上下文。
func findThumbprint(store windows.Handle, hash []byte) (*windows.CertContext, error) {
	blob := windows.CryptDataBlob{Size: uint32(len(hash)), Data: &hash[0]}
	item, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0, windows.CERT_FIND_SHA1_HASH, unsafe.Pointer(&blob), nil)
	if errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("无法在证书库中核对原副本")
	}
	return item, nil
}

// matchingContext 只把明确不存在的副本当成空值，指纹匹配后必须逐字节复核公开 DER。
func matchingContext(store windows.Handle, der []byte) (*windows.CertContext, error) {
	hash := sha1.Sum(der)
	item, err := findThumbprint(store, hash[:])
	if err != nil || item == nil {
		return item, err
	}
	if item.EncodedCert == nil || uint32(len(der)) != item.Length || !bytes.Equal(der, unsafe.Slice(item.EncodedCert, item.Length)) {
		windows.CertFreeCertificateContext(item)
		return nil, errors.New("相同指纹的证书内容不同，请人工核对")
	}
	return item, nil
}

// exactContext 检查指纹定位的条目仍为同一证书和私钥状态，成功时由调用者释放上下文。
func exactContext(store windows.Handle, der []byte, hasKey bool) (*windows.CertContext, error) {
	item, err := matchingContext(store, der)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, errors.New("未找到原证书副本，请刷新后确认")
	}
	linked, err := keyLinked(item)
	if err != nil {
		windows.CertFreeCertificateContext(item)
		return nil, err
	}
	if linked != hasKey {
		windows.CertFreeCertificateContext(item)
		return nil, errors.New("证书或私钥关联状态发生变化，请重新核对")
	}
	return item, nil
}

// Add 仅写入 LocalMachine 的个人证书库。公开证书不进入中间 CA 或根存储。
func (Machine) Add(ctx context.Context, b *deploy.Bundle, upgrade bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b == nil || b.Leaf == nil || b.Leaf.IsCA || len(b.Leaf.Raw) == 0 {
		return errors.New("不是有效的网站证书")
	}
	if b.Key != nil {
		mode := uint32(windows.CERT_STORE_ADD_NEW)
		if upgrade {
			mode = windows.CERT_STORE_ADD_USE_EXISTING
		}
		return importWithKey(ctx, "My", b, mode)
	}
	if upgrade {
		return errors.New("没有可补充的私钥")
	}
	store, err := openStore("My", 0)
	if err != nil {
		return errors.New("无法打开计算机个人证书库，请检查管理员权限")
	}
	defer windows.CertCloseStore(store, 0)
	return addPublic(store, b.Leaf.Raw)
}

// addPublic 使用仅新增模式，不覆盖目标证书上已有的属性或私钥关联。
func addPublic(store windows.Handle, der []byte) error {
	if len(der) == 0 {
		return errors.New("未提供公开证书")
	}
	leaf, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return errors.New("Windows 无法识别此公开证书")
	}
	defer windows.CertFreeCertificateContext(leaf)
	if err = windows.CertAddCertificateContextToStore(store, leaf, windows.CERT_STORE_ADD_NEW, nil); err != nil {
		return fmt.Errorf("无法新增公开证书，请核对是否已有相同副本及写入权限: %w", err)
	}
	return nil
}

// Remove 只移除已精确核对的系统存储条目，不删除任何密钥容器或编辑网站配置。
func (Machine) Remove(ctx context.Context, c deploy.LocalCertificate) error {
	if c.ID.Store != "My" && c.ID.Store != "WebHosting" {
		return errors.New("不允许操作此证书库")
	}
	parsed, err := deploy.ParseLocal(c.ID.Store, c.DER, c.HasKey)
	if err != nil || !parsed.Website || !parsed.ID.Equal(c.ID) {
		return errors.New("待移除的证书内容或指纹不匹配")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	store, err := openStore(c.ID.Store, 0)
	if err != nil {
		return errors.New("无法打开目标证书库，请检查管理员权限")
	}
	defer windows.CertCloseStore(store, 0)
	return removeExact(store, c.DER, c.HasKey)
}

// removeExact 操作由调用方选定的证书库句柄，确保删除前再次检查同一副本。
func removeExact(store windows.Handle, der []byte, hasKey bool) error {
	item, err := exactContext(store, der, hasKey)
	if err != nil {
		return err
	}
	// CertDeleteCertificateFromStore 即使失败也会释放该上下文，不可再手动释放。
	if err = windows.CertDeleteCertificateFromStore(item); err != nil {
		return errors.New("Windows 未能移除证书，请检查证书库权限")
	}
	return nil
}
