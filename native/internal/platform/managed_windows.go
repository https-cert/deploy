package platform

import (
	"bytes"
	"context"
	"crypto/sha1" // Windows 系统证书库使用 SHA-1 查找副本，找到后再比较完整 DER。
	"errors"
	"fmt"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// exactContext 检查指纹定位的条目仍为同一证书和私钥状态，成功时由调用者释放上下文。
func exactContext(store windows.Handle, der []byte, hasKey bool) (*windows.CertContext, error) {
	hash := sha1.Sum(der)
	blob := windows.CryptDataBlob{Size: uint32(len(hash)), Data: &hash[0]}
	item, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, 0, windows.CERT_FIND_SHA1_HASH, unsafe.Pointer(&blob), nil)
	if err != nil {
		return nil, errors.New("未找到原证书副本，请刷新后确认")
	}
	linked, err := keyLinked(item)
	if err != nil {
		windows.CertFreeCertificateContext(item)
		return nil, err
	}
	if item.EncodedCert == nil || uint32(len(der)) != item.Length || !bytes.Equal(der, unsafe.Slice(item.EncodedCert, item.Length)) || linked != hasKey {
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
