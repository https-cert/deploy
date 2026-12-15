// Package platform 对接 Windows 管理接口，所有输入均通过结构化参数传递。
package platform

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// Machine 使用计算机证书库与 IIS 管理程序集。
type Machine struct{}

//go:embed iis.ps1
var script string

// invoke 用固定脚本管理绑定，命令行不含凭据、PFX 或站点数据。
func invoke(ctx context.Context, action string, b deploy.Binding, hash string, out any) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"action": action, "binding": b, "hash": hash})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NonInteractive", "-NoProfile", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = bytes.NewReader(body)
	raw, err := cmd.Output()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("Windows 操作 %s 失败，请检查权限、IIS 管理工具和绑定状态", action)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return errors.New("Windows 管理接口返回无效数据")
	}
	return nil
}

// List 仅列出现有 HTTPS 绑定，不创建站点，也不改变 HTTP 配置。
func (Machine) List(ctx context.Context) ([]deploy.Binding, error) {
	var items []deploy.Binding
	err := invoke(ctx, "list", deploy.Binding{}, "", &items)
	return items, err
}

// Switch 在原绑定上仅切换证书，不重建绑定、不重启站点。
func (Machine) Switch(ctx context.Context, b deploy.Binding, hash string) error {
	return invoke(ctx, "switch", b, hash, nil)
}

// Verify 通过独立 TLS 连接确认实际生效的叶证书。
func (Machine) Verify(ctx context.Context, b deploy.Binding, der []byte) error {
	return deploy.VerifyTLS(ctx, b, der)
}

// openStore 只打开已有计算机级存储，避免意外创建新证书库。
func openStore(name string, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_OPEN_EXISTING_FLAG|flags, uintptr(unsafe.Pointer(p)))
}

// addIssuer 只加入已验证路径上的中间 CA，绝不更改根信任。
func addIssuer(der []byte) error {
	store, err := openStore("CA", 0)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	item, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(item)
	return windows.CertAddCertificateContextToStore(store, item, windows.CERT_STORE_ADD_USE_EXISTING, nil)
}

// Import 将一次性 PFX 直接交给 CryptoAPI，不设置私钥可导出标志。
func (Machine) Import(ctx context.Context, name string, b *deploy.Bundle) error {
	return importWithKey(ctx, name, b, windows.CERT_STORE_ADD_REPLACE_EXISTING)
}

// importWithKey 复用已验证部署链路，手动导入使用仅新增或合并属性模式，不替换已有副本。
func importWithKey(ctx context.Context, name string, b *deploy.Bundle, disposition uint32) error {
	for _, ca := range b.Chain {
		if err := addIssuer(ca.Raw); err != nil {
			return fmt.Errorf("导入中间证书失败: %w", err)
		}
	}
	item := deploy.Binding{Store: name, Hash: b.Hash}
	var exists bool
	if err := invoke(ctx, "hasKey", item, "", &exists); err != nil {
		return err
	}
	if exists {
		if disposition != windows.CERT_STORE_ADD_REPLACE_EXISTING {
			return errors.New("证书已关联私钥，请刷新后核对")
		}
		return nil
	}
	store, err := openStore(name, 0)
	if err != nil {
		return fmt.Errorf("打开证书库失败: %w", err)
	}
	defer windows.CertCloseStore(store, 0)
	data, pwd, err := b.PFX()
	if err != nil {
		return errors.New("生成内存 PFX 失败")
	}
	defer clear(data)
	password, err := windows.UTF16FromString(pwd)
	if err != nil {
		return err
	}
	defer clear(password)
	memory, err := windows.PFXImportCertStore(&windows.CryptDataBlob{Size: uint32(len(data)), Data: &data[0]}, &password[0], windows.CRYPT_MACHINE_KEYSET)
	if err != nil {
		return fmt.Errorf("Windows 无法导入 PFX: %w", err)
	}
	defer windows.CertCloseStore(memory, 0)
	leaf, err := windows.CertEnumCertificatesInStore(memory, nil)
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(leaf)
	if !bytes.Equal(unsafe.Slice(leaf.EncodedCert, leaf.Length), b.Leaf.Raw) {
		return errors.New("导入后的证书与预期不符")
	}
	if disposition == windows.CERT_STORE_ADD_USE_EXISTING {
		// 只有与已核对的公开证书完全一致，且仍未关联私钥，才能补充属性。
		current, err := exactContext(store, b.Leaf.Raw, false)
		if err != nil {
			return err
		}
		defer windows.CertFreeCertificateContext(current)
	}
	if err = windows.CertAddCertificateContextToStore(store, leaf, disposition, nil); err != nil {
		return fmt.Errorf("写入证书库失败: %w", err)
	}
	if err = invoke(ctx, "hasKey", item, "", &exists); err != nil {
		return err
	}
	if !exists {
		return errors.New("新证书缺少机器私钥")
	}
	return nil
}
