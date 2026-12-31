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
	return invokeScript(ctx, script, action, map[string]any{"action": action, "binding": b, "hash": hash}, out)
}

// invokeScript 仅接受编译进程序的固定脚本，避免在命令行拼接站点名、路径或程序集位置。
func invokeScript(ctx context.Context, scriptText, action string, input, out any) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, `WindowsPowerShell\v1.0\powershell.exe`), "-NoLogo", "-NonInteractive", "-NoProfile", "-Command", scriptText)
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
	info, err := iisComponents()
	if err != nil || info.IIS && !info.Administration {
		return nil, errors.New("无法确认 IIS 绑定，请检查服务登记和管理组件权限")
	}
	if !info.Administration {
		return nil, nil
	}
	var items []deploy.Binding
	err = invoke(ctx, "list", deploy.Binding{}, "", &items)
	return items, err
}

// Switch 在原绑定上仅切换证书，不重建绑定、不重启站点。
func (m Machine) Switch(ctx context.Context, b deploy.Binding, hash string) error {
	// 回滚可能在正式切换几十秒后发生。只复核此次要写入的副本，避免依赖已经失效的新私钥。
	if err := m.CheckBindingKey(ctx, deploy.Identity{Store: b.Store, Hash: hash}); err != nil {
		return err
	}
	var committed bool
	if err := invoke(ctx, "switch", b, hash, &committed); err != nil {
		return err
	}
	if !committed {
		return deploy.ErrCommitAttempt
	}
	return nil
}

// Verify 通过独立 TLS 连接确认实际生效的叶证书。
func (Machine) Verify(ctx context.Context, b deploy.Binding, der []byte) error {
	return deploy.VerifyTLS(ctx, b, der)
}

// VerifyChain 除叶证书和系统信任外，核对 Windows 实际发送的中间证书。
func (Machine) VerifyChain(ctx context.Context, b deploy.Binding, leaf []byte, issuers []string) error {
	return deploy.VerifyChainTLS(ctx, b, leaf, issuers)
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
	// 证书已存在时保留现有属性，避免仅更新中间链而反复改写系统证书库。
	if err = windows.CertAddCertificateContextToStore(store, item, windows.CERT_STORE_ADD_NEW, nil); err != nil && !errors.Is(err, syscall.Errno(windows.CRYPT_E_EXISTS)) {
		return err
	}
	actual, err := matchingContext(store, der)
	if err != nil || actual == nil {
		return errors.New("未能在计算机 CA 存储中核实目标中间证书")
	}
	windows.CertFreeCertificateContext(actual)
	return nil
}

// Import 将一次性 PFX 直接交给 CryptoAPI，不设置私钥可导出标志。
func (Machine) Import(ctx context.Context, name string, b *deploy.Bundle) error {
	return importWithKey(ctx, name, b, windows.CERT_STORE_ADD_REPLACE_EXISTING)
}

// importWithKey 复用已验证部署链路，手动导入使用仅新增或合并属性模式，不替换已有副本。
func importWithKey(ctx context.Context, name string, b *deploy.Bundle, disposition uint32) error {
	if err := (Machine{}).EnsureIssuers(ctx, b); err != nil {
		return err
	}
	return importLeaf(ctx, name, b, disposition)
}

// EnsureIssuers 只处理可信路径中已校验的中间 CA，不触碰机器私钥和根存储。
func (Machine) EnsureIssuers(ctx context.Context, b *deploy.Bundle) error {
	for _, ca := range b.Chain {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := addIssuer(ca.Raw); err != nil {
			return fmt.Errorf("导入中间证书失败: %w", err)
		}
	}
	return nil
}

// importLeaf 只向指定个人证书库写入目标叶证书和关联的私钥。
func importLeaf(ctx context.Context, name string, b *deploy.Bundle, disposition uint32) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := openStore(name, 0)
	if err != nil {
		return fmt.Errorf("打开证书库失败: %w", err)
	}
	defer windows.CertCloseStore(store, 0)
	existing, err := matchingContext(store, b.Leaf.Raw)
	if err != nil {
		return err
	}
	if existing != nil {
		defer windows.CertFreeCertificateContext(existing)
		linked, err := keyLinked(existing)
		if err != nil {
			return err
		}
		if disposition == windows.CERT_STORE_ADD_NEW || linked && disposition != windows.CERT_STORE_ADD_REPLACE_EXISTING {
			return errors.New("证书或私钥关联已变化，请刷新后核对")
		}
		if linked {
			return checkMachineKey(existing)
		}
		disposition = windows.CERT_STORE_ADD_USE_EXISTING
	} else if disposition == windows.CERT_STORE_ADD_USE_EXISTING {
		return errors.New("待补充私钥的原副本已移除")
	} else {
		// 首次写入一律仅新增，防止覆盖预检后其他程序刚安装的副本。
		disposition = windows.CERT_STORE_ADD_NEW
	}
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
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = windows.CertAddCertificateContextToStore(store, leaf, disposition, nil); err != nil {
		return fmt.Errorf("写入证书库失败: %w", err)
	}
	actual, err := exactContext(store, b.Leaf.Raw, true)
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(actual)
	return checkMachineKey(actual)
}
