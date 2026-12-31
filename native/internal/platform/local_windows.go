package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

var getCertProperty = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertGetCertificateContextProperty")

// keyLinked 只检查提供程序属性。只有明确缺少该属性才视为纯公开证书，读取异常禁止写入。
func keyLinked(item *windows.CertContext) (bool, error) {
	const certKeyProvInfoPropID = 2
	var size uint32
	ok, _, err := getCertProperty.Call(uintptr(unsafe.Pointer(item)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&size)))
	if ok != 0 && size > 0 {
		return true, nil
	}
	if ok == 0 && errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) {
		return false, nil
	}
	return false, errors.New("无法确认私钥关联状态")
}

// readStore 仅打开已存在的计算机证书库。下一次枚举会释放前一条上下文，必须先复制 DER。
func readStore(ctx context.Context, name string, inventory *deploy.LocalInventory) error {
	store, err := openStore(name, windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		if name == "WebHosting" && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND))) {
			return nil
		}
		return fmt.Errorf("无法读取 %s 证书库，请检查权限", name)
	}
	defer windows.CertCloseStore(store, 0)
	var prev *windows.CertContext
	bad := 0
	for {
		item, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil {
			if errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return fmt.Errorf("%s 证书库枚举中断", name)
		}
		if ctx.Err() != nil {
			windows.CertFreeCertificateContext(item)
			return ctx.Err()
		}
		prev = item
		if item.EncodedCert == nil || item.Length == 0 || item.Length > 4<<20 {
			bad++
			continue
		}
		der := bytes.Clone(unsafe.Slice(item.EncodedCert, item.Length))
		linked, err := keyLinked(item)
		if err != nil {
			windows.CertFreeCertificateContext(item)
			return fmt.Errorf("%s 证书库存在无法核对的条目，%w", name, err)
		}
		c, err := deploy.ParseLocal(name, der, linked)
		if err != nil {
			bad++
			continue
		}
		inventory.Items = append(inventory.Items, c)
	}
	if bad != 0 {
		return fmt.Errorf("%s 中有 %d 张证书无法解析", name, bad)
	}
	return nil
}

// systemFile 只检测固定系统路径，不能从当前目录或 PATH 中解析程序。
func systemFile(path string) bool {
	stat, err := os.Stat(path)
	return err == nil && stat.Mode().IsRegular()
}

// iisComponents 同时核对 Web 服务与文件，保留组件缺失、未安装和无法确认三种状态。
func iisComponents() (deploy.LocalInventory, error) {
	var info deploy.LocalInventory
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return info, err
	}
	dir := filepath.Join(system, "inetsrv")
	info.Manager = systemFile(filepath.Join(dir, "InetMgr.exe"))
	info.IIS, err = installedService("W3SVC")
	if err != nil {
		return info, err
	}
	for _, file := range []string{"w3wp.exe", "Microsoft.Web.Administration.dll"} {
		stat, err := os.Stat(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !stat.Mode().IsRegular() {
			return info, errors.New("无法确认 IIS 组件状态")
		}
		if file == "w3wp.exe" {
			info.IIS = true
		} else {
			info.Administration = true
		}
	}
	return info, nil
}

// Inspect 仅在本地显示公开清单。一个库缺失时保留另一个库的结果，不影响云端证书操作。
func (Machine) Inspect(ctx context.Context) deploy.LocalInventory {
	info, err := iisComponents()
	var notes []string
	if err != nil {
		notes = append(notes, "无法检测 IIS 组件")
	}
	for _, name := range []string{"My", "WebHosting"} {
		if err := readStore(ctx, name, &info); err != nil {
			notes = append(notes, err.Error())
		}
	}
	info.Problem = strings.Join(notes, "。")
	return info
}

// Environment 以实际进程令牌检查 PowerShell、证书库和 IIS 读权限，不调用任何写入动作。
func (m Machine) Environment(ctx context.Context) agent.Environment {
	info := m.Inspect(ctx)
	sample := agent.Environment{Build: windows.RtlGetVersion().BuildNumber, Store: info.Problem == "", IIS: info.IIS, Management: info.Administration}
	var ready bool
	sample.PowerShell = invoke(ctx, "probe", deploy.Binding{}, "", &ready) == nil && ready
	if sample.PowerShell && info.Administration && windows.GetCurrentProcessToken().IsElevated() {
		_, err := m.List(ctx)
		sample.BindingRead = err == nil
	}
	return sample
}

// OpenConsole 只在用户点击时打开系统管理器，不接收任意命令、站点名、证书内容或参数。
func OpenConsole(iis bool) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return errors.New("未能定位 Windows 系统目录")
	}
	cmd := exec.Command(filepath.Join(dir, "mmc.exe"), filepath.Join(dir, "certlm.msc"))
	if iis {
		cmd = exec.Command(filepath.Join(dir, "inetsrv", "InetMgr.exe"))
		if !systemFile(cmd.Path) {
			return errors.New("未检测到 IIS 管理控制台，请先启用 IIS 管理工具")
		}
	}
	if err = cmd.Start(); err != nil {
		return errors.New("无法打开管理器，请检查组件和管理员权限")
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
