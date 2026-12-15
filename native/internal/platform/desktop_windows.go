// Package platform 使用当前 Windows 用户的身份管理桌面程序和本地加密配置。
package platform

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
)

// Open 使用当前用户的本地数据目录。普通启动和同一账号的管理员启动共享设备标识。
func Open(version string) (*agent.Agent, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return nil, errors.New("无法定位当前用户的本地数据目录")
	}
	store := configStore{dir: dir, protect: protect}
	cfg, err := store.load()
	if err != nil {
		return nil, err
	}
	return agent.New(Machine{}, cfg, store.save, version, windows.GetCurrentProcessToken().IsElevated()), nil
}

// protect 使用当前用户的 DPAPI，不启用机器范围解密，也不弹出凭据窗口。
func protect(src []byte, encrypt bool) ([]byte, error) {
	if len(src) == 0 {
		return nil, errors.New("本机配置为空")
	}
	input := windows.DataBlob{Size: uint32(len(src)), Data: &src[0]}
	var dst windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	} else {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(dst.Data)))
	blob := unsafe.Slice(dst.Data, dst.Size)
	defer clear(blob)
	return append([]byte(nil), blob...), nil
}

// RestartAsAdmin 仅在用户点击时通过系统对话框请求管理员权限，不传密钥或部署指令。
func RestartAsAdmin() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	args, _ := windows.UTF16PtrFromString(fmt.Sprintf("--wait-for=%d", os.Getpid()))
	return windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
}

// WaitForExit 等待原窗口退出后再竞争单实例锁，避免新进程只唤醒旧窗口。
func WaitForExit(pid uint32) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	result, err := windows.WaitForSingleObject(h, 30000)
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return errors.New("等待原窗口退出超时")
	}
	return nil
}
