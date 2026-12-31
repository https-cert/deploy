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
	return openAccount(version, true)
}

// openAccount 复用单实例和交接机制，脚本只在明确请求修复时更新服务副本。
func openAccount(version string, autoRepair bool) (*agent.Agent, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return nil, errors.New("无法定位当前用户的本地数据目录")
	}
	user := configStore{dir: dir, protect: protect}
	// Windows 桌面单实例锁只覆盖窗口，另用账号文件锁协调管理命令和不同登录会话。
	lease, err := lockAccount(user)
	if err != nil {
		return nil, err
	}
	a, err := openWindows(version, user, autoRepair)
	if err != nil {
		lease.Close()
		return nil, err
	}
	closeSession := a.Startup.Close
	a.Startup.Close = func() {
		closeSession()
		_ = lease.Close()
	}
	return a, nil
}

// protect 使用当前用户的 DPAPI，不启用机器范围解密，也不弹出凭据窗口。
func protect(src []byte, encrypt bool) ([]byte, error) {
	return protectData(src, encrypt, 0)
}

// protectMachine 仅配合服务专用目录使用，允许 LocalSystem 在用户尚未登录时解密。
func protectMachine(src []byte, encrypt bool) ([]byte, error) {
	return protectData(src, encrypt, windows.CRYPTPROTECT_LOCAL_MACHINE)
}

// protectData 加密时指定保护范围，解密时由 DPAPI 读取密文内的范围。
func protectData(src []byte, encrypt bool, scope uint32) ([]byte, error) {
	if len(src) == 0 {
		return nil, errors.New("本机配置为空")
	}
	input := windows.DataBlob{Size: uint32(len(src)), Data: &src[0]}
	var dst windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN|scope, &dst)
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

// lockAccount 借助文件区间锁串行化用户配置的读改写，进程结束后由 Windows 释放。
func lockAccount(user configStore) (*os.File, error) {
	dir, err := user.openDir()
	if err != nil {
		return nil, errors.New("无法打开账号数据目录")
	}
	defer dir.Close()
	f, err := dir.OpenFile("session.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, errors.New("无法打开账号配置锁")
	}
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		f.Close()
		return nil, errors.New("同一账号的窗口或管理命令仍在使用配置，请稍后重试")
	}
	return f, nil
}

// OpenManagement 只读检查避免接管服务、加载凭据或升级程序。写命令与窗口共用独占交接逻辑。
func OpenManagement(version string, observer bool) (*agent.Agent, error) {
	if !observer {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return nil, os.ErrPermission
		}
		return openAccount(version, false)
	}
	b, err := currentService(version, configStore{})
	if err != nil {
		return nil, err
	}
	state, err := b.registered()
	if err != nil {
		return nil, errors.New("无法核对 Windows 服务登记")
	}
	a := agent.New(Machine{}, agent.Config{}, nil, version, windows.GetCurrentProcessToken().IsElevated())
	a.Observer = true
	a.Startup = &agent.Startup{ServiceState: state, Check: b.registered, LastServiceCheck: b.lastServiceCheck}
	return a, nil
}
