package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/egoist/mygo"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	checkUpgrade  = "--check-service-upgrade"
	checkRemoval  = "--check-service-removal"
	syncService   = "--sync-deployment-service"
	removeService = "--remove-deployment-service"
)

// installedDesktop 只接受本账号安装器登记的程序，UAC 换用另一个管理员账号时不能误操作其他服务。
func installedDesktop() bool {
	const uninstallKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\cn.anssl.desktop`
	k, err := registry.OpenKey(registry.CURRENT_USER, uninstallKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	dir, _, err := k.GetStringValue("InstallLocation")
	if err != nil || !filepath.IsAbs(dir) {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	actual, err := os.Stat(exe)
	if err != nil {
		return false
	}
	want, err := os.Stat(filepath.Join(dir, "ANSSL.exe"))
	return err == nil && os.SameFile(actual, want)
}

// runInstaller 查询命令以零退出表示无需操作。写操作由交互式安装器确认并提权，完成后再从原账号复查。
func runInstaller(action, version string) error {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return err
	}
	b, err := currentService(version, configStore{dir: dir, protect: protect})
	if err != nil {
		return err
	}
	state, err := b.registered()
	if err != nil || !state.Enabled {
		return err
	}
	if state.Version != "" && mygo.CompareUpdateVersions(state.Version, version) > 0 {
		return errors.New("后台服务版本较新，请使用匹配的安装程序")
	}
	if (action == checkUpgrade || action == syncService) && !state.Outdated {
		return nil
	}
	switch action {
	case checkUpgrade, checkRemoval:
		return errors.New("当前账号的后台服务需要维护")
	case syncService, removeService:
		if !windows.GetCurrentProcessToken().IsElevated() || !installedDesktop() {
			return errors.New("请使用安装本程序的管理员账号")
		}
	default:
		return errors.New("不支持的维护命令")
	}
	lease, err := lockAccount(b.user)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err = b.take(); err != nil {
		return err
	}
	defer b.close()
	if action == syncService {
		return b.repair(context.Background())
	}
	// 不能解密时要求先从恢复界面备份，卸载器没有清空配置的权限。
	cfg, err := b.load()
	if err != nil {
		return err
	}
	_, err = b.change(context.Background(), false, cfg)
	return err
}
