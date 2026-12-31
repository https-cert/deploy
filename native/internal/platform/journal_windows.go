package platform

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
)

// machineJournal 受限目录独立于每个用户的服务目录，停用或卸载服务仍保留未完成的操作。
func machineJournal(owner string) *agent.JournalStore {
	base, baseErr := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	store := configStore{dir: filepath.Join(base, "ANSSLRecovery"), protect: protectMachine}
	guard := &bootService{store: store}
	// lock 使用独占句柄协调所有 Windows 会话，崩溃后由操作系统释放。
	lock := func() (func(), error) {
		if baseErr != nil {
			return nil, baseErr
		}
		if err := guard.createPrivateDir(); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := checkPrivateDir(store.dir); err != nil {
			return nil, err
		}
		h, err := guard.lease("operations.lock")
		if err != nil || h == nil {
			return nil, err
		}
		return func() { _ = h.Close() }, nil
	}
	return &agent.JournalStore{Owner: owner, Lock: lock, Read: store.readJournal, Write: store.writeJournal}
}

// checkPrivateDir 禁止重解析点及普通用户可访问的目录，DPAPI 机器密文须依赖目录权限隔离。
func checkPrivateDir(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attr, err := windows.GetFileAttributes(p)
	if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("整机恢复目录无效")
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	expected, err := windows.SecurityDescriptorFromString(privateDirACL)
	if err != nil {
		return err
	}
	if sd.String() != expected.String() {
		return errors.New("整机恢复目录权限异常，请检查 SYSTEM 和管理员权限")
	}
	return nil
}
