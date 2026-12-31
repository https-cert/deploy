package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
	"uuid"

	"github.com/egoist/mygo"
	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// archiveMigrationBackup 停用服务前将升级备份移到独立受限目录，避免清理遗漏导致无法再次安装。
func (b *bootService) archiveMigrationBackup() error {
	src := filepath.Join(b.store.dir, configDirectory, configBackup)
	info, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("服务升级备份文件无效")
	}
	backup := &bootService{store: configStore{dir: b.store.dir + "-backup-" + uuid.New().String()}}
	if err = backup.createPrivateDir(); err != nil {
		return err
	}
	// 同卷移动原始密文，进程中断后重试时不会覆盖先前已经归档的备份。
	if err = os.Rename(src, filepath.Join(backup.store.dir, configBackup)); err != nil {
		_ = os.Remove(backup.store.dir)
	}
	return err
}

// reset 仅在明确确认且原服务配置仍无法读取时执行，独立备份目录继续沿用管理员和 SYSTEM 专有权限。
func (b *bootService) reset(ctx context.Context) (bool, error) {
	if b.release == nil || !windows.GetCurrentProcessToken().IsElevated() {
		return true, errors.New("需要管理员接管服务")
	}
	if _, err := b.load(); errors.Is(err, errNewerConfig) {
		return true, err
	} else if err == nil {
		return true, errors.New("配置已恢复，请重新检测")
	}
	backup := &bootService{store: configStore{dir: b.store.dir + "-backup-" + uuid.New().String()}}
	if err := backup.createPrivateDir(); err != nil {
		return true, fmt.Errorf("创建备份目录失败: %w", err)
	}
	if err := b.store.backup(filepath.Join(backup.store.dir, "service.dat")); err != nil {
		return true, fmt.Errorf("服务配置备份失败，原文件已保留: %w", err)
	}
	if err := b.user.backup(filepath.Join(backup.store.dir, "user.dat")); err != nil {
		return true, fmt.Errorf("用户配置备份失败，原文件已保留: %w", err)
	}
	// 不复用开机服务启用前的旧密钥或旧授权，避免重新启用已被用户撤销的目标。
	return b.change(ctx, false, agent.Config{LocalOnly: true})
}

// configureRecovery 三次重启后停止重试，避免配置损坏时持续拉起服务。正常停止不触发恢复。
func (b *bootService) configureRecovery(service *mgr.Service) error {
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		{Type: mgr.NoAction},
	}
	if err := service.SetRecoveryActions(actions, 24*60*60); err != nil {
		return fmt.Errorf("设置服务故障恢复失败: %w", err)
	}
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("设置服务异常退出恢复失败: %w", err)
	}
	// 事件源可能已随旧版本登记，重复安装不应影响服务可用性。
	_ = eventlog.InstallAsEventCreate(b.name, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
}

// logFailure 只记录固定故障分类，不输出文件内容、账号、凭据和部署材料。
func (b *bootService) logFailure(id uint32, message string) {
	if b.name == "" {
		return
	}
	log, err := eventlog.Open(b.name)
	if err != nil {
		return
	}
	defer log.Close()
	_ = log.Error(id, message)
}

// logAudit 服务没有交互式桌面，仅向已注册的事件源写入匿名巡检变化计数。
func (b *bootService) logAudit(summary string, warning bool) {
	log, err := eventlog.Open(b.name)
	if err != nil {
		return
	}
	defer log.Close()
	if warning {
		_ = log.Warning(201, summary)
	} else {
		_ = log.Info(202, summary)
	}
}

// stopService 幂等停止当前副本，处理 SCM 仍在启动或已经停止的情况。
func stopService(ctx context.Context, service *mgr.Service) error {
	state, err := service.Query()
	if err != nil {
		return err
	}
	if state.State == svc.Stopped {
		return nil
	}
	if state.State == svc.StartPending {
		if err := waitForState(ctx, service, svc.Running); err != nil {
			if current, e := service.Query(); e == nil && current.State == svc.Stopped {
				return nil
			}
			return err
		}
	}
	if state.State != svc.StopPending {
		if _, err = service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitForState(ctx, service, svc.Stopped)
}

// startService 仅在服务成功解密配置并报告就绪后返回成功。
func startService(ctx context.Context, service *mgr.Service) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitForState(ctx, service, svc.Running)
}

// repair 只管理持锁账号的服务。原配置留在受保护目录，版本信息在启动成功后才更新。
func (b *bootService) repair(parent context.Context) error {
	if !windows.GetCurrentProcessToken().IsElevated() || b.release == nil {
		return errors.New("请以管理员身份接管服务")
	}
	if _, err := b.load(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService(b.name)
	if err != nil {
		return err
	}
	defer service.Close()
	cfg, err := b.verify(service)
	if err != nil {
		return err
	}
	if installed, ok := strings.CutPrefix(cfg.Description, serviceDescription); ok && mygo.CompareUpdateVersions(installed, b.version) > 0 {
		return errors.New("后台服务版本较新，请先更新桌面程序")
	}
	if cfg.StartType != mgr.StartAutomatic {
		if err := windows.ChangeServiceConfig(service.Handle, windows.SERVICE_NO_CHANGE, mgr.StartAutomatic, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil); err != nil {
			return err
		}
	}
	if err = b.configureRecovery(service); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	err = syncProgram(ctx, exe, b.executable(), func(ctx context.Context) error { return stopService(ctx, service) }, func(ctx context.Context) error { return startService(ctx, service) })
	if err != nil {
		b.logFailure(3, "ANSSL 后台服务升级或启动失败，请在连接设置中检查后台版本和运行状态。")
		return err
	}
	description, err := windows.UTF16PtrFromString(serviceDescription + b.version)
	if err != nil {
		return err
	}
	data := windows.SERVICE_DESCRIPTION{Description: description}
	if err = windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_DESCRIPTION, (*byte)(unsafe.Pointer(&data))); err != nil {
		return fmt.Errorf("服务已更新，记录服务版本失败: %w", err)
	}
	return nil
}
