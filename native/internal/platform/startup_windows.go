package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/egoist/mygo"
	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const privateDirACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
const servicePrefix = "ANSSLDeployment-"
const serviceDescription = "Windows 启动后接收 ANSSL 已授权的 IIS 和计算机证书库部署任务。版本 "
const handoffTimeout = 135 * time.Second // 包含 70 秒任务、35 秒独立回滚、10 秒上报与交接余量。

// bootService 每个 Windows 账号使用单独的服务和受限目录。管理员窗口与服务共用唯一的活动配置。
type bootService struct {
	version string      // version 是当前桌面发行版，用于检测是否需要升级服务副本。
	name    string      // name 来自系统账号 SID 的摘要，不含账号名或云端凭据。
	store   configStore // store 使用受限目录与机器 DPAPI，服务无需交互登录。
	user    configStore // user 是关闭服务后恢复使用的当前用户 DPAPI 存储。
	release func()      // release 非空表示管理员窗口持有配置和任务通道。
}

// serviceLocation 只允许固定前缀和十六进制账号标识，路径不接受用户传入的安装位置。
func serviceLocation(name string) (*bootService, error) {
	suffix, ok := strings.CutPrefix(name, servicePrefix)
	if _, err := hex.DecodeString(suffix); !ok || err != nil || len(suffix) != 32 {
		return nil, errors.New("开机部署服务名称无效")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, err
	}
	return &bootService{name: name, store: configStore{dir: filepath.Join(base, name), protect: protectMachine}}, nil
}

// executable 系统服务从受保护的程序副本启动，便携版原目录不在系统启动路径内。
func (b *bootService) executable() string { return filepath.Join(b.store.dir, "ANSSL.exe") }

// registered 普通窗口仅查询服务，不需要管理权限。操作前需核对完整命令，避免接管同名服务。
func (b *bootService) registered() (agent.ServiceState, error) {
	var state agent.ServiceState
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return state, err
	}
	defer windows.CloseServiceHandle(h)
	name, err := windows.UTF16PtrFromString(b.name)
	if err != nil {
		return state, err
	}
	handle, err := windows.OpenService(h, name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	service := mgr.Service{Name: b.name, Handle: handle}
	defer service.Close()
	cfg, err := b.verify(&service)
	if err != nil {
		return state, err
	}
	state.Enabled = true
	if version, ok := strings.CutPrefix(cfg.Description, serviceDescription); ok {
		state.Version = version
	}
	state.Outdated = state.Version == "" || mygo.CompareUpdateVersions(b.version, state.Version) > 0
	status, err := service.Query()
	state.Running = err == nil && status.State == svc.Running
	if state.Running {
		state.Runtime = b.readStatus()
	}
	switch {
	case cfg.StartType != mgr.StartAutomatic:
		// 不在管理员打开窗口时自动重新启用被手动禁用的服务。
		state.Outdated = false
		state.Problem = "服务启动类型已变更，请修复开机部署服务。"
	case err != nil || status.State != svc.Running && status.State != svc.StartPending:
		state.Problem = "后台服务未运行，请以管理员身份修复。"
	case state.Outdated:
		state.Problem = "服务副本待更新。请以管理员身份打开 ANSSL 同步后台版本。"
	case mygo.CompareUpdateVersions(state.Version, b.version) > 0:
		state.Problem = "后台服务比当前桌面程序新，请先更新桌面程序。"
	}
	return state, nil
}

// verify 只管理本程序为此账号登记的服务，拒绝覆盖其他服务。
func (b *bootService) verify(service *mgr.Service) (mgr.Config, error) {
	cfg, err := service.Config()
	if err != nil {
		return cfg, err
	}
	if !strings.EqualFold(cfg.BinaryPathName, syscall.EscapeArg(b.executable())+" "+serviceArg) {
		return cfg, errors.New("已有同名服务，路径与 ANSSL 不一致")
	}
	return cfg, nil
}

// currentService 从当前访问令牌确定服务，维护入口不能传入任意服务名或安装路径。
func currentService(version string, user configStore) (*bootService, error) {
	account, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	id := sha256.Sum256([]byte(account.User.Sid.String()))
	b, err := serviceLocation(servicePrefix + hex.EncodeToString(id[:16]))
	if err != nil {
		return nil, err
	}
	b.user, b.version = user, version
	return b, nil
}

// take 等待上一位执行器完成部署，超时后不抢占通道。
func (b *bootService) take() error {
	ctx, cancel := context.WithTimeout(context.Background(), handoffTimeout)
	defer cancel()
	release, err := claimDesktop(ctx, b.lease, 100*time.Millisecond)
	if err == nil {
		b.release = release
	}
	return err
}

// openWindows 普通窗口只查询服务。管理员接管后再读取配置，损坏时保留锁并进入受限恢复界面。
func openWindows(version string, user configStore, autoRepair bool) (*agent.Agent, error) {
	b, err := currentService(version, user)
	if err != nil {
		return nil, err
	}
	state, err := b.registered()
	if err != nil {
		return nil, fmt.Errorf("无法核对 Windows 开机部署服务: %w", err)
	}
	admin := windows.GetCurrentProcessToken().IsElevated()
	var cfg agent.Config
	var recovery bool
	switch {
	case !state.Enabled:
		if cfg, err = user.load(); err != nil {
			return nil, err
		}
	case admin:
		if state.Version != "" && mygo.CompareUpdateVersions(state.Version, version) > 0 {
			return nil, errors.New("后台服务版本较新，请先更新桌面程序")
		}
		// 服务仍有登记但专用目录被移除时重建受限空目录，允许锁定后进入配置恢复界面。
		if _, statErr := os.Lstat(b.store.dir); errors.Is(statErr, os.ErrNotExist) {
			if err := b.createPrivateDir(); err != nil {
				return nil, fmt.Errorf("无法恢复服务目录: %w", err)
			}
		}
		if err = b.take(); err != nil {
			return nil, err
		}
		if cfg, err = b.load(); errors.Is(err, errNewerConfig) {
			b.close()
			return nil, err
		} else if err != nil {
			recovery = true
		} else if state.Outdated && autoRepair {
			// 老服务没有版本标记，首次由管理员接管时一并迁移故障恢复设置。
			if err = b.repair(context.Background()); err != nil {
				state.Problem = "后台升级未完成，请在连接设置中修复服务。" + err.Error()
			} else if current, e := b.registered(); e == nil {
				state = current
			}
		}
	}
	a := agent.New(Machine{}, cfg, b.save, version, admin)
	if admin {
		a.Journal = machineJournal(b.name)
		a.PublishStatus = b.publishStatus
	}
	a.Startup = &agent.Startup{ServiceState: state, Recovery: recovery, Check: b.registered, Change: b.change, Repair: b.repair, Load: b.load, Reset: b.reset, Close: b.close, LastServiceCheck: b.lastServiceCheck}
	return a, nil
}

// save 在 Agent 的写锁内执行，开关切换期间不会向旧配置继续写入。
func (b *bootService) save(cfg agent.Config) error {
	if b.release != nil {
		return b.store.save(cfg)
	}
	return b.user.save(cfg)
}

// close 只在桌面任务结束或服务彻底停止后归还通道。
func (b *bootService) close() {
	if b.release != nil {
		b.release()
		b.release = nil
	}
}

// change 只有本机管理员确认开关时才打开带写权限的服务管理器。
func (b *bootService) change(ctx context.Context, enable bool, cfg agent.Config) (bool, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return b.release != nil, errors.New("请以管理员身份重启 ANSSL")
	}
	m, err := mgr.Connect()
	if err != nil {
		return b.release != nil, fmt.Errorf("无法管理 Windows 服务: %w", err)
	}
	defer m.Disconnect()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if enable {
		err = b.install(ctx, m, cfg)
	} else {
		err = b.uninstall(ctx, m, cfg)
	}
	return b.release != nil, err
}

// createPrivateDir 创建时即限制继承权限。机器 DPAPI 必须配合仅 SYSTEM 和管理员可读的目录。
func (b *bootService) createPrivateDir() error {
	sd, err := windows.SecurityDescriptorFromString(privateDirACL)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(b.store.dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	// 已有目录可能含有用户可写文件或重解析点，禁止沿用。
	return windows.CreateDirectory(p, &sa)
}

// install 桌面先占有通道，服务启动后只待命。失败时撤销本次创建的资源。
func (b *bootService) install(ctx context.Context, m *mgr.Mgr, cfg agent.Config) (err error) {
	if err = b.createPrivateDir(); err != nil {
		return fmt.Errorf("无法创建专用服务目录，请检查权限或已有安装: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			b.close()
			err = errors.Join(err, b.cleanup())
		}
	}()
	if b.release, err = claimDesktop(ctx, b.lease, 100*time.Millisecond); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err = copyProgram(exe, b.executable()); err != nil {
		return fmt.Errorf("复制服务程序失败: %w", err)
	}
	if err = b.store.save(cfg); err != nil {
		return errors.New("无法加密保存开机部署配置")
	}
	service, err := m.CreateService(b.name, b.executable(), mgr.Config{
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
		DisplayName: "ANSSL 证书自动部署 (" + b.name[len(servicePrefix):len(servicePrefix)+8] + ")",
		Description: serviceDescription + b.version,
	}, serviceArg)
	if err != nil {
		return fmt.Errorf("无法注册开机部署服务: %w", err)
	}
	defer service.Close()
	if err = b.configureRecovery(service); err == nil {
		err = startService(ctx, service)
	}
	if err != nil {
		// 即使窗口在安装时关闭，也要等 SCM 撤销登记，不能留下可以抢占任务的副本。
		rollback, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = service.Control(svc.Stop)
		_ = waitForState(rollback, service, svc.Stopped)
		if removeErr := service.Delete(); removeErr != nil {
			keep = true
			return fmt.Errorf("服务启动失败且未能撤销登记，请关闭开机自动部署后重试: %w", removeErr)
		}
		_ = eventlog.Remove(b.name)
		return fmt.Errorf("开机部署服务启动失败: %w", err)
	}
	keep = true
	return nil
}

// waitForState 等待 SCM 确认实际状态，启动中提前退出也视为失败。
func waitForState(ctx context.Context, service *mgr.Service, want svc.State) error {
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		status, err := service.Query()
		if err != nil || status.State == want {
			return err
		}
		if want == svc.Running && status.State == svc.Stopped {
			return errors.New("服务未能读取配置或启动，请检查 Windows 事件查看器")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// uninstall 先把含最新证书指纹的配置交还用户，再停止服务；失败时保留服务配置供重试。
func (b *bootService) uninstall(ctx context.Context, m *mgr.Mgr, cfg agent.Config) error {
	if b.release == nil {
		return errors.New("尚未接管服务配置，请以管理员身份重启")
	}
	service, err := m.OpenService(b.name)
	if err != nil {
		return err
	}
	defer service.Close()
	if _, err := b.verify(service); err != nil {
		return err
	}
	if err = b.user.save(cfg); err != nil {
		return errors.New("无法保存回当前用户，已保留开机部署服务")
	}
	if err = b.archiveMigrationBackup(); err != nil {
		return fmt.Errorf("无法保留服务升级前的配置备份，已停止卸载: %w", err)
	}
	if err = stopService(ctx, service); err != nil {
		return fmt.Errorf("停止开机部署服务失败: %w", err)
	}
	if err = service.Delete(); err != nil {
		return fmt.Errorf("移除开机部署服务失败: %w", err)
	}
	_ = eventlog.Remove(b.name)
	b.clearStatus()
	b.close()
	if err := b.cleanup(); err != nil {
		return fmt.Errorf("开机自动部署已关闭，但未能完全清理服务目录: %w", err)
	}
	return nil
}

// cleanup 仅删除专用目录内的已知文件，不递归清理任何未知内容。
func (b *bootService) cleanup() error {
	var errs []error
	for _, name := range []string{filepath.Join(configDirectory, configFile), configDirectory, channelLease, desktopLease, "ANSSL.exe", "."} {
		path := filepath.Join(b.store.dir, name)
		err := os.Remove(path)
		// SCM 标记停止后，系统仍可能短暂占用映像文件。
		for i := 0; name == "ANSSL.exe" && i < 30 && (errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)); i++ {
			time.Sleep(100 * time.Millisecond)
			err = os.Remove(path)
		}
		if err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
