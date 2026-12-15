package platform

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const serviceArg = "--deployment-service"

// RunService 只让服务管理器启动安装目录内的后台副本，桌面入口不能借此执行部署。
func RunService(args []string, version string) (bool, error) {
	if len(args) != 1 || args[0] != serviceArg {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return true, err
	}
	name := filepath.Base(filepath.Dir(exe))
	boot, err := serviceLocation(name)
	if err != nil || !strings.EqualFold(exe, boot.executable()) {
		return true, errors.New("无效的 ANSSL 服务路径")
	}
	return true, svc.Run(name, &deploymentService{boot: boot, version: version})
}

// deploymentService 在系统会话中复用现有的任务鉴权、重连和授权校验。
type deploymentService struct {
	boot    *bootService // boot 固定服务的配置目录与交接文件。
	version string       // version 用于任务通道注册。
}

// lease 利用 Windows 独占共享模式跨登录会话协调。磁盘上已有同名文件不代表锁仍生效。
func (b *bootService) lease(name string) (io.Closer, error) {
	path := filepath.Join(b.store.dir, name)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// load 不能把服务配置丢失当成首次运行，否则界面可能覆盖原有的设备和授权。
func (b *bootService) load() (agent.Config, error) {
	cfg, err := b.store.load()
	if err != nil || cfg.ID == "" || cfg.Key == "" {
		return agent.Config{}, errors.New("无法读取开机部署配置，请检查服务目录及权限")
	}
	return cfg, nil
}

// run 只有通道所有者可以读取和写入当前授权、证书指纹与部署记录。
func (s *deploymentService) run(ctx context.Context) error {
	cfg, err := s.boot.load()
	if err != nil {
		return err
	}
	worker := agent.New(Machine{}, cfg, s.boot.store.save, s.version, true)
	worker.Run(ctx)
	return nil
}

// Execute 先核实 SYSTEM 能解密配置再报告就绪，启动不等待网络或 IIS 上线。
func (s *deploymentService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 10000}
	if _, err := s.boot.load(); err != nil {
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveBackground(ctx, s.boot.lease, time.Second, s.run) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	changes <- running
	for {
		select {
		case <-done:
			return true, 2
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				changes <- running
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
