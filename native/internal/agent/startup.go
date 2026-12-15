package agent

import (
	"context"
	"errors"
)

// Startup 仅由 Windows 本机初始化时提供。配置只在管理员明确确认后交给系统服务。
type Startup struct {
	Problem string                                            // Problem 只提示系统服务中断，不阻止管理员取回配置。
	Enabled bool                                              // Enabled 是打开时核实的服务注册状态，此后由 Agent 持锁更新。
	Change  func(context.Context, bool, Config) (bool, error) // Change 返回实际登记状态，区分操作失败与移除后的清理失败。
	Close   func()                                            // Close 在桌面任务全部结束后释放通道，允许服务接管。
}

// Close 在窗口和部署协程全部结束后调用，未启用系统服务的平台无需清理。
func (a *Agent) Close() {
	if a.Startup != nil && a.Startup.Close != nil {
		a.Startup.Close()
	}
}

// changeStartup 与授权、密钥更换和云端部署互斥，无论成败都保留真实登记状态。
func (a *Agent) changeStartup(ctx context.Context, enable bool) error {
	if !a.elevated {
		return errAdmin
	}
	if a.Startup == nil || a.Startup.Change == nil {
		return errors.New("当前系统不支持开机自动部署")
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	cfg, snap := a.snapshot()
	if enable == snap.StartupEnabled {
		return nil
	}
	if enable && (cfg.ID == "" || cfg.Key == "") {
		return errors.New("请先验证并保存 Access Key")
	}
	enabled, err := a.Startup.Change(ctx, enable, cfg)
	a.mu.Lock()
	a.Startup.Enabled = enabled
	if err == nil || !enabled {
		a.Startup.Problem = ""
	} else {
		a.Startup.Problem = "无法确认后台服务状态，请以管理员身份关闭后重新开启。"
	}
	a.mu.Unlock()
	return err
}
