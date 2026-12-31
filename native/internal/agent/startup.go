package agent

import (
	"context"
	"errors"
)

// ServiceState 是通过 Windows 服务管理器查询到的状态，普通用户也可以查看。
type ServiceState struct {
	Running  bool          // Running 从 SCM 获取，独立于版本和云端通道。
	Runtime  RuntimeStatus // Runtime 是普通窗口可读的后台最小状态。
	Enabled  bool          // Enabled 表示已登记服务，与当前能否正常运行分开显示。
	Version  string        // Version 是成功启动的服务副本版本，旧服务可能没有记录。
	Outdated bool          // Outdated 表示应由管理员用当前桌面版本同步后台程序。
	Problem  string        // Problem 包含不涉及账号凭据的操作提示。
}

// Startup 由 Windows 平台在启动时注入，所有维护操作和部署共用写锁。
type Startup struct {
	LastServiceCheck func() Environment                                // LastServiceCheck 仅读取最近一次后台身份的脱敏采样。
	ServiceState                                                       // ServiceState 是最近一次服务查询的结果。
	Recovery         bool                                              // Recovery 仅用于已持有通道却无法加载服务配置的管理员窗口。
	Check            func() (ServiceState, error)                      // Check 只读检查服务的实际运行状态和版本。
	Change           func(context.Context, bool, Config) (bool, error) // Change 返回实际登记状态，移除后的清理失败不算仍启用。
	Repair           func(context.Context) error                       // Repair 在持有通道时同步程序并恢复开机和故障重启设置。
	Load             func() (Config, error)                            // Load 在管理员明确重试后读取同一份服务配置。
	Reset            func(context.Context) (bool, error)               // Reset 备份损坏的密文后关闭服务，禁止静默清空。
	Close            func()                                            // Close 在桌面任务全部结束后释放通道。
}

// Close 在窗口和部署协程全部结束后调用，未启用系统服务的平台无需清理。
func (a *Agent) Close() {
	if a.Startup != nil && a.Startup.Close != nil {
		a.Startup.Close()
	}
}

// PollStartup 在窗口线程之外检查服务。忙碌时跳过本轮，不拖延在途部署。
func (a *Agent) PollStartup() {
	if a.Startup == nil || a.Startup.Check == nil || !a.write.TryLock() {
		return
	}
	defer a.write.Unlock()
	a.checkStartup()
}

// checkStartup 不随外部登记变化静默切换配置目录和账号，须重新打开窗口重新取得通道。
func (a *Agent) checkStartup() {
	s := a.Startup
	if s.Check == nil {
		return
	}
	state, err := s.Check()
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case err != nil:
		// 仍按打开窗口时的配置来源工作，丢弃已无法核实的进程、版本和通信采样。
		s.ServiceState = ServiceState{Enabled: s.Enabled, Problem: "无法查询开机部署服务，请检查服务权限。"}
	case state.Enabled != s.Enabled:
		s.ServiceState = ServiceState{Enabled: s.Enabled, Problem: "开机部署服务登记已改变，请重新打开 ANSSL 核对状态。"}
	default:
		s.ServiceState = state
	}
}

// changeStartup 先确认执行器权限和真实模式，配置异常时只接受重新读取或显式备份重置。
func (a *Agent) changeStartup(ctx context.Context, action string) error {
	if !a.elevated {
		return errAdmin
	}
	s := a.Startup
	if s == nil {
		return errors.New("当前系统不支持开机自动部署")
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	cfg, snap := a.snapshot()
	if snap.StartupRecovery != (action == "retryStartup" || action == "resetStartup") {
		return errors.New("服务配置状态已变化，请刷新后重试")
	}
	defer a.checkStartup()
	switch action {
	case "retryStartup":
		if s.Load == nil {
			return errors.New("无法重读开机部署配置")
		}
		loaded, err := s.Load()
		if err != nil {
			return err
		}
		if loaded.ID == "" || loaded.Key == "" || !loaded.ValidIdentity() {
			return errors.New("服务配置仍然不完整")
		}
		if loaded.Allowed == nil {
			loaded.Allowed = map[string]string{}
		}
		a.mu.Lock()
		a.config = loaded
		a.accountVersion++
		s.Recovery = false
		a.mu.Unlock()
		if tx, e := a.beginJournal(ctx); e == nil {
			tx.close()
		}
		a.reconnect()
		return nil
	case "repairStartup":
		if !snap.StartupEnabled || s.Repair == nil {
			return errors.New("没有可修复的开机部署服务")
		}
		return s.Repair(ctx)
	}
	var enabled bool
	var err error
	if action == "resetStartup" {
		if s.Reset == nil {
			return errors.New("当前无法备份服务配置")
		}
		enabled, err = s.Reset(ctx)
	} else {
		enable := action == "enableStartup"
		if s.Change == nil || (!enable && action != "disableStartup") {
			return errors.New("不支持的服务操作")
		}
		if enable == snap.StartupEnabled {
			return nil
		}
		if enable && (cfg.ID == "" || cfg.Key == "") {
			return errors.New("请先验证并保存 Access Key")
		}
		enabled, err = s.Change(ctx, enable, cfg)
	}
	a.mu.Lock()
	if !enabled {
		s.ServiceState = ServiceState{}
		s.Recovery = false
	} else {
		s.Enabled = true
		if err != nil {
			s.Problem = "服务操作未完成，请重新检测并修复。"
		}
	}
	a.mu.Unlock()
	return err
}

// migrate 仅升级当前账号的完整配置，旧操作转入整机记录后再写入新版本的账号文件。
func (a *Agent) migrate(ctx context.Context) error {
	if !a.elevated || a.Journal == nil {
		return errAdmin
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	c, _ := a.snapshot()
	if !c.ValidIdentity() {
		return errors.New("找不到可迁移的完整配置")
	}
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	if len(c.PendingIIS) > 0 {
		// beginJournal 已经在同一把锁内落盘，重复提交旧快照会把旧记录重新写回。
		return nil
	}
	return a.commit(c, "")
}
