package agent

import (
	"context"
	"time"
)

// RuntimeStatus 供普通窗口查看最小运行信息，不含账号、证书指纹、站点名或部署参数。
type RuntimeStatus struct {
	Environment    Environment     // Environment 仅在后台服务中填充，不包含站点或账号数据。
	Sampled        time.Time       // Sampled 仅代表本机采样时间，不能充当云端心跳。
	Started        time.Time       // Started 是当前接单进程的启动时间。
	LastContact    time.Time       // LastContact 是注册确认、收到任务或心跳 pong 的时间。
	DeviceKnown    bool            // DeviceKnown 表示近期读取到该账号的有效设备总开关。
	DeviceDisabled bool            // DeviceDisabled 仅在已知开关时反映云端停用。
	Connected      bool            // Connected 仅在已注册且最近仍有有效通信时为真。
	Owner          string          // Owner 固定为管理员窗口或 Windows 服务。
	Pending        int             // Pending 仅计入当前 Windows 账号的未完成操作。
	LastResult     DeploymentState // LastResult 最近一笔操作的固定分类，不发送错误详情。
	NextCheck      time.Time       // NextCheck 最近一次计划中的核验时间。
}

// Fresh 拒绝过期、时钟回退或未生成的采样，不能用服务进程的存活推断它已联网。
func (s RuntimeStatus) Fresh(now time.Time) bool {
	return !s.Sampled.IsZero() && !s.Sampled.After(now) && now.Sub(s.Sampled) <= 45*time.Second
}

// recentContact 以实际通信为准。服务采样与读取之间的延迟不能延长心跳有效期。
func recentContact(last, now time.Time) bool {
	return !last.IsZero() && !last.After(now) && now.Sub(last) <= 55*time.Second
}

// runtimeLocked 只使用内存中的最小状态，调用者已持有 mu。
func (a *Agent) runtimeLocked(now time.Time) RuntimeStatus {
	if (a.Observer || !a.elevated) && a.Startup != nil && a.Startup.Enabled {
		if a.Startup.Running && a.Startup.Runtime.Fresh(now) {
			status := a.Startup.Runtime
			status.Connected = status.Connected && !status.LastContact.After(status.Sampled) && recentContact(status.LastContact, now)
			return status
		}
		return RuntimeStatus{}
	}
	if a.Observer || a.config.ID == "" || a.draining {
		return RuntimeStatus{}
	}
	status := RuntimeStatus{}
	status.DeviceKnown = !a.deviceChecked.IsZero() && !a.deviceChecked.After(now) && now.Sub(a.deviceChecked) <= 2*time.Minute
	status.DeviceDisabled = status.DeviceKnown && a.deviceDisabled
	if !a.elevated {
		// 查看窗口可以从云端读取设备开关，但不能把自身显示为接单方。
		return status
	}
	status.Started, status.Sampled, status.LastContact = a.started, now, a.contact
	status.Owner, status.Pending = "管理员窗口", len(a.pending)+len(a.config.PendingIIS)
	if a.Background {
		status.Owner = "Windows 服务"
	}
	status.Connected = a.online && recentContact(a.contact, now)
	for _, result := range a.config.Results {
		if result.State != "" {
			status.LastResult = result.State
			if a.unsaved && result.State == Applied {
				status.LastResult = Saving
			}
			break
		}
	}
	for _, p := range a.pending {
		if !p.NextCheck.IsZero() && (status.NextCheck.IsZero() || p.NextCheck.Before(status.NextCheck)) {
			status.NextCheck = p.NextCheck
		}
	}
	return status
}

// rememberDevice 只允许当前账号的规则查询和回执轮询更新开关，忽略切换账号之后才返回的响应。
func (a *Agent) rememberDevice(session Config, enabled bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config.ID != session.ID || a.config.AccountScope != session.AccountScope || a.config.Key != session.Key || a.draining {
		return false
	}
	a.deviceChecked = time.Now()
	a.deviceDisabled = !enabled
	return true
}

// communication 只在收到真实服务端响应时刷新，普通 OpenAPI 查询不影响任务通道。
func (a *Agent) communication() {
	a.mu.Lock()
	a.contact = time.Now()
	a.mu.Unlock()
}

// monitorRuntime 仅由真实接单方发布。交接结束时让旧记录失效，下一位接管后重新采样。
func (a *Agent) monitorRuntime(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	defer a.PublishStatus(RuntimeStatus{})
	var service Environment
	for {
		// 只在服务实际接管时检查其身份，使用通道原有握手，避免定时产生额外联网请求。
		if a.Background && time.Since(service.At) >= 5*time.Minute {
			service = a.environment(ctx)
		}
		a.mu.Lock()
		info := a.runtimeLocked(time.Now())
		if a.Background {
			service.Connection = a.channelCheck
			info.Environment = service
		}
		if !a.Background && (a.Startup == nil || !a.Startup.Enabled) {
			info = RuntimeStatus{}
		}
		a.mu.Unlock()
		a.PublishStatus(info)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
