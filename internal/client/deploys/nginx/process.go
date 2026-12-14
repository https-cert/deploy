package nginx

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// processes 只追踪目标 Master 及其仍接收新连接的 Worker，排除优雅退出中的进程。
type processes struct {
	pid     int    // pid 是已核对身份的 Master 进程号。
	title   string // title 是 Master 启动命令，用于核对 -c 和 -p。
	started string // started 是可用时的进程启动时间，辅助排除 PID 复用。
	workers []int  // workers 是当前活跃 Worker 的进程号。
}

// sameMaster 要求进程号、启动时间及实例参数在检查期间保持一致。
func (p processes) sameMaster(other processes) bool {
	return p.pid == other.pid && p.started == other.started && p.title == other.title
}

// switched 只在旧一代全部退出接收状态、且已有新 Worker 时确认切换。
func (p processes) switched(before processes) bool {
	if !p.sameMaster(before) || len(p.workers) == 0 || len(before.workers) == 0 {
		return false
	}
	for _, pid := range p.workers {
		if slices.Contains(before.workers, pid) {
			return false
		}
	}
	return true
}

// waitWorkers 等待异步切换。没有可观测的 Worker 时只确认信号已发出，禁止推断证书生效。
func (i *instance) waitWorkers(ctx context.Context, before processes, timeout time.Duration) (processes, error) {
	if len(before.workers) == 0 {
		return processes{}, nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	var prev processes
	for {
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return processes{}, ctx.Err()
			}
			return processes{}, fmt.Errorf("Nginx 重载后未观察到新一代 Worker 接管，请检查 Master 错误日志")
		case <-ticker.C:
			state, err := i.current(waitCtx)
			if err != nil {
				return processes{}, fmt.Errorf("重新检查 Nginx Master 失败: %w", err)
			}
			if !state.sameMaster(before) {
				return processes{}, fmt.Errorf("重载期间 Nginx Master 已变化")
			}
			// 两次观测同一批 Worker，避免将创建后立即崩溃的进程当作已接管。
			if state.switched(before) && slices.Equal(prev.workers, state.workers) {
				return state, nil
			}
			prev = state
		}
	}
}
