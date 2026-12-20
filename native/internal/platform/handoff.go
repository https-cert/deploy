package platform

import (
	"context"
	"errors"
	"io"
	"time"
)

// tryLease 返回独占句柄。由系统在进程退出时回收，忙碌时返回 nil，不依赖 PID 或残留文件。
type tryLease func(string) (io.Closer, error)

// runBackground 将系统关机和桌面接管分开，接管只停止接收新任务。
type runBackground func(ctx context.Context, handoff <-chan struct{}) error

const (
	desktopLease = "desktop.lock" // 管理员界面请求接管，服务在下次检查时主动让出。
	channelLease = "channel.lock" // 从读取配置到所有部署任务退出期间只能有一个持有者。
)

// claimDesktop 先声明桌面接管意图，再等待服务结束在途任务并保存最新授权指纹。
func claimDesktop(ctx context.Context, try tryLease, interval time.Duration) (func(), error) {
	intent, err := try(desktopLease)
	if err != nil {
		return nil, err
	}
	if intent == nil {
		return nil, errors.New("其他管理员窗口正在管理此账号，请先退出该窗口")
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		channel, err := try(channelLease)
		if err != nil {
			intent.Close()
			return nil, err
		}
		if channel != nil {
			return func() { channel.Close(); intent.Close() }, nil
		}
		select {
		case <-ctx.Done():
			intent.Close()
			return nil, errors.New("等待后台部署结束超时，请稍后重试")
		case <-tick.C:
		}
	}
}

// serveBackground 服务只在管理员窗口不持有通道时工作。每次接管都须重新读取配置。
func serveBackground(ctx context.Context, try tryLease, interval time.Duration, run runBackground) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for ctx.Err() == nil {
		channel, err := try(channelLease)
		if err != nil {
			return err
		}
		if channel != nil {
			err = serveUntilHandoff(ctx, try, tick.C, run)
			channel.Close()
			if err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}

// serveUntilHandoff 持有通道直至在途任务完成上报。关机仍由父上下文立即通知执行器。
func serveUntilHandoff(ctx context.Context, try tryLease, ticks <-chan time.Time, run runBackground) error {
	handoff := make(chan struct{})
	done := make(chan error, 1)
	started := false
	for {
		probe, err := try(desktopLease)
		if err != nil || probe == nil {
			if started {
				close(handoff)
				return errors.Join(err, <-done)
			}
			return err
		}
		probe.Close()
		if !started {
			started = true
			go func() { done <- run(ctx, handoff) }()
		}
		select {
		case <-ctx.Done():
			<-done
			return nil
		case err := <-done:
			return err
		case <-ticks:
		}
	}
}
