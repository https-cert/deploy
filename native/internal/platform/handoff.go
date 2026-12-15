package platform

import (
	"context"
	"errors"
	"io"
	"time"
)

// tryLease 返回独占句柄。由系统在进程退出时回收，忙碌时返回 nil，不依赖 PID 或残留文件。
type tryLease func(string) (io.Closer, error)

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
func serveBackground(ctx context.Context, try tryLease, interval time.Duration, run func(context.Context) error) error {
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

// serveUntilHandoff 取消后等执行器完整退出，防止新窗口覆盖刚提交的 IIS 变更。
func serveUntilHandoff(parent context.Context, try tryLease, ticks <-chan time.Time, run func(context.Context) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var done chan error
	for {
		probe, err := try(desktopLease)
		if err != nil || probe == nil || ctx.Err() != nil {
			cancel()
			if done != nil {
				<-done
			}
			return err
		}
		probe.Close()
		if done == nil {
			done = make(chan error, 1)
			go func() { done <- run(ctx) }()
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
