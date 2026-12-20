package platform

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// releaseLease 模拟进程的文件句柄，关闭后其他执行器才能取得相同的锁。
type releaseLease func()

// Close 释放测试中的独占标记。
func (release releaseLease) Close() error { release(); return nil }

// memoryLeases 模拟两个会话看到的同一组操作系统文件锁。
func memoryLeases() tryLease {
	var held sync.Map
	return func(name string) (io.Closer, error) {
		if _, busy := held.LoadOrStore(name, true); busy {
			return nil, nil
		}
		return releaseLease(func() { held.Delete(name) }), nil
	}
}

// TestServiceHandoff 验证无人登录启动、管理员接管、退出恢复和关机，包含部署收尾等待。
func TestServiceHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		try := memoryLeases()
		starts, finishes := 0, 0
		run := func(ctx context.Context, handoff <-chan struct{}) error {
			starts++
			select {
			case <-handoff:
				// 模拟正在做 TLS 校验，此处取消会导致 IIS 恢复旧证书。
				time.Sleep(500 * time.Millisecond)
				if ctx.Err() != nil {
					t.Error("桌面接管中断了在途任务")
				}
			case <-ctx.Done():
				if starts == 1 {
					t.Error("首次接管错误地取消了后台执行器")
				}
			}
			finishes++
			return nil
		}
		done := make(chan error, 1)
		go func() { done <- serveBackground(ctx, try, time.Second, run) }()
		synctest.Wait()
		if starts != 1 || finishes != 0 {
			t.Fatal("未在无桌面时启动执行器")
		}
		release, err := claimDesktop(ctx, try, 100*time.Millisecond)
		if err != nil || starts != 1 || finishes != 1 {
			t.Fatal("后台任务尚未完成即交出通道", err)
		}
		if _, err := claimDesktop(ctx, try, time.Second); err == nil {
			t.Fatal("允许第二个桌面同时接管")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if starts != 1 {
			t.Fatal("管理员操作期间后台服务重复启动")
		}
		release()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if starts != 2 || finishes != 1 {
			t.Fatal("桌面退出后未重新加载配置并恢复任务")
		}
		stop()
		if err := <-done; err != nil || finishes != 2 {
			t.Fatal("服务未等任务收尾即退出", err)
		}
		for _, name := range []string{desktopLease, channelLease} {
			h, err := try(name)
			if h == nil || err != nil {
				t.Fatal("服务退出后仍有残留锁", name)
			}
			h.Close()
		}
	})
}

// TestServiceLeaseFailure 接管超时必须归还请求标记，后台取得锁失败时不允许无锁运行。
func TestServiceLeaseFailure(t *testing.T) {
	try := memoryLeases()
	busy, _ := try(channelLease)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := claimDesktop(ctx, try, time.Second); err == nil {
		t.Fatal("接管超时后仍允许启动窗口")
	}
	busy.Close()
	release, err := claimDesktop(t.Context(), try, time.Second)
	if err != nil {
		t.Fatal("超时后不能再次接管", err)
	}
	release()
	denied := errors.New("模拟目录不可写")
	err = serveBackground(t.Context(), func(string) (io.Closer, error) {
		return nil, denied
	}, time.Second, func(context.Context, <-chan struct{}) error {
		t.Error("未获取通道即开始工作")
		return nil
	})
	if !errors.Is(err, denied) {
		t.Fatal("未返回文件锁错误")
	}
}
