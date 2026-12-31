package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// TestServiceStandby 只操作临时目录，用真实文件共享模式和机器 DPAPI 测试 SCM 状态回报。
// 桌面始终占有通道，因此不会联网、注册服务或接触原有用户配置。
func TestServiceStandby(t *testing.T) {
	b := &bootService{
		store: configStore{dir: t.TempDir(), protect: protectMachine},
		user:  configStore{dir: t.TempDir(), protect: protect},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var err error
	b.release, err = claimDesktop(ctx, b.lease, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	if h, err := b.lease(channelLease); err != nil || h != nil {
		t.Fatal("共享模式允许重复取得通道", err)
	}
	cfg := agent.Config{ID: "test-device", Key: "sample-only", Allowed: map[string]string{"iis": "initial"}}
	if err := b.save(cfg); err != nil {
		t.Fatal(err)
	}
	worker := &deploymentService{boot: b, version: "test"}
	commands := make(chan svc.ChangeRequest, 2)
	status := make(chan svc.Status, 5)
	done := make(chan uint32, 1)
	go func() {
		_, code := worker.Execute(nil, commands, status)
		done <- code
	}()
	commands <- svc.ChangeRequest{Cmd: svc.Interrogate}
	commands <- svc.ChangeRequest{Cmd: svc.Stop}
	for _, state := range []svc.State{svc.StartPending, svc.Running, svc.Running, svc.StopPending} {
		select {
		case got := <-status:
			if got.State != state {
				t.Fatalf("状态为 %v，期望 %v", got.State, state)
			}
		case <-ctx.Done():
			t.Fatal("等待服务响应超时")
		}
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal("服务未正常退出", code)
		}
	case <-ctx.Done():
		t.Fatal("等待服务停止超时")
	}
	saved, err := b.load()
	if err != nil || saved.Allowed["iis"] != "initial" {
		t.Fatal("服务未加载授权", err)
	}
	b.close()
	if err := b.save(saved); err != nil {
		t.Fatal(err)
	}
	if user, err := b.user.load(); err != nil || user.Key != cfg.Key {
		t.Fatal("未恢复用户配置", err)
	}
	if err := os.WriteFile(filepath.Join(b.store.dir, configDirectory, configFile), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, code := worker.Execute(nil, commands, status); code == 0 {
		t.Fatal("配置损坏时仍报告服务可用")
	}
}

// TestServiceName 不允许从服务路径、非预期命令或其他应用目录启动系统执行器。
func TestServiceName(t *testing.T) {
	for _, name := range []string{"", servicePrefix + "..", servicePrefix + strings.Repeat("x", 32), strings.Repeat("a", 32)} {
		if _, err := serviceLocation(name); err == nil {
			t.Fatal("接受了无效服务名")
		}
	}
	if handled, err := RunService([]string{serviceArg}, "test"); !handled || err == nil {
		t.Fatal("普通路径下的进程不能直接启动服务")
	}
}

// TestServiceBackupArchive 使用临时目录模拟从无版本服务升级后停用和再次安装的清理流程。
func TestServiceBackupArchive(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("需要管理员权限创建和读取服务专用目录")
	}
	base := t.TempDir()
	b := &bootService{store: configStore{dir: filepath.Join(base, "test-service"), protect: testTransform}}
	if err := os.Mkdir(b.store.dir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := b.store.openDir()
	if err != nil {
		t.Fatal(err)
	}
	if err = dir.WriteFile(configBackup, []byte("old-cipher"), 0600); err != nil {
		t.Fatal(err)
	}
	dir.Close()
	for range 2 {
		if err = b.archiveMigrationBackup(); err != nil {
			t.Fatal(err)
		}
	}
	if err = b.cleanup(); err != nil {
		t.Fatal(err)
	}
	if err = b.createPrivateDir(); err != nil {
		t.Fatal("无法重新安装服务", err)
	}
	backups, err := filepath.Glob(filepath.Join(base, "test-service-backup-*", configBackup))
	if err != nil || len(backups) != 1 {
		t.Fatal("备份数量异常", err)
	}
	if data, err := os.ReadFile(backups[0]); err != nil || string(data) != "old-cipher" {
		t.Fatal("迁移前的密文发生变化", err)
	}
}
