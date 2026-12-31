package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestMain 仅在被真实 SCM 从本套件创建的随机受保护目录拉起时运行隔离服务。
func TestMain(m *testing.M) {
	if len(os.Args) != 2 || os.Args[1] != serviceArg {
		os.Exit(m.Run())
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	name := filepath.Base(filepath.Dir(exe))
	b, err := serviceLocation(name)
	isService, checkErr := svc.IsWindowsService()
	if err != nil || checkErr != nil || !isService || !strings.EqualFold(exe, b.executable()) || checkPrivateDir(b.store.dir) != nil {
		os.Exit(1)
	}
	if err = svc.Run(name, &isolatedService{deploymentService{boot: b}}); err != nil {
		os.Exit(1)
	}
}

// isolatedService 复用正式的服务状态机和通道锁。测试副本只能使用独立的本机回环流程。
type isolatedService struct {
	deploymentService // deploymentService 读取真实的机器 DPAPI 配置并按 SCM 指令停止。
}

// Execute 检查隔离设备身份，绝不把测试配置交给实际云端连接。
func (s *isolatedService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	cfg, err := s.boot.load()
	if err != nil || cfg.ID != "acceptance-"+s.boot.name || cfg.Key != "local-fixture-only" {
		return true, 1
	}
	return s.execute(requests, changes, s.runFixture)
}

// runFixture 在取得通道后以 SYSTEM 身份核对命令环境，使用仅限隔离目录的一次性故障标记。
func (s *isolatedService) runFixture(ctx context.Context, handoff <-chan struct{}) error {
	dir, err := os.OpenRoot(s.boot.store.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = dir.Remove("acceptance.fail-once"); err == nil {
		// 只在带专用标记的测试进程模拟意外退出，启动当日即可验证 SCM 的崩溃重启策略。
		os.Exit(42)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sample := (Machine{}).Environment(ctx)
	sample.At = time.Now()
	sample.Admin = windows.GetCurrentProcessToken().IsElevated()
	info := agent.RuntimeStatus{Started: sample.At, Owner: "Windows 服务", Environment: sample}
	defer s.boot.publishStatus(agent.RuntimeStatus{})
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		info.Sampled = time.Now()
		s.boot.publishStatus(info)
		select {
		case <-ctx.Done():
			return nil
		case <-handoff:
			return nil
		case <-tick.C:
		}
	}
}

// TestAccountLease 验证同账号命令与窗口互斥以及退出后重开。
func TestAccountLease(t *testing.T) {
	user := configStore{dir: t.TempDir(), protect: protect}
	first, err := lockAccount(user)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := lockAccount(user); err == nil {
		duplicate.Close()
		first.Close()
		t.Fatal("同一账号被多个写入进程同时打开")
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := lockAccount(user)
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
}

// TestIsolatedServiceLifecycle 在专用测试机创建随机服务，校验 SCM 故障重启、交接、升级及密文回迁。
func TestIsolatedServiceLifecycle(t *testing.T) {
	if os.Getenv("ANSSL_TEST_SCM") != "1" {
		t.Skip("限管理员在隔离测试机设置 ANSSL_TEST_SCM=1")
	}
	isolatedMachine(t)
	name := servicePrefix + strings.ReplaceAll(uuid.New().String(), "-", "")
	b, err := serviceLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	b.user = configStore{dir: t.TempDir(), protect: protect}
	b.version = "0.1.0"
	cfg := agent.Config{ID: "acceptance-" + name, Key: "local-fixture-only", Allowed: map[string]string{"iis-fixture": "before"}}
	previous, err := b.registered()
	if err != nil || previous.Enabled {
		t.Fatal("测试服务名已占用", err)
	}
	t.Log("隔离服务", name)
	if enabled, err := b.change(t.Context(), true, cfg); !enabled || err != nil {
		t.Fatal("创建服务失败", err)
	}
	// remove 严格核实原服务，测试中途失败仍只清理本次创建的服务和已知文件。
	remove := func() {
		defer b.close()
		if b.release == nil {
			if e := b.take(); e != nil {
				t.Error("无法重新接管测试服务", e)
				return
			}
		}
		_ = os.Remove(filepath.Join(b.store.dir, "acceptance.fail-once"))
		if enabled, e := b.change(context.Background(), false, cfg); enabled || e != nil {
			t.Error("卸载隔离服务失败", e)
		}
	}
	installed := true
	defer func() {
		if installed {
			remove()
		}
	}()
	// verifyState 只使用与只读窗口相同的查询接口，不从 SCM 进程存活推断已接管。
	verifyState := func(active bool) {
		t.Helper()
		ctx, stop := context.WithTimeout(t.Context(), 55*time.Second)
		defer stop()
		for {
			state, e := b.registered()
			if e == nil && state.Running && state.Version == b.version && state.Problem == "" {
				if !active && state.Runtime.Sampled.IsZero() {
					return
				}
				if active && state.Runtime.Fresh(time.Now()) && state.Runtime.Owner == "Windows 服务" {
					if !state.Runtime.Environment.Admin || !state.Runtime.Environment.Store || !state.Runtime.Environment.PowerShell {
						t.Fatal("SYSTEM 证书库、PowerShell 或权限检查未通过")
					}
					return
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal("等待 SCM 状态超时", active, state, e)
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	verifyState(false)
	b.close()
	verifyState(true)
	if err = b.take(); err != nil {
		t.Fatal(err)
	}
	verifyState(false)
	if got, e := b.load(); e != nil || got.ID != cfg.ID || got.Allowed["iis-fixture"] != "before" {
		t.Fatal("服务接管时配置异常", e)
	}
	checkFailedUpgrade(t, b)
	verifyState(false)
	cfg.Allowed["iis-fixture"] = "after"
	if err = b.save(cfg); err != nil {
		t.Fatal(err)
	}
	b.version = "0.1.1"
	if err = b.repair(t.Context()); err != nil {
		t.Fatal(err)
	}
	verifyState(false)
	fault := filepath.Join(b.store.dir, "acceptance.fail-once")
	f, err := os.OpenFile(fault, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	b.close()
	verifyState(true)
	if _, err = os.Lstat(fault); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("一次性故障尚未被处理")
	}
	remove()
	installed = false
	if got, e := b.user.load(); e != nil || got.ID != cfg.ID || got.Allowed["iis-fixture"] != "after" {
		t.Fatal("停用后用户配置异常", e)
	}
	if state, e := b.registered(); e != nil || state.Enabled {
		t.Fatal("测试服务仍有登记", e)
	}
	if !b.readStatus().Sampled.IsZero() || !b.lastServiceCheck().At.IsZero() {
		t.Fatal("服务移除后仍有旧的运行状态")
	}
	if _, err = os.Lstat(b.store.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("测试目录残留", err)
	}
	t.Log("SCM 待命、SYSTEM 接管、服务更新、故障恢复和卸载回迁通过")
}

// checkFailedUpgrade 仅对独立验收服务使用不可执行的空候选文件，核实真实 SCM 启动失败后原版恢复。
func checkFailedUpgrade(t *testing.T, b *bootService) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cfg, err := b.load()
	if err != nil || b.release == nil || cfg.ID != "acceptance-"+b.name {
		t.Fatal("无法确认独立测试服务")
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(b.name)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if _, err = b.verify(service); err != nil {
		t.Fatal(err)
	}
	candidate := filepath.Join(t.TempDir(), "empty-candidate")
	if err = os.WriteFile(candidate, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var attempts int
	// stop 与 start 使用正式升级路径的同一对 SCM 调用。
	stop := func(ctx context.Context) error { return stopService(ctx, service) }
	start := func(ctx context.Context) error {
		attempts++
		return startService(ctx, service)
	}
	err = syncProgram(ctx, candidate, b.executable(), stop, start)
	if err == nil || attempts != 2 {
		t.Fatal("未触发新副本失败和旧副本重新启动", err)
	}
	if current, e := b.load(); e != nil || current.ID != cfg.ID || current.Allowed["iis-fixture"] != cfg.Allowed["iis-fixture"] {
		t.Fatal("升级失败后配置或授权发生变化", e)
	}
	t.Log("SCM 已拒绝无效候选文件并重新启动原服务，配置及授权一致")
}
