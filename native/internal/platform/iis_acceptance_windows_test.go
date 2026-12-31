package platform

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// acceptanceMachine 仅在隔离验收内，在确认新证书真实送达后注入一次故障，触发正式回滚流程。
type acceptanceMachine struct {
	Machine       // Machine 提供真实 Windows 证书库、IIS 操作和 TLS 握手。
	tried    bool // tried 表示正式流程在切换前完成了真实试绑和清理。
	observed bool // observed 证明校验失败是有意注入，而非真实站点不可用。
}

// Trial 验收时通过正式调用顺序强制执行试绑，避免未启用标记导致测试跳过试绑。
func (m *acceptanceMachine) Trial(ctx context.Context, id deploy.Identity, der []byte) error {
	if err := checkStoredKey(ctx, id, der); err != nil {
		return err
	}
	dir, err := recoveryDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = trialLoopback(ctx, dir, id); err != nil {
		return err
	}
	m.tried = true
	return nil
}

// Verify 先执行与正式客户端一致的握手，回滚验证不注入错误。
func (m *acceptanceMachine) Verify(ctx context.Context, b deploy.Binding, der []byte) error {
	if err := m.Machine.Verify(ctx, b, der); err != nil {
		return err
	}
	if len(der) > 0 {
		m.observed = true
		return errors.New("隔离验收模拟切换后故障")
	}
	return nil
}

// TestIsolatedIISRollback 只允许在专用测试站点、明确的两份已信任测试证书和回环高端口上运行。
func TestIsolatedIISRollback(t *testing.T) {
	if os.Getenv("ANSSL_TEST_IIS_WRITE") != "1" {
		t.Skip("仅供准备好专用 ANSSL-Acceptance 测试站点的隔离 Windows 管理员运行")
	}
	checkIISRollback(t, isolatedMachine(t))
}

// checkIISRollback 手工准备与临时建立的专用站点共用完全相同的握手、试绑和回退断言。
func checkIISRollback(t *testing.T, dir *os.Root) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	m := new(acceptanceMachine)
	sites, err := m.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var before deploy.Binding
	for _, b := range deploy.Inventory(sites) {
		if b.Site != "ANSSL-Acceptance" {
			continue
		}
		if before.Ref != "" || b.Host != "anssl-acceptance.test" || !net.ParseIP(b.IP).IsLoopback() || b.Port < 1024 || b.Flags&1 == 0 || b.Reason != "" {
			t.Fatal("验收站点必须只有一个回环高端口 SNI 绑定且允许部署")
		}
		before = b
	}
	if before.Ref == "" || before.Hash != strings.ToUpper(os.Getenv("ANSSL_TEST_IIS_PREVIOUS")) {
		t.Fatal("测试站点原指纹与预期不符")
	}
	if err = deploy.Confirm(ctx, m, before, nil); err != nil {
		t.Fatal("原 HTTPS 验证失败", err)
	}
	inv := m.Inspect(ctx)
	if inv.Problem != "" {
		t.Fatal(inv.Problem)
	}
	nextID := deploy.Identity{Store: before.Store, Hash: os.Getenv("ANSSL_TEST_IIS_NEXT")}
	var next deploy.LocalCertificate
	foundOriginal := false
	for _, c := range inv.Items {
		if nextID.Equal(c.ID) || c.ID.Equal(deploy.Identity{Store: before.Store, Hash: before.Hash}) {
			if len(c.Names) != 1 || c.Names[0] != before.Host || !c.HasKey {
				t.Fatal("验收只允许使用单域名的专用测试证书")
			}
			if nextID.Equal(c.ID) {
				next = c
			} else {
				foundOriginal = true
			}
		}
	}
	if !foundOriginal || next.ID.Hash == "" || next.ID.Hash == before.Hash {
		t.Fatal("请选择另一张已安装的测试证书")
	}
	if err = m.CheckInstalled(ctx, before, next); err != nil {
		t.Fatal(err)
	}
	t.Logf("试绑前，原证书 %s，目标证书 %s，绑定 %s", before.Hash, next.ID.Hash, before.Info)
	// 使用专用磁盘记录。验收进程中断后，下一次运行须先人工核实原始站点。
	if data, err := readCipher(dir, acceptanceRecord, 1<<20); err != nil || data != nil {
		t.Fatal("上次验收中断，请先核对 iis-acceptance.json 和原绑定", err)
	}
	_, err = deploy.DeployInstalled(ctx, m, openapi.Target{Kind: "iis", Ref: before.Ref}, next, before.Hash, acceptanceCheckpoint(dir))
	if !m.tried || !m.observed || !errors.Is(err, deploy.ErrRestored) {
		t.Fatal("未确认新证书送达和原证书恢复，请核对专用站点", err)
	}
	if err := deploy.Confirm(ctx, m, before, nil); err != nil {
		t.Fatal("验收后实际 HTTPS 或原始配置不符", err)
	}
	if err := dir.Remove(acceptanceRecord); err != nil {
		t.Fatal("验收记录未清理", err)
	}
	t.Logf("试绑及清理通过，新证书实际送达，故障注入后配置及 HTTPS 已恢复至 %s，验收记录已清理", before.Hash)
}

const acceptanceRecord = "iis-acceptance.json"

// acceptanceCheckpoint 在每次正式变更前记录现场，便于隔离测试进程中断后核对。
func acceptanceCheckpoint(dir *os.Root) deploy.Checkpoint {
	return func(phase string, b deploy.Binding, id deploy.Identity) error {
		p := agent.DeploymentJournal{ID: "acceptance", Installed: true, Owner: "ANSSL-acceptance", Ref: b.Ref, Before: b, Previous: b.Hash, Next: id, Phase: phase, At: time.Now()}
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return replaceData(dir, acceptanceRecord, raw)
	}
}
