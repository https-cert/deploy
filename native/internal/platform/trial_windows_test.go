package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// isolatedMachine 使用真实的整机锁。待恢复操作未清空时禁止在该机器运行写入验收。
func isolatedMachine(t *testing.T) *os.Root {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("验收需要隔离环境的管理员权限")
	}
	journal := machineJournal("ANSSL-acceptance")
	release, err := journal.Lock()
	if err != nil || release == nil {
		t.Fatal("无法取得整机锁", err)
	}
	t.Cleanup(release)
	if data, err := journal.Read(); err != nil || len(data.Operations) > 0 {
		t.Fatal("请先处理现有换证记录", err)
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(filepath.Join(base, "ANSSLRecovery"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	t.Logf("Windows 构建号 %d，管理员模式", windows.RtlGetVersion().BuildNumber)
	return dir
}

// TestHTTPTrial 在显式启用的隔离 Windows 上试用既有测试证书。仅清理模式用于中断后恢复。
func TestHTTPTrial(t *testing.T) {
	mode := os.Getenv("ANSSL_TEST_HTTP_SYS")
	if mode != "1" && mode != "cleanup" {
		t.Skip("隔离 Windows 验收需要 ANSSL_TEST_HTTP_SYS=1 和 ANSSL_TEST_IIS_NEXT，清理用 cleanup")
	}
	dir := isolatedMachine(t)
	if mode == "cleanup" {
		end, err := httpConfigSession()
		if err != nil {
			t.Fatal(err)
		}
		defer end()
		if err = recoverTrial(dir, windowsTrial{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	id := deploy.Identity{Store: os.Getenv("ANSSL_TEST_STORE"), Hash: os.Getenv("ANSSL_TEST_IIS_NEXT")}
	if id.Store == "" {
		id.Store = "My"
	}
	inv := (Machine{}).Inspect(t.Context())
	if inv.Problem != "" {
		t.Fatal(inv.Problem)
	}
	for _, item := range inv.Items {
		if item.ID.Equal(id) && item.HasKey && item.Website && len(item.Names) > 0 && strings.HasSuffix(item.Names[0], ".test") {
			if err := trialLoopback(t.Context(), dir, item.ID); err != nil {
				t.Fatal(err)
			}
			t.Log("回环试绑通过，已核实临时注册清理")
			return
		}
	}
	t.Fatal("请选择指定证书库中带私钥的 .test 测试证书")
}
