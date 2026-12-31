package platform

import (
	"bytes"
	"os"
	"testing"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// TestUserDataProtection 用当前测试用户的 DPAPI 验证密文往返及篡改拒绝，不访问用户配置。
func TestUserDataProtection(t *testing.T) {
	sample := []byte("temporary-test-value")
	data, err := protect(sample, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, sample) {
		t.Fatal("数据未加密")
	}
	plain, err := protect(data, false)
	if err != nil || !bytes.Equal(sample, plain) {
		t.Fatal("数据解密失败")
	}
	data[len(data)-1] ^= 1
	if _, err = protect(data, false); err == nil {
		t.Fatal("未检测到损坏密文")
	}
}

// TestLocalStores 只在显式启用的 Windows 测试机读取公开数据，允许测试机证书库为空。
func TestLocalStores(t *testing.T) {
	if os.Getenv("ANSSL_TEST_STORES") != "1" {
		t.Skip("需要可读取计算机个人证书库的 Windows 测试机")
	}
	info := (Machine{}).Inspect(t.Context())
	if info.Problem != "" {
		t.Fatal(info.Problem)
	}
	// 记录实际系统构建和组件可用性，避免按桌面外观或兼容模式下的版本号猜测 Windows 版本。
	system := windows.RtlGetVersion()
	ftp, err := installedService("FTPSVC")
	if err != nil {
		t.Fatal("无法核对 FTP 角色", err)
	}
	t.Logf("Windows %d.%d.%d type=%d elevated=%t iis=%t management=%t ftp=%t certificates=%d",
		system.MajorVersion, system.MinorVersion, system.BuildNumber, system.ProductType,
		windows.GetCurrentProcessToken().IsElevated(), info.IIS, info.Administration, ftp, len(info.Items))
	for _, item := range info.Items {
		if item.ID.Store != "My" && item.ID.Store != "WebHosting" {
			t.Fatal("枚举范围超出了预期的本机证书库")
		}
		copy, err := deploy.ParseLocal(item.ID.Store, item.DER, item.HasKey)
		if err != nil || !item.ID.Equal(copy.ID) {
			t.Fatal("释放 Windows 上下文后公开证书数据已损坏")
		}
	}
}

// TestIISInventory 仅在显式启用的 IIS 测试机上读取现有站点，不更改配置。
func TestIISInventory(t *testing.T) {
	if os.Getenv("ANSSL_TEST_IIS") != "1" {
		t.Skip("需要有 HTTPS 绑定和 IIS 管理组件的 Windows 测试机")
	}
	sites, err := (Machine{}).List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) == 0 {
		t.Fatal("测试机未返回任何 HTTPS 绑定")
	}
}
