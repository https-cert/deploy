package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// serveFixture 在独立 HTTP 请求队列中注册有限的回环路径，只通过 TLS 握手核验证书。
func serveFixture(t *testing.T, port int) {
	t.Helper()
	const server = 1
	create := httpAPI.NewProc("HttpCreateHttpHandle")
	add := httpAPI.NewProc("HttpAddUrl")
	for _, proc := range []*windows.LazyProc{create, add} {
		if err := proc.Find(); err != nil {
			t.Fatal(err)
		}
	}
	if status, _, _ := httpInitialize.Call(1, server, 0); status != 0 {
		t.Fatal(syscall.Errno(status))
	}
	t.Cleanup(func() { httpTerminate.Call(server, 0) })
	var queue windows.Handle
	if status, _, _ := create.Call(uintptr(unsafe.Pointer(&queue)), 0); status != 0 {
		t.Fatal(syscall.Errno(status))
	}
	t.Cleanup(func() {
		if err := windows.CloseHandle(queue); err != nil {
			t.Error("未能关闭独立 HTTP 队列", err)
		}
	})
	path, err := windows.UTF16PtrFromString(fmt.Sprintf("https://127.0.0.1:%d/anssl-acceptance/", port))
	if err != nil {
		t.Fatal(err)
	}
	if status, _, _ := add.Call(uintptr(queue), uintptr(unsafe.Pointer(path)), 0); status != 0 {
		t.Fatal(syscall.Errno(status))
	}
}

// failureAfterTLS 只在第一次观察到指定新证书时注入错误，检验生产代码能否恢复旧版本。
type failureAfterTLS struct {
	registeredMachine      // registeredMachine 复用实际配置、证书库和提交实现。
	observed          bool // observed 表明确实收到过新证书。
}

// Verify 先执行真实握手，再决定是否模拟验证失败。
func (m *failureAfterTLS) Verify(ctx context.Context, b deploy.Binding, der []byte) error {
	if err := m.registeredMachine.Verify(ctx, b, der); err != nil {
		return err
	}
	if len(der) != 0 {
		m.observed = true
		return errors.New("验收模拟新证书已送达但最终验证失败")
	}
	return nil
}

// checkEndpointRollback 验证引用查询、旧证书握手、独占归属、新证书送达和恢复后的实际结果。
func checkEndpointRollback(t *testing.T, dir *os.Root, service deploy.Endpoint, old, next deploy.LocalCertificate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	machine, err := (Machine{}).EndpointMachine(service)
	if err != nil {
		t.Fatal(err)
	}
	other := service
	if service.Kind == deploy.FTPS {
		other.SiteID++
	} else {
		other.AppID = uuid.New().String()
	}
	conflict, err := (Machine{}).EndpointMachine(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conflict.List(ctx); err == nil {
		t.Fatal("错误归属仍可读取为有效目标")
	}
	items, err := machine.List(ctx)
	if err != nil || len(items) != 1 {
		t.Fatal("无法确定验收目标", err)
	}
	before := deploy.Inventory(items)[0]
	if !service.Matches(before) || before.Reason != "" || !old.ID.Equal(deploy.Identity{Store: before.Store, Hash: before.Hash}) {
		t.Fatal("专用站点原始配置不符", before.Reason)
	}
	http, ftp, err := (Machine{}).References(ctx)
	if err != nil {
		t.Fatal(err)
	}
	refs := http
	if service.Kind == deploy.FTPS {
		refs = ftp
	}
	referenced := false
	for _, id := range refs {
		if id.Equal(old.ID) {
			referenced = true
		}
	}
	if !referenced {
		t.Fatal("引用检查遗漏测试证书")
	}
	if err := deploy.Confirm(ctx, machine, before, old.DER); err != nil {
		t.Fatal("原证书握手失败", err)
	}
	mock := &failureAfterTLS{registeredMachine: machine.(registeredMachine)}
	_, err = deploy.DeployEndpoint(ctx, mock, before, next, acceptanceCheckpoint(dir))
	if !errors.Is(err, deploy.ErrRestored) || !mock.observed {
		t.Fatal("未确认新证书送达与原证书恢复", err)
	}
	if err = deploy.Confirm(ctx, machine, before, old.DER); err != nil {
		t.Fatal("回滚后的证书或配置不符", err)
	}
	if err = dir.Remove(acceptanceRecord); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s 127.0.0.1:%d %s 原 %s → 新 %s → 旧 %s，已核验实际 TLS", service.Kind, service.Port, old.ID.Store, old.ID.Hash, next.ID.Hash, old.ID.Hash)
}

// TestProvisionedHTTP 在本机临时端口验证非 IIS 的 HTTP.sys 已登记端点，不接触现有服务。
func TestProvisionedHTTP(t *testing.T) {
	if os.Getenv("ANSSL_TEST_PROVISION_HTTP") != "1" {
		t.Skip("仅供允许建立回环 HTTPS 监听器的隔离 Windows 管理员")
	}
	dir := isolatedMachine(t)
	f, old, next := prepareFixture(t, dir, deploy.HTTPSystem)
	end, err := httpConfigSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(end)
	registry := windowsTrial{}
	entry := trialEntry{Port: f.Port, Owner: f.AppID, Certificate: old.ID}
	f.owned = false
	t.Cleanup(func() {
		if _, err := dir.Lstat(acceptanceRecord); !errors.Is(err, os.ErrNotExist) {
			t.Error("回滚未确认，请核对专用注册和中断记录")
			return
		}
		current, err := registry.lookup(entry.Port)
		if err != nil {
			t.Error("无法核对注册归属", err)
			return
		}
		if current.Port != 0 {
			if err = registry.remove(entry); err != nil {
				t.Error("专用注册已变化或清理失败", err)
				return
			}
			current, err = registry.lookup(entry.Port)
			if err != nil || current.Port != 0 {
				t.Error("专用注册未清理", err)
				return
			}
		}
		f.owned = true
		t.Log("已核实专用 HTTP.sys 注册清理")
	})
	if err = registry.create(entry); err != nil {
		t.Fatal(err)
	}
	// 尚未启动监听器时，试绑也必须发现已有的静态注册。
	free, err := availableRegistration(t.Context(), deploy.Endpoint{IP: "0.0.0.0", Port: f.Port})
	if err != nil || free {
		t.Fatal("漏检未监听的静态 HTTP.sys 注册", err)
	}
	serveFixture(t, f.Port)
	checkEndpointRollback(t, dir, deploy.Endpoint{Kind: deploy.HTTPSystem, AppID: f.AppID, Host: fixtureHost, IP: "127.0.0.1", Port: f.Port}, old, next)
}

// TestProvisionedFTPS 使用独立、禁止登录的回环站点测试显式 AUTH TLS 与 IIS FTP 回退。
func TestProvisionedFTPS(t *testing.T) {
	if os.Getenv("ANSSL_TEST_PROVISION_FTPS") != "1" {
		t.Skip("仅供安装 IIS FTP 的隔离 Windows 管理员")
	}
	dir := isolatedMachine(t)
	f, old, next := prepareFixture(t, dir, deploy.FTPS)
	siteID := f.provisionSite(t, dir)
	checkEndpointRollback(t, dir, deploy.Endpoint{Kind: deploy.FTPS, SiteID: siteID, Host: fixtureHost, IP: "127.0.0.1", Port: f.Port}, old, next)
}
