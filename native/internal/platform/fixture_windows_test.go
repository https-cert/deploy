package platform

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json/v2"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

//go:embed testdata/acceptance.ps1
var fixtureScript string

const fixtureHost = "anssl-acceptance.test"
const fixtureRecord = "test-fixture.json"

// siteFixture 记录本次验收占用的资源，进程中断后能对照现场处理，不允许按名称批量清理。
type siteFixture struct {
	Kind  string // Kind 指定独立 IIS、FTPS 或 HTTP.sys 验收。
	AppID string // AppID 仅标识本次临时 HTTP.sys 注册。
	owned bool   // owned 仅在所有引用都已清除或尚未建立时允许清理证书。

	Directory string   // Directory 是本次生成的空站点物理目录。
	Port      int      // Port 使用系统分配的回环高端口。
	Store     string   // Store 只接受个人库或已经存在的 WebHosting 库。
	Keys      []string // Keys 仅记录本次新建的测试容器名，不含密钥。
	Hashes    []string // Hashes 记录本次专用证书的指纹。
}

// checkpoint 每次创建持久化资源前记录精确标识，异常退出后保留这份清单。
func (f *siteFixture) checkpoint(t *testing.T, dir *os.Root) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err = replaceData(dir, fixtureRecord, data); err != nil {
		t.Fatal(err)
	}
}

// testLeaf 生成只覆盖保留测试域名、短时有效、不可签发下级证书的独立服务器证书。
func (f *siteFixture) testLeaf(t *testing.T, dir *os.Root, store, roots windows.Handle, owned *bool) deploy.LocalCertificate {
	t.Helper()
	deleteKey := ncrypt.NewProc("NCryptDeleteKey")
	if err := deleteKey.Find(); err != nil {
		t.Fatal(err)
	}
	e := deploy.Enrollment{ID: uuid.New().String(), Names: []string{fixtureHost}, At: time.Now()}
	f.Keys = append(f.Keys, "ANSSL-CSR-"+e.ID)
	f.checkpoint(t, dir)
	key, err := enrollmentKey(e, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer key.close()
		if !*owned {
			return
		}
		if status, _, _ := deleteKey.Call(key.key, windows.CRYPT_SILENT); status != 0 {
			t.Errorf("验收密钥清理失败，%s 错误码 %#x", e.ID, uint32(status))
		} else {
			key.key = 0
		}
	})
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: fixtureHost}, DNSNames: e.Names,
		NotBefore: e.At.Add(-time.Hour), NotAfter: e.At.Add(2 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := deploy.ParseLocal(f.Store, der, true)
	if err != nil || !cert.Website {
		t.Fatal("测试证书无效", err)
	}
	f.Hashes = append(f.Hashes, cert.ID.Hash)
	f.checkpoint(t, dir)
	if err = key.linkCertificate(t.Context(), store, der, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !*owned {
			return
		}
		if err := removeExact(store, der, true); err != nil {
			*owned = false
			t.Error("测试证书清理失败", err)
		}
	})
	// 只添加本次新生成的公开叶证书，独立清理信任，即使现场绑定发生冲突也不能遗留测试信任。
	if err = addPublic(roots, der); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := removeExact(roots, der, false); err != nil {
			t.Error("测试信任清理失败", err)
		}
	})
	return cert
}

// vacantTestPort 除了检查正在监听的端口，还要排除无人监听的 HTTP.sys IP、SNI 和集中存储注册。
func vacantTestPort(t *testing.T) int {
	t.Helper()
	end, err := httpConfigSession()
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	port := socket.Addr().(*net.TCPAddr).Port
	if port < 1024 {
		t.Fatal("测试端口必须是非特权端口")
	}
	if err := ensureTrialPort(t.Context(), port); err != nil {
		t.Fatal(err)
	}
	return port
}

// prepareFixture 在整机锁内准备临时证书和记录，直到最后一次清理都能复核归属。
func prepareFixture(t *testing.T, dir *os.Root, kind string) (*siteFixture, deploy.LocalCertificate, deploy.LocalCertificate) {
	t.Helper()
	for _, name := range []string{fixtureRecord, acceptanceRecord, trialFile} {
		if _, err := dir.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("存在中断验收记录，请先核对", name)
		}
	}
	name := os.Getenv("ANSSL_TEST_STORE")
	if name != "My" && name != "WebHosting" {
		t.Fatal("请指定测试库 My 或 WebHosting")
	}
	store, err := openStore(name, 0)
	if err != nil {
		t.Fatal("测试库不存在或拒绝访问", err)
	}
	t.Cleanup(func() { _ = windows.CertCloseStore(store, 0) })
	roots, err := openStore("ROOT", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.CertCloseStore(roots, 0) })
	f := &siteFixture{Kind: kind, owned: true, Port: vacantTestPort(t), Store: name, Directory: filepath.Join(dir.Name(), "fixture-"+uuid.New().String())}
	if kind == deploy.HTTPSystem {
		f.AppID = uuid.New().String()
	}
	f.checkpoint(t, dir)
	t.Cleanup(func() {
		if !f.owned || t.Failed() {
			t.Log("请复核验收记录", filepath.Join(dir.Name(), fixtureRecord))
			return
		}
		if err := dir.Remove(fixtureRecord); err != nil {
			t.Error("清理验收记录失败", err)
		}
	})
	if err = os.Mkdir(f.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f.owned {
			if err := os.Remove(f.Directory); err != nil {
				t.Error("测试目录清理失败", err)
			}
		}
	})
	old := f.testLeaf(t, dir, store, roots, &f.owned)
	next := f.testLeaf(t, dir, store, roots, &f.owned)
	return f, old, next
}

// provisionSite 只在临时目录上创建独立的 IIS 测试站点，结束后核对站点和引用已清空。
func (f *siteFixture) provisionSite(t *testing.T, dir *os.Root) int64 {
	t.Helper()
	var siteID int64
	// run 在单独进程里再次核对站点身份与配置，操作结果无法确定时保留现场。
	run := func(ctx context.Context, action string) error {
		var result struct {
			OK bool  // OK 表示已按要求复查配置。
			ID int64 // ID 为创建时系统分配的独立站点号。
		}
		if err := invokeScript(ctx, fixtureScript, action, map[string]any{"action": action, "fixture": f}, &result); err != nil {
			return err
		}
		if !result.OK {
			return errors.New("验收站点状态不符")
		}
		if action == "create" {
			if result.ID <= 0 {
				return errors.New("未取得验收站点 ID")
			}
			siteID = result.ID
		}
		return nil
	}
	if err := run(t.Context(), "check"); err != nil {
		t.Fatal(err)
	}
	f.owned = false
	t.Cleanup(func() {
		if _, err := dir.Lstat(acceptanceRecord); !errors.Is(err, os.ErrNotExist) {
			t.Error("回滚未确认，保留专用测试站点与副本")
			return
		}
		if err := run(context.Background(), "remove"); err != nil {
			t.Error("请检查临时站点是否已被修改", err)
			return
		}
		ids, ftp, err := (Machine{}).References(context.Background())
		if err != nil {
			t.Error("无法核验临时注册清理", err)
			return
		}
		for _, id := range append(ids, ftp...) {
			if id.Equal(deploy.Identity{Store: f.Store, Hash: f.Hashes[0]}) || id.Equal(deploy.Identity{Store: f.Store, Hash: f.Hashes[1]}) {
				t.Error("测试注册仍在使用证书")
				return
			}
		}
		f.owned = true
		t.Log("已核对专用站点和临时 HTTP.sys 注册清理")
	})
	if err := run(t.Context(), "create"); err != nil {
		t.Fatal(err)
	}
	t.Log("专用测试站点 127.0.0.1:"+strconv.Itoa(f.Port), f.Store)
	return siteID
}

// TestProvisionedIIS 在专用机器建立站点、验证真实试绑和回滚，再按创建顺序逆序清理。
func TestProvisionedIIS(t *testing.T) {
	if os.Getenv("ANSSL_TEST_PROVISION_IIS") != "1" {
		t.Skip("仅在允许创建测试站点和临时证书信任的隔离测试机显式开启")
	}
	dir := isolatedMachine(t)
	store := os.Getenv("ANSSL_TEST_STORE")
	if os.Getenv("ANSSL_TEST_ENABLE_TRIAL") == "1" {
		// 仅在站点、密钥、信任和验收记录全部清理通过后写入启用标志。
		t.Cleanup(func() {
			if t.Failed() || t.Skipped() {
				return
			}
			if err := replaceData(dir, "http-trial-"+store+".enabled", []byte(trialApproval(store))); err != nil {
				t.Error(err)
				return
			}
			t.Logf("已在本机 %s 启用试绑", store)
		})
	}
	f, old, next := prepareFixture(t, dir, "iis")
	t.Setenv("ANSSL_TEST_IIS_PREVIOUS", old.ID.Hash)
	t.Setenv("ANSSL_TEST_IIS_NEXT", next.ID.Hash)
	f.provisionSite(t, dir)
	if err := trialLoopback(t.Context(), dir, next.ID); err != nil {
		t.Fatal(err)
	}
	checkIISRollback(t, dir)
}
