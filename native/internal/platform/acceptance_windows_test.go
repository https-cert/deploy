package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// TestMachineJournalLease 用独立进程检查整机排他写入和进程退出后恢复，全部资源位于受限临时目录。
func TestMachineJournalLease(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("需要管理员权限复核服务目录的真实 ACL")
	}
	dir := filepath.Join(t.TempDir(), "recovery")
	b := &bootService{store: configStore{dir: dir, protect: protectMachine}}
	if err := b.createPrivateDir(); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	lock, err := b.lease("operations.lock")
	if err != nil || lock == nil {
		t.Fatal("未能取得原进程的写锁", err)
	}
	defer func() {
		if lock != nil {
			_ = lock.Close()
		}
	}()
	op := agent.DeploymentJournal{
		ID: "test-operation", Owner: "test-administrator", Device: "test-desktop",
		Ref: "iis-test", Previous: strings.Repeat("A", 40),
		Next: deploy.Identity{Store: "My", Hash: strings.Repeat("B", 40)},
	}
	if err := b.store.writeJournal(agent.JournalData{Operations: map[string]agent.DeploymentJournal{op.ID: op}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, journalFile))
	if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte(op.ID)) {
		t.Fatal("测试记录没有按整机范围加密", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// 子进程继承另一份句柄表，通过其工作目录访问专用测试文件。
	check := func(mode string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestJournalLeasePeer$", "-test.v")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "ANSSL_TEST_LEASE_PEER="+mode)
		if output, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(output, []byte("--- PASS: TestJournalLeasePeer")) {
			t.Fatalf("跨进程核验失败 %v %s", err, output)
		}
	}
	check("busy")
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
	lock = nil
	check("reopen")
	lock, err = b.lease("operations.lock")
	if err != nil || lock == nil {
		t.Fatal("子进程退出后仍未释放写锁", err)
	}
}

// TestJournalLeasePeer 仅访问主测试准备好的受限目录，核对挂起操作和锁的实际可用性。
func TestJournalLeasePeer(t *testing.T) {
	mode := os.Getenv("ANSSL_TEST_LEASE_PEER")
	if mode != "busy" && mode != "reopen" {
		t.Skip("仅由 TestMachineJournalLease 启动")
	}
	dir, err := os.Getwd()
	if err != nil || filepath.Base(dir) != "recovery" || checkPrivateDir(dir) != nil {
		t.Fatal("测试目录不符合要求")
	}
	b := &bootService{store: configStore{dir: dir, protect: protectMachine}}
	data, err := b.store.readJournal()
	op := data.Operations["test-operation"]
	if err != nil || op.Owner != "test-administrator" || op.Previous != strings.Repeat("A", 40) || op.Next.Hash != strings.Repeat("B", 40) {
		t.Fatal("无法读取中断前保护的新旧版本", err)
	}
	lock, err := b.lease("operations.lock")
	if err != nil || (lock == nil) != (mode == "busy") {
		t.Fatal("跨进程锁状态不符", err)
	}
	// 保留句柄至测试进程退出，由父进程核实系统回收效果。
}

// TestWindowsReferences 在目标系统只读枚举 HTTP.sys 和 IIS FTP，日志仅记录数量。
func TestWindowsReferences(t *testing.T) {
	if os.Getenv("ANSSL_TEST_REFERENCES") != "1" {
		t.Skip("请在 Windows 测试机设置 ANSSL_TEST_REFERENCES=1")
	}
	http, ftp, err := (Machine{}).References(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]deploy.Identity{http, ftp} {
		for _, id := range list {
			hash, err := hex.DecodeString(id.Hash)
			if err != nil || len(hash) != 20 || id.Store == "" {
				t.Fatal("引用中缺少证书库名称或有效指纹")
			}
		}
	}
	t.Logf("HTTP.sys 引用 %d，IIS FTP 引用 %d", len(http), len(ftp))
}

// TestIsolatedCSR 验证真实机器密钥的签名、重新打开、私钥匹配和证书关联。证书只写入临时内存库。
func TestIsolatedCSR(t *testing.T) {
	if os.Getenv("ANSSL_TEST_CSR") != "1" {
		t.Skip("在隔离测试机以管理员身份设置 ANSSL_TEST_CSR=1")
	}
	isolatedMachine(t)
	remove := ncrypt.NewProc("NCryptDeleteKey")
	if err := remove.Find(); err != nil {
		t.Fatal(err)
	}
	e := deploy.Enrollment{ID: uuid.New().String(), Names: []string{"anssl-acceptance.test"}, At: time.Now()}
	key, err := enrollmentKey(e, true)
	if err != nil {
		t.Fatal(err)
	}
	// 仅删除本次新建成功的唯一句柄，不按名称查找或操作其他申请的机器密钥。
	defer func() {
		status, _, _ := remove.Call(key.key, windows.CRYPT_SILENT)
		if status != 0 {
			t.Errorf("无法清理本次验收密钥 ANSSL-CSR-%s，错误码 %#x", e.ID, uint32(status))
		} else {
			key.key = 0
		}
		key.close()
	}()
	ctx := t.Context()
	m := Machine{}
	e.CSR, err = m.SignEnrollment(ctx, e, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.CheckEnrollment(ctx, e); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: e.Names,
		NotBefore: e.At.Add(-time.Hour), NotAfter: e.At.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, upgrade := range []bool{false, true} {
		checkTestAssociation(t, key, der, upgrade)
	}
}

// checkTestAssociation 让 Windows 在内存库中分别验证全新写入和已有公开证书补充私钥。
func checkTestAssociation(t *testing.T, key *machineSigner, der []byte, upgrade bool) {
	t.Helper()
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_CREATE_NEW_FLAG, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(store, 0)
	if upgrade {
		if err := addPublic(store, der); err != nil {
			t.Fatal(err)
		}
	}
	if err := key.linkCertificate(t.Context(), store, der, upgrade); err != nil {
		t.Fatal(err)
	}
	item, err := exactContext(store, der, true)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertFreeCertificateContext(item)
	if err := checkMachineKey(item); err != nil {
		t.Fatal(err)
	}
}
