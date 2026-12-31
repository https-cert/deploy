package agent

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// memoryJournal 同一对象可供两个管理员共享，模拟 Windows 退出释放锁和磁盘写满。
type memoryJournal struct {
	retained []CertificateHold            // retained 保留历史副本保护的持久状态。
	mu       sync.Mutex                   // mu 相当于所有进程共享的文件句柄。
	rows     map[string]DeploymentJournal // rows 保存最后一次成功落盘的快照。
	writeErr error                        // writeErr 注入写入错误。
	readErr  error                        // readErr 注入读取错误。
}

// store 每次读写都复制快照，防止失败操作修改已经持久化的数据。
func (j *memoryJournal) store(owner string) *JournalStore {
	return &JournalStore{Owner: owner, Lock: func() (func(), error) {
		if !j.mu.TryLock() {
			return nil, nil
		}
		return j.mu.Unlock, nil
	}, Read: func() (JournalData, error) {
		return JournalData{Operations: maps.Clone(j.rows), Retained: slices.Clone(j.retained)}, j.readErr
	}, Write: func(data JournalData) error {
		if j.writeErr == nil {
			j.rows = maps.Clone(data.Operations)
			j.retained = slices.Clone(data.Retained)
		}
		return j.writeErr
	}}
}

// TestJournalGuards 确认两个 Windows 用户与后台服务都保护待核验新旧证书，预览过期时重新检查。
func TestJournalGuards(t *testing.T) {
	a, m, _, b := localSample(t)
	ctx := t.Context()
	cert, err := deploy.ParseLocal("My", b.Leaf.Raw, true)
	if err != nil {
		t.Fatal(err)
	}
	m.info.Items = []deploy.LocalCertificate{cert}
	j := new(memoryJournal)
	a.Journal = j.store("admin-b")
	for _, previous := range []bool{false, true} {
		j.rows = nil
		before := a.Handle(ctx, Request{Action: "local"})
		if reason := RemovalProblem(&before, cert); reason != "" {
			t.Fatal(reason)
		}
		p := DeploymentJournal{ID: "first", Owner: "admin-a", Device: "device", Ref: "iis-demo", Previous: strings.Repeat("B", 40), Next: cert.ID}
		if previous {
			p.Previous, p.Next.Hash = p.Next.Hash, p.Previous
		}
		j.rows = map[string]DeploymentJournal{p.ID: p}
		denied := a.Handle(ctx, Request{Action: "remove", Remove: &cert})
		if denied.Error == "" || m.removes != 0 {
			t.Fatal("预览后出现保护仍执行删除")
		}
		now := a.Handle(ctx, Request{Action: "local"})
		if len(now.Pending) > 0 || !strings.Contains(RemovalProblem(&now, cert), "保护") {
			t.Fatal("跨账号泄露操作或未阻止预览")
		}
		p.Next.Store = "WebHosting"
		j.rows[p.ID] = p
		now = a.Handle(ctx, Request{Action: "local"})
		if reason := RemovalProblem(&now, cert); reason != "" {
			t.Fatal("同指纹不同库被阻止", reason)
		}
	}
	j.readErr = errors.New("无法解密")
	if got := a.Handle(ctx, Request{Action: "remove", Remove: &cert}); got.Error == "" || m.removes != 0 {
		t.Fatal("读取失败仍删除证书")
	}
	j.readErr = nil
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := a.changeStore(ctx, Request{Action: "remove", Remove: &cert}); !errors.Is(err, errBusy) {
		t.Fatal("绕过其他管理员持有的锁", err)
	}
}

// TestJournalMigration 验证旧配置迁移可中断重试，原账号撤销授权不会解除保护。
func TestJournalMigration(t *testing.T) {
	a, m := testAgent()
	j := new(memoryJournal)
	a.Journal = j.store("tester")
	b := m.site
	a.config.PendingIIS = map[string]iisChange{b.Ref: {Previous: b.Hash, Next: deploy.Identity{Store: b.Store, Hash: strings.Repeat("B", 40)}}}
	a.Save = func(Config) error { return errors.New("磁盘空间不足") }
	if _, err := a.beginJournal(t.Context()); err == nil || len(j.rows) != 1 || len(a.config.PendingIIS) != 1 {
		t.Fatal("中断后未保留记录", err)
	}
	a.Save = func(Config) error { return nil }
	tx, err := a.beginJournal(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tx.close()
	if len(j.rows) != 1 || len(a.config.PendingIIS) != 0 || len(a.protected) != 2 || len(a.pending) != 1 {
		t.Fatal("重试产生重复记录或保护丢失")
	}
}

// TestRetainedCertificate 验证不同账号分别保留、交接后恢复、写入失败和待恢复保护叠加。
func TestRetainedCertificate(t *testing.T) {
	a, m, _, bundle := localSample(t)
	cert, err := deploy.ParseLocal("My", bundle.Leaf.Raw, true)
	if err != nil {
		t.Fatal(err)
	}
	m.info.Items = []deploy.LocalCertificate{cert}
	j := new(memoryJournal)
	ctx := t.Context()
	hold := Request{Action: "retain", Installed: &cert}
	release := Request{Action: "release", Installed: &cert}
	a.Journal = j.store("first")
	if got := a.Handle(ctx, hold); got.Error != "" || len(j.retained) != 1 {
		t.Fatal("保留失败", got.Error)
	}
	a.Journal = j.store("second")
	if got := a.Handle(ctx, release); got.Error == "" || len(j.retained) != 1 {
		t.Fatal("解除其他账号的保留")
	}
	if got := a.Handle(ctx, hold); got.Error != "" || len(j.retained) != 2 {
		t.Fatal("第二个账号不能独立保留", got.Error)
	}
	j.writeErr = errors.New("磁盘空间不足")
	if got := a.Handle(ctx, release); got.Error == "" || len(j.retained) != 2 {
		t.Fatal("写入失败丢失已有保护")
	}
	j.writeErr = nil
	if got := a.Handle(ctx, release); got.Error != "" || len(j.retained) != 1 {
		t.Fatal("解除失败", got.Error)
	}
	if got := a.Handle(ctx, Request{Action: "remove", Remove: &cert}); got.Error == "" || m.removes != 0 {
		t.Fatal("删除绕过了另一位管理员的保护")
	}
	a.Journal = j.store("first")
	j.rows = map[string]DeploymentJournal{"demo": {ID: "demo", Owner: "first", Device: "test", Ref: "store", Next: cert.ID}}
	if got := a.Handle(ctx, release); got.Error != "" || len(j.retained) != 0 || len(j.rows) != 1 {
		t.Fatal("个人保留影响了原有操作")
	}
	if got := a.Handle(ctx, Request{Action: "remove", Remove: &cert}); got.Error == "" || m.removes != 0 {
		t.Fatal("删除绕过了未完成记录")
	}
}
