package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// JournalVersion 独立于用户配置版本。旧程序不能删改无法理解的整机记录。
const JournalVersion = 1
const maxChecks = 5

// DeploymentJournal 仅记录操作意图和核验所需的公开数据，机器级存储不包含凭据和私钥。
type DeploymentJournal struct {
	Installed bool            // Installed 表示使用已有本机证书，允许没有云端账号。
	ID        string          // ID 贯穿预写、核验、结果保存和管理员确认。
	Owner     string          // Owner 来自原 Windows 账号的服务名，后台运行时不使用 SYSTEM 的 SID。
	Device    string          // Device 限定关联的云端设备。
	Scope     string          // Scope 隔离同一设备更换凭据之前的操作。
	Ref       string          // Ref 固定已有 IIS 目标或证书库。
	Before    deploy.Binding  // Before 是导入前的原始绑定快照。
	Previous  string          // Previous 是原证书指纹，兼容无完整快照的旧记录。
	Next      deploy.Identity // Next 是本次导入的证书库和指纹。
	Leaf      []byte          // Leaf 仅存放公开叶证书 DER。
	Issuers   []string        // Issuers 保存目标中间证书摘要，补记时仍须校验实际送达路径。
	CertKey   string          // CertKey 是公开证书标识。
	TaskID    string          // TaskID 为空时表示本机操作。
	Digest    string          // Digest 固定任务指定的完整链版本。
	Advance   bool            // Advance 仅在写入前已获授权时允许推进指纹。
	Detached  bool            // Detached 标记已隔离的旧身份，不允许自动恢复授权。
	Phase     string          // Phase 记录最近一次已持久化的操作阶段。
	At        time.Time       // At 是操作开始时间。
	Attempts  int             // Attempts 记录连续未能核验的次数，达到上限后仅手动复查。
	NextCheck time.Time       // NextCheck 控制启动和定时补偿的退避。
	Problem   string          // Problem 仅包含可展示的失败分类。
}

// JournalStore 为不同账号和服务提供同一把机器锁和同一份原子更新的恢复记录。
type JournalStore struct {
	Owner string                      // Owner 为 Windows 用户的非敏感固定标识。
	Lock  func() (func(), error)      // Lock 非阻塞取锁，返回 nil 表示已有其他写入方。
	Read  func() (JournalData, error) // Read 在同一时刻取得未完成操作和用户保留版本。
	Write func(JournalData) error     // Write 原子替换整份记录，调用者须持有机器锁。
}

// JournalData 让显式保留的历史证书与未完成操作同锁、同文件保存。
type JournalData struct {
	Operations map[string]DeploymentJournal // Operations 按操作 ID 保存尚未结束的部署。
	Retained   []CertificateHold            `json:",omitempty"` // Retained 每个管理员独立维护自己的保留项。
}

// CertificateHold 按账号和实际副本保护删除，不绑定账号的云端凭据。
type CertificateHold struct {
	Owner string          // Owner 只能由建立保护的 Windows 账号解除。
	ID    deploy.Identity // ID 精确指定要保留的证书库和版本。
}

// ProtectedCertificate 仅向界面提供删除保护所需的公开副本定位信息。
type ProtectedCertificate struct {
	Retained bool            // Retained 只向建立保护的账号开放解除入口。
	ID       deploy.Identity // ID 由证书库和指纹共同确定。
	Reason   string          // Reason 解释保护来源，不公开其他账号的任务。
}

// RecoveryItem 只允许原 Windows 管理员在确认具体操作后消除保护。
type RecoveryItem struct {
	Started   time.Time // Started 是首次预写时刻，供巡检识别长时间未确认的操作。
	ID        string    // ID 防止管理员确认过期的弹窗。
	Ref       string    // Ref 定位当前目标。
	Site      string    // Site 为原绑定名称，旧记录可能为空。
	Previous  string    // Previous 是需保留的旧指纹。
	Next      string    // Next 是本次拟写入的新指纹。
	Problem   string    // Problem 描述尚未确认的原因。
	NextCheck time.Time // NextCheck 为空表示无计划中的下一次复查。
}

var errJournal = errors.New("无法核对整机换证记录，已停止写入和移除，请检查服务权限、版本及数据目录")
var errManual = errors.New("该目标需要管理员核对，请在连接设置中查看未完成操作")

// journalTxn 必须在 Agent.write 之后取锁，禁止持有整机锁进行云端请求。
type journalTxn struct {
	retained []CertificateHold            // retained 与 rows 始终来自同一份加密快照。
	a        *Agent                       // a 对应持有进程内写锁的执行器。
	rows     map[string]DeploymentJournal // rows 是取得机器锁后重新加载的快照。
	unlock   func()                       // unlock 在完成本机记录持久化后交还整机锁。
}

// view 按操作 ID 顺序生成稳定快照，跨账号只公开保护所需的证书标识。
func (tx *journalTxn) view(c Config) ([]ProtectedCertificate, []RecoveryItem) {
	rows, owner := tx.rows, tx.a.Journal.Owner
	var protected []ProtectedCertificate
	var pending []RecoveryItem
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		p := rows[id]
		for _, cert := range []deploy.Identity{{Store: p.Next.Store, Hash: p.Previous}, p.Next} {
			if cert.Hash != "" {
				protected = append(protected, ProtectedCertificate{ID: cert, Reason: "此证书仍受未完成的换证操作保护，请先核对部署结果"})
			}
		}
		if p.Owner != owner {
			continue
		}
		problem := p.Problem
		if !p.active(owner, c) {
			problem = "原授权已失效或账号已更换，仅允许人工核对"
		} else if problem == "" {
			problem = "等待核对部署结果"
		}
		nextCheck := p.NextCheck
		if !p.active(owner, c) || p.Attempts >= maxChecks {
			nextCheck = time.Time{}
		} else if nextCheck.IsZero() {
			// 首次复核在下一个定时周期内进行。程序重启时也可立即复核。
			nextCheck = p.At.Add(time.Minute)
		}
		pending = append(pending, RecoveryItem{Started: p.At, ID: p.ID, Ref: p.Ref, Site: strings.TrimSpace(p.Before.Site + " " + p.Before.Info), Previous: p.Previous, Next: p.Next.Hash, Problem: problem, NextCheck: nextCheck})
	}
	for _, hold := range tx.retained {
		byOwner := hold.Owner == owner
		reason := "其他管理员已保留此版本用于回退"
		if byOwner {
			reason = "此版本已保留用于回退，移除前须先解除保留"
		}
		protected = append(protected, ProtectedCertificate{ID: hold.ID, Reason: reason, Retained: byOwner})
	}
	return protected, pending
}

// active 允许单次手动操作只读核对。授权被撤销或变更后，旧记录不能推进新授权。
func (p DeploymentJournal) active(owner string, c Config) bool {
	if p.Detached || p.Owner != owner || p.Device != c.ID || p.Scope != c.AccountScope {
		return false
	}
	hash, ok := c.Allowed[p.Ref]
	return !p.Advance || ok && (hash == p.Previous || hash == p.Next.Hash)
}

// loadJournal 拒绝不完整、被意外替换或索引不一致的记录，不把读取失败当作无引用。
func (a *Agent) loadJournal() (JournalData, error) {
	if a.Journal == nil || a.Journal.Owner == "" || a.Journal.Read == nil || a.Journal.Write == nil {
		return JournalData{}, errJournal
	}
	data, err := a.Journal.Read()
	if err != nil {
		return JournalData{}, errors.Join(errJournal, err)
	}
	for _, hold := range data.Retained {
		if hold.Owner == "" || hold.ID.Store == "" || len(hold.ID.Hash) != 40 {
			return JournalData{}, errJournal
		}
	}
	for id, p := range data.Operations {
		if id == "" || p.ID != id || p.Owner == "" || p.Ref == "" || p.Device == "" && !p.Installed || p.Next.Store == "" || p.Next.Hash == "" || p.Ref != "store" && p.Previous == "" {
			return JournalData{}, errJournal
		}
		if p.Installed && (p.TaskID != "" || p.CertKey != "" || p.Advance || p.Ref == "store") {
			return JournalData{}, errJournal
		}
	}
	if data.Operations == nil {
		data.Operations = make(map[string]DeploymentJournal)
	}
	return data, nil
}

// beginJournal 先迁移旧 PendingIIS，整机记录成功落盘后才移除账号内的旧副本。
func (a *Agent) beginJournal(ctx context.Context) (*journalTxn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.Journal == nil || a.Journal.Lock == nil {
		return nil, errJournal
	}
	unlock, err := a.Journal.Lock()
	if err != nil {
		return nil, errors.Join(errJournal, err)
	}
	if unlock == nil {
		return nil, errBusy
	}
	data, err := a.loadJournal()
	if err != nil {
		unlock()
		a.mu.Lock()
		a.journalProblem = err.Error()
		a.mu.Unlock()
		return nil, err
	}
	tx := &journalTxn{a: a, rows: data.Operations, retained: data.Retained, unlock: unlock}
	c, _ := a.snapshot()
	if len(c.PendingIIS) > 0 {
		for ref, old := range c.PendingIIS {
			if old.Next.Store == "" || old.Next.Hash == "" || old.Previous == "" || ref == "" {
				tx.close()
				return nil, errJournal
			}
			// 固定迁移键保证在两次落盘之间断电后重试不会新增第二条记录。
			id := fmt.Sprintf("legacy/%s/%s/%s/%d", a.Journal.Owner, c.ID, ref, old.At.UnixNano())
			if _, ok := tx.rows[id]; ok {
				continue
			}
			tx.rows[id] = DeploymentJournal{ID: id, Owner: a.Journal.Owner, Device: c.ID, Scope: c.AccountScope, Ref: ref, Previous: old.Previous, Next: old.Next, Leaf: old.Leaf, CertKey: old.CertKey, At: old.At, Advance: true, Detached: old.Detached, Phase: "legacy"}
		}
		if err = a.Journal.Write(data); err == nil {
			c.PendingIIS = nil
			err = a.commit(c, "")
		}
		if err != nil {
			tx.close()
			return nil, errors.Join(errJournal, err)
		}
	}
	return tx, nil
}

// close 先更新内存中的只读快照，再释放机器锁。
func (tx *journalTxn) close() {
	a := tx.a
	a.mu.Lock()
	a.protected, a.pending = tx.view(a.config)
	a.openReceipts = tx.pendingReports(a.config)
	a.journalProblem = ""
	a.mu.Unlock()
	tx.unlock()
}

// update 写前生成独立副本，落盘失败时继续使用上一次确认的记录。
func (tx *journalTxn) update(p DeploymentJournal, remove bool) error {
	rows := maps.Clone(tx.rows)
	if remove {
		delete(rows, p.ID)
	} else {
		rows[p.ID] = p
	}
	if err := tx.a.Journal.Write(JournalData{Operations: rows, Retained: tx.retained}); err != nil {
		return errors.Join(errJournal, err)
	}
	tx.rows = rows
	return nil
}

// conflict 保护同一绑定以及修改站点配置后改名的同一证书槽，跨账号不能接管未完成操作。
func (tx *journalTxn) conflict(ref string) error {
	c, _ := tx.a.snapshot()
	for _, p := range tx.rows {
		if p.Ref != ref {
			continue
		}
		if p.Owner != tx.a.Journal.Owner || !p.active(tx.a.Journal.Owner, c) || p.Attempts >= maxChecks {
			return errManual
		}
		return errPendingIIS
	}
	return nil
}

// newJournal 仅在通过目标和材料校验后生成意图，不持久化访问密钥或证书私钥。
func (tx *journalTxn) newJournal(c Config, ref, key, task, digest string, advance bool) DeploymentJournal {
	return DeploymentJournal{ID: uuid.New().String(), Owner: tx.a.Journal.Owner, Device: c.ID, Scope: c.AccountScope, Ref: ref, CertKey: key, TaskID: task, Digest: digest, Advance: advance, At: time.Now(), Phase: "prepared"}
}
