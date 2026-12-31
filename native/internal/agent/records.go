package agent

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

var (
	errDeploymentRecord = errors.New("证书已生效，本机部署记录暂未保存，客户端会自动重试。请检查数据目录和磁盘空间。")
	errPendingIIS       = errors.New("上次部署仍待核验，请在连接设置中复查，暂不重复写入")
)

// iisChange 只在加密配置中暂存公开叶证书，以便进程异常结束后重新确认实际握手。
type iisChange struct {
	Detached bool            // Detached 用于升级前已更换账号的旧记录。
	Previous string          // Previous 必须仍是管理员授权的指纹，不能跟随手动改动。
	Next     deploy.Identity // Next 固定本次验证过的目标存储和新证书指纹。
	Leaf     []byte          // Leaf 是待比对的公开 DER，核对完成后删除。
	CertKey  string          // CertKey 用于补记安装来源。
	At       time.Time       // At 是原部署时间，不使用恢复时间冒充部署时间。
}

// monitorRecords 与 WebSocket 的连接状态无关，服务离线时仍可恢复本机状态。
func (a *Agent) monitorRecords(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.Handoff:
			return
		case <-tick.C:
			a.retryRecords(ctx)
		}
	}
}

// trialRecovery 仅在执行器启动或定时持有整机锁时清理经过归属核对的临时资源。
type trialRecovery interface {
	// RecoverTrial 没有试绑意图时不能改动机器设置。
	RecoverTrial() error
}

// retryRecords 在启动时和后台定时重读整机记录。退避后再试，避免一个不可用站点拖住后续任务。
func (a *Agent) retryRecords(parent context.Context) {
	if a.Journal == nil || !a.elevated || !a.write.TryLock() {
		return
	}
	defer a.write.Unlock()
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return
	}
	var cleanup error
	defer func() {
		tx.close()
		if cleanup != nil {
			a.mu.Lock()
			a.journalProblem = "临时试绑尚未清理，请核对 HTTP.sys 注册归属"
			a.mu.Unlock()
		}
	}()
	if recovery, ok := a.Machine.(trialRecovery); ok {
		cleanup = recovery.RecoverTrial()
	}
	c, _ := a.snapshot()
	a.mu.Lock()
	unsaved := a.unsaved
	a.mu.Unlock()
	if unsaved && a.commit(c, "") != nil {
		return
	}
	for _, id := range slices.Sorted(maps.Keys(tx.rows)) {
		if ctx.Err() != nil {
			break
		}
		p := tx.rows[id]
		if p.Owner != a.Journal.Owner {
			continue
		}
		// 结束保护时可能已撤销授权。若最终结论已落盘，只重试清理，无需再次访问站点。
		if !c.recorded(id) && (!p.active(a.Journal.Owner, c) || p.Attempts >= maxChecks || time.Now().Before(p.NextCheck)) {
			continue
		}
		_ = tx.reconcile(ctx, p)
	}
}

// storedVerifier 在进程中断后以当前执行身份验证完整证书、私钥和目标中间链。
type storedVerifier interface {
	// CheckStored 仅核对现场，不导入或修复任何证书。
	CheckStored(context.Context, deploy.Identity, []byte, []string) error
}

// reconcile 仅观察原目标，不重放写入。状态不确定、授权失效或外部接管时保留证书。
func (tx *journalTxn) reconcile(ctx context.Context, p DeploymentJournal) error {
	a := tx.a
	c, _ := a.snapshot()
	if p.Owner != a.Journal.Owner {
		return errManual
	}
	if c.recorded(p.ID) {
		a.mu.Lock()
		unsaved := a.unsaved
		a.mu.Unlock()
		if unsaved && a.commit(c, "") != nil {
			return errDeploymentRecord
		}
		return tx.update(p, true)
	}
	if !p.active(a.Journal.Owner, c) {
		return errManual
	}
	if p.Ref == "store" {
		m, ok := a.Machine.(storedVerifier)
		if !ok || p.Next.Store != "My" || !openapi.ValidKey(p.CertKey) || len(p.Leaf) == 0 {
			return tx.deferCheck(p, errManual)
		}
		if err := m.CheckStored(ctx, p.Next, p.Leaf, p.Issuers); err != nil {
			return tx.deferCheck(p, err)
		}
		return tx.finish(p, Applied, nil)
	}
	machine, err := a.machineFor(p.Before)
	if err != nil {
		return tx.deferCheck(p, errManual)
	}
	obs := deploy.Observe(ctx, machine, p.Ref)
	if obs.Problem != nil {
		return tx.deferCheck(p, obs.Problem)
	}
	b := obs.Binding
	if p.Before.Ref != "" && !deploy.SameBinding(p.Before, b) {
		return tx.deferCheck(p, deploy.ErrIISConflict)
	}
	switch {
	case p.Next.Equal(deploy.Identity{Store: b.Store, Hash: b.Hash}):
		if len(p.Leaf) == 0 || !p.Installed && !openapi.ValidKey(p.CertKey) {
			return tx.deferCheck(p, errManual)
		}
		if err := deploy.Confirm(ctx, machine, b, p.Leaf, p.Issuers...); err != nil {
			return tx.deferCheck(p, err)
		}
		return tx.finish(p, Applied, nil)
	case b.Hash == p.Previous:
		if err := deploy.Confirm(ctx, machine, b, nil); err != nil {
			return tx.deferCheck(p, err)
		}
		if p.Phase == deploy.PhasePrepared {
			return tx.finish(p, Failed, errors.New("未尝试正式切换，已核实原证书"))
		}
		return tx.finish(p, Restored, deploy.ErrRestored)
	default:
		return tx.deferCheck(p, deploy.ErrIISConflict)
	}
}

// deferCheck 对不可归属的异常立即转人工，临时故障才继续后台复查。
func (tx *journalTxn) deferCheck(p DeploymentJournal, cause error) error {
	p.Problem = cause.Error()
	p.Attempts++
	if errors.Is(cause, deploy.ErrNoFingerprint) || errors.Is(cause, deploy.ErrIISConflict) || errors.Is(cause, deploy.ErrKeyUnavailable) || errors.Is(cause, errManual) {
		p.Attempts = maxChecks
	}
	if p.Attempts >= maxChecks {
		p.NextCheck = time.Time{}
		if err := tx.update(p, false); err != nil {
			return err
		}
		return tx.finish(p, Manual, errors.Join(errManual, cause))
	}
	p.NextCheck = time.Now().Add(retryDelay(p.Attempts - 1))
	if err := tx.update(p, false); err != nil {
		return err
	}
	return errors.Join(errPendingIIS, cause)
}

// review 只允许管理员针对明确的操作 ID 手动核验或确认现场已处理，不能借此增加授权。
func (a *Agent) review(ctx context.Context, r Request) error {
	if !a.elevated {
		return errAdmin
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	p, ok := tx.rows[r.OperationID]
	if !ok || p.Owner != a.Journal.Owner {
		return errors.New("原操作已结束或属于其他管理员，请刷新")
	}
	c, _ := a.snapshot()
	if c.recorded(p.ID) {
		return tx.reconcile(ctx, p)
	}
	if r.Action == "reviewDeployment" {
		p.Attempts = 0
		return tx.reconcile(ctx, p)
	}
	if r.Action != "closeDeployment" || p.Next.Hash != r.Hash {
		return errors.New("操作已变化，请刷新")
	}
	if c.AccountScope != p.Scope || c.ID != p.Device {
		// 其他云端账号的证书标识和任务 ID 不写入当前账号的历史或回执。
		p.TaskID, p.CertKey = "", ""
	}
	return tx.finish(p, Closed, nil)
}
