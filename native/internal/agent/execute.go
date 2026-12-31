package agent

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

var errUnauthorized = errors.New("此目标尚未获得本机管理员授权")

// bundlePreparer 接收手动确认的公开版本或云端任务的完整链摘要，测试可注入临时信任池。
type bundlePreparer func(context.Context, string, openapi.Certificate, string) (*deploy.Bundle, error)

// downloadBundle 在持有机器锁前完成下载、密钥配对、完整链版本与信任验证。
func downloadBundle(ctx context.Context, key string, pick openapi.Certificate, digest string) (*deploy.Bundle, error) {
	api := openapi.New(key)
	if digest == "" {
		return convert.PrepareDeployment(ctx, pick, api, nil)
	}
	material, err := api.Download(ctx, pick.Key)
	if err != nil {
		return nil, err
	}
	return deploy.Parse(material, digest, "", nil)
}

// execute 在网络请求前后分别复核身份、授权和重投状态，允许下载期间撤销授权。
func (a *Agent) execute(ctx context.Context, session Config, t openapi.Target, pick openapi.Certificate, digest, seen, task string) error {
	if !a.elevated {
		return errAdmin
	}
	ref, certKey := t.LocalRef(), pick.Key
	if session.Key == "" || ref == "" || !openapi.ValidKey(certKey) || (task == "") != (digest == "") {
		return errors.New("账号或目标已变化")
	}
	if task == "" && t.Kind == "iis" && seen == "" {
		return errors.New("请刷新 IIS 绑定")
	}
	digest = strings.ToLower(digest)
	done, err := a.applyTask(ctx, session, t, certKey, digest, seen, task, nil)
	if done || err != nil {
		return err
	}
	bundle, err := a.prepareBundle(ctx, session.Key, pick, digest)
	if err != nil {
		a.recordDownloadError(session, ref, certKey, task, err)
		return err
	}
	if bundle == nil || bundle.Leaf == nil {
		return errors.New("证书材料为空")
	}
	if task == "" {
		digest = strings.ToLower(pick.Version.Chain)
	}
	_, err = a.applyTask(ctx, session, t, certKey, digest, seen, task, bundle)
	return err
}

// recordDownloadError 仅为仍处于同一账号的失败下载留下历史，不占用任务的最终回执。
func (a *Agent) recordDownloadError(session Config, ref, key, task string, cause error) {
	if !a.write.TryLock() {
		return
	}
	defer a.write.Unlock()
	c, _ := a.snapshot()
	if c.Key != session.Key || c.AccountScope != session.AccountScope {
		return
	}
	p := DeploymentJournal{TaskID: task, CertKey: key, Ref: ref, Phase: "download"}
	c.addResult(p.result(Failed, cause))
	_ = a.commit(c, "")
}

// applyTask 第一次调用只做只读预检和原任务核验；第二次持有整机锁直到完成结果落盘。
func (a *Agent) applyTask(ctx context.Context, session Config, t openapi.Target, key, digest, seen, task string, bundle *deploy.Bundle) (bool, error) {
	if !a.write.TryLock() {
		return true, errBusy
	}
	defer a.write.Unlock()
	c, _ := a.snapshot()
	ref := t.LocalRef()
	if c.Key != session.Key || c.ID != session.ID || c.AccountScope != session.AccountScope {
		return true, errors.New("账号已变化")
	}
	expected, allowed := c.Allowed[ref]
	if task != "" && !allowed {
		return true, errUnauthorized
	}
	if task == "" {
		expected = seen
	}
	if done, err := c.replay(task, ref, key, digest); done {
		return true, err
	}
	// 下载期间可能已有更新任务完成，旧任务不得沿用新授权把站点切回旧版。
	if task != "" && (session.Allowed[ref] != expected || session.grantRevision[ref] != c.grantRevision[ref]) {
		return true, deploy.ErrIISConflict
	}
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return true, err
	}
	defer tx.close()
	for _, p := range tx.rows {
		sameTask := task != "" && p.Owner == a.Journal.Owner && p.Device == c.ID && p.Scope == c.AccountScope && p.TaskID == task
		if sameTask && (p.Ref != ref || p.CertKey != key || p.Digest != digest) {
			return true, errTaskConflict
		}
		if p.Ref != ref {
			continue
		}
		if p.Owner != a.Journal.Owner {
			return true, errManual
		}
		if !c.recorded(p.ID) && (!p.active(a.Journal.Owner, c) || p.Attempts >= maxChecks) {
			return true, errManual
		}
		checkErr := tx.reconcile(ctx, p)
		if sameTask {
			return true, checkErr
		}
		if errors.Is(checkErr, errManual) {
			return true, errManual
		}
		// 原操作已结束时由用户刷新或云端重投，不能沿用核验前的授权快照。
		return true, errBusy
	}
	if task != "" {
		if err := c.Window.gate(time.Now()); err != nil {
			return true, err
		}
	}
	if bundle == nil {
		return false, nil
	}
	advance := allowed && (task != "" || c.Allowed[ref] == seen)
	p := tx.newJournal(c, ref, key, task, digest, advance)
	p.Leaf = bundle.Leaf.Raw
	p.Issuers = bundle.Issuers
	return true, tx.runDeployment(ctx, p, t, bundle, expected, nil)
}

// deployInstalled 只接受管理员明确确认的本机绑定和版本，始终在锁内重读实际机器副本。
func (a *Agent) deployInstalled(ctx context.Context, r Request) error {
	if !a.elevated {
		return errAdmin
	}
	ref := r.Target.LocalRef()
	if ref == "" || r.Target.Kind != "iis" || r.Installed == nil || r.Hash == "" {
		return errors.New("请重新选择本机证书和目标站点")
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
	if err = tx.conflict(ref); err != nil {
		return err
	}
	c, _ := a.snapshot()
	if r.OperationID != "" {
		found := false
		for _, result := range c.Results {
			if result.ID == r.OperationID && result.Ref == ref && result.State == Applied && result.Previous.Equal(r.Installed.ID) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("原部署历史已变化，请刷新后选择回退版本")
		}
	}
	p := tx.newJournal(c, ref, "", "", "", false)
	p.Installed, p.Leaf = true, r.Installed.DER
	return tx.runDeployment(ctx, p, r.Target, nil, r.Hash, r.Installed)
}

// runDeployment 由持有账号锁和整机锁的调用方执行，三种材料来源共用同一恢复协议。
func (tx *journalTxn) runDeployment(ctx context.Context, p DeploymentJournal, t openapi.Target, bundle *deploy.Bundle, expected string, installed *deploy.LocalCertificate) error {
	a := tx.a
	// stage 对每个不可逆步骤先同步落盘。拒绝改用同一 HTTP.sys 槽规避保护。
	stage := func(phase string, b deploy.Binding, id deploy.Identity) error {
		// IIS 预检也可能跨越边界，在首笔写入前最后确认一次，切换开始后须走完整恢复流程。
		if p.TaskID != "" && phase == deploy.PhasePrepared {
			a.mu.Lock()
			window := a.config.Window
			a.mu.Unlock()
			if err := window.gate(time.Now()); err != nil {
				return err
			}
		}
		for _, other := range tx.rows {
			if other.ID != p.ID && b.Ref != "" && other.Before.Ref != "" && deploy.SharedSlot(b, other.Before) {
				return errManual
			}
		}
		next := p
		next.Phase, next.Before, next.Previous, next.Next = phase, b, b.Hash, id
		if err := tx.update(next, false); err != nil {
			return err
		}
		p = next
		return nil
	}
	var err error
	if p.Before.Service.Kind != "" {
		machine, err := a.machineFor(p.Before)
		if err != nil || installed == nil {
			return errors.New("无法使用该本机服务")
		}
		_, err = deploy.DeployEndpoint(ctx, machine, p.Before, *installed, stage)
		return tx.completeAttempt(p, err)
	}
	if installed != nil {
		_, err = deploy.DeployInstalled(ctx, a.Machine, t, *installed, expected, stage)
	} else {
		_, err = deploy.Deploy(ctx, a.Machine, t, bundle, expected, stage)
	}
	return tx.completeAttempt(p, err)
}

// completeAttempt 根据最后一次写前记录判定是否需要复核，避免在结果未知时重试写入。
func (tx *journalTxn) completeAttempt(p DeploymentJournal, err error) error {
	_, staged := tx.rows[p.ID]
	switch {
	case err == nil:
		return tx.finish(p, Applied, nil)
	case errors.Is(err, deploy.ErrRestored):
		return tx.finish(p, Restored, err)
	case staged && (errors.Is(err, deploy.ErrIISUnconfirmed) || errors.Is(err, deploy.ErrIISConflict) || errors.Is(err, deploy.ErrNoFingerprint) || errors.Is(err, deploy.ErrKeyUnavailable) || errors.Is(err, deploy.ErrChainPath) || p.Phase != deploy.PhasePrepared || p.Ref == "store"):
		return tx.keep(p, err)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errJournal) || errors.Is(err, deploy.ErrStopped) || errors.Is(err, errOutsideWindow):
		// 未进入切换时不缓存可重试的终态。若已写过预备记录，保留并等待核验。
		if staged {
			return tx.keep(p, err)
		}
		return err
	default:
		return tx.finish(p, Failed, err)
	}
}

// retryDelay 仅用于本机核验，独立于云端的任务重投次数。
func retryDelay(attempts int) time.Duration { return time.Minute << min(attempts, 4) }
