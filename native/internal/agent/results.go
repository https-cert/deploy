package agent

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// DeploymentState 是桌面历史与云端重投共用的本机结论。
type DeploymentState string

const (
	Applied     DeploymentState = "已生效"    // Applied 已核实当前写入。
	Saving      DeploymentState = "已生效待保存" // Saving 只在补写成功前显示在内存快照。
	Restored    DeploymentState = "已回滚"    // Restored 已重新核实原 HTTPS。
	Unconfirmed DeploymentState = "待核验"    // Unconfirmed 只能读回，不可重复切换。
	Manual      DeploymentState = "需人工处理"  // Manual 需要管理员检查外部变更。
	Failed      DeploymentState = "部署失败"   // Failed 已明确未完成部署。
	Closed      DeploymentState = "人工确认"   // Closed 只代表管理员结束保护，不宣称换证成功。
)

// DeploymentResult 用操作 ID 关联记录，避免从文字后缀推断操作是否生效。
type DeploymentResult struct {
	Previous  deploy.Identity // Previous 是原绑定的证书版本，供历史回退前再次查找。
	Next      deploy.Identity // Next 是本次操作选择的证书版本。
	Site      string          // Site 保留可供本机历史定位的站点和绑定名称。
	Installed bool            // Installed 为真时由管理员选择已有本机副本。
	ID        string          // ID 关联未完成的整机记录。
	TaskID    string          // TaskID 为空时来源为本机。
	Ref       string          // Ref 记录实际操作目标。
	CertKey   string          // CertKey 仅用于本机历史定位。
	At        time.Time       // At 是最近一次记录时间。
	State     DeploymentState // State 与展示文案分离。
	Phase     string          // Phase 标记操作中断点。
	Code      string          // Code 是可供诊断导出的固定错误分类。
	Message   string          // Message 是供本机管理员阅读的脱敏原因。
}

// TaskReceipt 仅持久化有明确结论的任务；待核验任务始终保留在整机记录中。
type TaskReceipt struct {
	Reported bool             `json:",omitempty"` // Reported 仅在服务端确认已接收或拒绝该版本的结果后标记。
	Scope    string           // Scope 只在原账号有效。
	Device   string           // Device 限制回执的设备范围。
	Digest   string           // Digest 防止相同 ID 被用于其他版本。
	Result   DeploymentResult // Result 包含目标、证书标识、任务 ID 和最终结果。
}

var errTaskConflict = errors.New("同一任务 ID 的目标或证书版本发生变化，已拒绝重复执行")

// result 按固定状态分类，拒绝将底层服务响应、文件路径或凭据写入错误码。
func (p DeploymentJournal) result(state DeploymentState, err error) DeploymentResult {
	r := DeploymentResult{ID: p.ID, TaskID: p.TaskID, CertKey: p.CertKey, Ref: p.Ref, Phase: p.Phase, At: time.Now(), State: state}
	r.Installed, r.Next = p.Installed, p.Next
	if p.Previous != "" {
		r.Previous = deploy.Identity{Store: cmp.Or(p.Before.Store, p.Next.Store), Hash: p.Previous}
		r.Site = p.Before.Site + " " + p.Before.Info
	}
	if err != nil {
		r.Message = err.Error()
	}
	switch state {
	case Applied:
		r.Code = "applied"
	case Restored:
		r.Code = "rolled_back"
	case Manual:
		r.Code = "manual"
	case Unconfirmed:
		r.Code = "pending"
	case Closed:
		r.Code = "closed"
	default:
		r.Code = "failed"
	}
	return r
}

// addResult 保留兼容旧版的文字摘要，结构化记录与摘要同下标同上限。
func (c *Config) addResult(r DeploymentResult) {
	source := "本机"
	if r.TaskID != "" {
		source = "云端任务 " + r.TaskID
	}
	label := cmp.Or(r.CertKey, "本机证书")
	text := fmt.Sprintf("%s · %s · %s · %s", source, label, cmp.Or(r.Site, r.Ref[:min(len(r.Ref), 12)]), r.State)
	if r.Message != "" {
		text += " · " + r.Message
	}
	c.addEvent(text)
	c.Results[0] = r
}

// rememberTask 最近三十日最多保留 512 个已结束的任务，未核验项不受此限制。
func (c *Config) rememberTask(p DeploymentJournal, r DeploymentResult) {
	if p.TaskID == "" || p.Scope != c.AccountScope || c.ID != p.Device {
		return
	}
	cutoff := r.At.AddDate(0, 0, -30)
	c.Tasks = slices.DeleteFunc(c.Tasks, func(item TaskReceipt) bool { return item.Result.TaskID == p.TaskID || item.Result.At.Before(cutoff) })
	c.Tasks = append([]TaskReceipt{{Scope: p.Scope, Device: p.Device, Digest: p.Digest, Result: r}}, c.Tasks...)
	c.Tasks = c.Tasks[:min(len(c.Tasks), 512)]
}

// replay 在授权复核之后、任何下载和系统写入之前处理重投。
func (c Config) replay(task, ref, key, digest string) (bool, error) {
	if task == "" {
		return false, nil
	}
	for _, receipt := range c.Tasks {
		r := receipt.Result
		if receipt.Device != c.ID || receipt.Scope != c.AccountScope || r.TaskID != task {
			continue
		}
		if r.Ref != ref || r.CertKey != key || receipt.Digest != digest {
			return true, errTaskConflict
		}
		if r.State == Applied {
			return true, nil
		}
		if r.Message != "" {
			return true, errors.New(r.Message)
		}
		return true, fmt.Errorf("此任务已结束（%s），请核对后创建新任务", r.State)
	}
	return false, nil
}

// recorded 用于处理账号落盘成功、但整机记录删除前退出的窗口。
func (c Config) recorded(id string) bool {
	for _, r := range c.Results {
		if r.ID == id && r.State != "" && r.State != Unconfirmed && r.State != Manual && r.State != Saving {
			return true
		}
	}
	return slices.ContainsFunc(c.Tasks, func(t TaskReceipt) bool { return t.Result.ID == id })
}

// finish 先持久化账号结果，最后解除整机保护。中途断电仍能按操作 ID 补记。
func (tx *journalTxn) finish(p DeploymentJournal, state DeploymentState, cause error) error {
	a := tx.a
	c, _ := a.snapshot()
	// 将人工结论和撤销原授权放入同一次账号保存，避免中途退出只写入其中一项。
	if state == Closed && c.AccountScope == p.Scope && c.ID == p.Device {
		delete(c.Allowed, p.Ref)
	}
	if state == Applied {
		if !p.active(a.Journal.Owner, c) {
			return errManual
		}
		if p.Advance && p.Ref != "store" {
			c.Allowed[p.Ref] = p.Next.Hash
		}
		if p.Installed {
			// 本机副本不改变导入来源。切换成功后暂停旧规则，直至管理员重新授权。
			delete(c.Allowed, p.Ref)
		} else {
			c.remember(p.Next, p.CertKey, p.At)
		}
	}
	r := p.result(state, cause)
	c.addResult(r)
	if state != Unconfirmed && state != Manual {
		c.rememberTask(p, r)
	}
	if err := a.commit(c, ""); err != nil {
		if state == Applied {
			a.mu.Lock()
			a.config = c
			a.unsaved = true
			a.mu.Unlock()
			return errDeploymentRecord
		}
		return errors.Join(cause, err)
	}
	if _, exists := tx.rows[p.ID]; exists && state != Unconfirmed && state != Manual {
		if err := tx.update(p, true); err != nil {
			if state == Applied {
				return errDeploymentRecord
			}
			return errors.Join(cause, err)
		}
	}
	return cause
}

// keep 将不确定结果保留在机器上，阻止同一目标再次执行。外部变更需要人工处理。
func (tx *journalTxn) keep(p DeploymentJournal, cause error) error {
	state := Unconfirmed
	p.Problem = cause.Error()
	if errors.Is(cause, deploy.ErrIISConflict) || errors.Is(cause, deploy.ErrKeyUnavailable) {
		state = Manual
		p.Attempts = maxChecks
		cause = errors.Join(errManual, cause)
	} else {
		cause = errors.Join(errPendingIIS, cause)
	}
	if err := tx.update(p, false); err != nil {
		return errors.Join(cause, err)
	}
	return tx.finish(p, state, cause)
}
