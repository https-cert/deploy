package agent

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

var (
	errDeploymentRecord = errors.New("证书已生效，本机部署记录暂未保存，客户端会自动重试。请检查数据目录和磁盘空间。")
	errPendingIIS       = errors.New("上次 IIS 部署仍待核验，请检查绑定和 TLS 握手，或在本机重新授权")
)

// iisChange 只在加密配置中暂存公开叶证书，以便进程异常结束后重新确认实际握手。
type iisChange struct {
	Previous string          // Previous 必须仍是管理员授权的指纹，不能跟随手动改动。
	Next     deploy.Identity // Next 固定本次验证过的目标存储和新证书指纹。
	Leaf     []byte          // Leaf 是待比对的公开 DER，核对完成后删除。
	CertKey  string          // CertKey 用于补记安装来源。
	At       time.Time       // At 是原部署时间，不使用恢复时间冒充部署时间。
}

// stageIIS 持写锁生成独立快照。若无法预写，部署层会在导入及修改绑定前停止。
func (a *Agent) stageIIS(key string) deploy.StageIIS {
	return func(b deploy.Binding, next deploy.Identity, der []byte) error {
		c, _ := a.snapshot()
		if b.Hash == "" || c.Allowed[b.Ref] != b.Hash {
			return errors.New("IIS 绑定授权已变化，请刷新")
		}
		if c.PendingIIS == nil {
			c.PendingIIS = make(map[string]iisChange)
		}
		c.PendingIIS[b.Ref] = iisChange{Previous: b.Hash, Next: next, Leaf: slices.Clone(der), CertKey: key, At: time.Now()}
		return a.commit(c, "")
	}
}

// saveDeployment 仅用于已经确认生效的系统操作。落盘失败也保留新指纹，普通授权和凭据写入仍须保存成功才发布。
func (a *Agent) saveDeployment(c Config, event string) error {
	if err := a.commit(c, event); err == nil {
		return nil
	}
	c.addEvent(event + " · 本机记录待保存")
	a.mu.Lock()
	a.config = c
	a.unsaved = true
	a.mu.Unlock()
	return errDeploymentRecord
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

// retryRecords 仅在确有待保存记录时取写锁，避免定时重试影响正常的授权和部署。
func (a *Agent) retryRecords(parent context.Context) {
	a.mu.Lock()
	needed := a.unsaved || len(a.config.PendingIIS) > 0
	a.mu.Unlock()
	if !needed || !a.write.TryLock() {
		return
	}
	defer a.write.Unlock()
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	a.reconcileIIS(ctx, "")
}

// reconcileIIS 在写锁内核对上次切换。仅当授权、站点、存储、指纹和握手都吻合时才推进授权。
func (a *Agent) reconcileIIS(ctx context.Context, only string) {
	c, _ := a.snapshot()
	a.mu.Lock()
	save := a.unsaved
	a.mu.Unlock()
	for ref, p := range c.PendingIIS {
		if only != "" && ref != only {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if p.Previous == "" || c.Allowed[ref] != p.Previous || !openapi.ValidKey(p.CertKey) {
			delete(c.PendingIIS, ref)
			save = true
			continue
		}
		b, err := deploy.Find(ctx, a.Machine, ref)
		if err != nil {
			continue
		}
		switch {
		case b.Hash == p.Previous:
			c.addEvent("上次 IIS 切换未生效，保留原授权")
		case p.Next.Equal(deploy.Identity{Store: b.Store, Hash: b.Hash}):
			if len(p.Leaf) == 0 || a.Machine.Verify(ctx, b, p.Leaf) != nil {
				continue
			}
			c.Allowed[ref] = p.Next.Hash
			c.remember(p.Next, p.CertKey, p.At)
			c.addEvent("已核验并补记 IIS 部署 · " + p.CertKey)
		default:
			c.addEvent("IIS 绑定已有其他改动，请在本机重新授权")
		}
		delete(c.PendingIIS, ref)
		save = true
	}
	if save {
		// 保存失败时仍保留上次已持久化的预写记录，下一轮将重新核验。
		_ = a.commit(c, "")
	}
}
