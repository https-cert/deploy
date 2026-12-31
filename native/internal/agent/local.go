package agent

import (
	"context"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// Receipt 在本机部署或云端任务成功后保存公开定位信息，不缓存证书文件或凭据。
type Receipt struct {
	Adopted bool            `json:",omitempty"` // Adopted 标记管理员纳管的第三方副本，不能作为批量移除依据。
	ID      deploy.Identity // ID 对应本机的证书库和实际导入的指纹。
	CertKey string          // CertKey 关联平台证书，空值表示用户从文件手动导入。
	At      time.Time       // At 为最近一次成功执行时间。
}

// ValidIdentity 仅接受完整的账号配置或明确标记的离线配置，损坏的账号不能被当作未登录。
func (c Config) ValidIdentity() bool {
	if !c.LocalOnly {
		return c.ID != "" && c.Key != ""
	}
	return c.ID == "" && c.Key == "" && len(c.Allowed) == 0 && len(c.FileRules) == 0 && len(c.PendingIIS) == 0 && c.RefreshMinutes == 0 &&
		!slices.ContainsFunc(c.Installed, func(r Receipt) bool { return r.CertKey != "" })
}

// Manual 表示此副本有本机手动导入记录，缺少记录的旧证书不视作手动导入。
func (r Receipt) Manual() bool { return !r.Adopted && r.CertKey == "" && !r.At.IsZero() }

// remember 同一副本重复部署时刷新记录，保留旧指纹以区分续签版本和历史副本。
func (c *Config) remember(id deploy.Identity, key string, at time.Time) {
	c.Installed = slices.DeleteFunc(c.Installed, func(r Receipt) bool { return r.ID.Equal(id) })
	c.Installed = append([]Receipt{{ID: id, CertKey: key, At: at}}, c.Installed...)
	c.Installed = c.Installed[:min(1000, len(c.Installed))]
}

// inspector 是本机只读清单接口，云端资源发现不会调用它。
type inspector interface {
	// Inspect 返回公开证书信息与本机已安装的 IIS 组件。
	Inspect(context.Context) deploy.LocalInventory
}

// referenceReader 仅在管理员本机执行，不通过资源发现上传其他程序的证书注册。
type referenceReader interface {
	// References 分别返回 HTTP.sys 和 IIS FTP 使用的副本。
	References(context.Context) ([]deploy.Identity, []deploy.Identity, error)
}

// references 未能完整确认外部使用情况时禁用移除，其他只读和导入功能仍可使用。
func (a *Agent) references(ctx context.Context, s *Snapshot) {
	if !a.elevated || s.Directory != "" {
		return
	}
	if s.ProtectionError != "" {
		// 心跳只能更新恢复状态，整次刷新跳过的外部检查要等下一次清单读取后才能放行。
		s.ReferenceProblem = "本次未能完成外部引用检查，请刷新本机清单"
		return
	}
	reader, ok := a.Machine.(referenceReader)
	if !ok {
		s.ReferenceProblem = "无法核对 HTTP.sys 和 FTP 引用，已停用移除"
		return
	}
	httpIDs, ftpIDs, err := reader.References(ctx)
	if err != nil {
		s.ReferenceProblem = "未能核对证书引用，已停用移除。" + err.Error()
		return
	}
	for _, id := range httpIDs {
		s.ExternalReferences = append(s.ExternalReferences, ProtectedCertificate{ID: id, Reason: "HTTP.sys 仍在使用此证书，请先核对 HTTPS 注册"})
	}
	for _, id := range ftpIDs {
		s.ExternalReferences = append(s.ExternalReferences, ProtectedCertificate{ID: id, Reason: "IIS FTP 或 FTPS 仍在使用此证书，请先更换引用"})
	}
}

// inspect 将本机读取与网络查询分开，允许离线查看。普通进程不读取 IIS 站点。
func (a *Agent) inspect(ctx context.Context, s *Snapshot) error {
	if a.elevated && !a.Observer && s.Directory == "" {
		if !a.write.TryLock() {
			s.ProtectionError = errBusy.Error()
		} else {
			tx, err := a.beginJournal(ctx)
			if err != nil {
				s.ProtectionError = err.Error()
			} else {
				tx.close()
				_, fresh := a.snapshot()
				s.Protected, s.Pending, s.ProtectionError, s.DeployProblem = fresh.Protected, fresh.Pending, fresh.ProtectionError, fresh.DeployProblem
			}
			a.write.Unlock()
		}
	}
	return a.inspectInventory(ctx, s)
}

// inspectInventory 读取系统副本与绑定，删除时由外层持有整机锁并重新枚举。
func (a *Agent) inspectInventory(ctx context.Context, s *Snapshot) error {
	a.references(ctx, s)
	if m, ok := a.Machine.(inspector); ok {
		info := m.Inspect(ctx)
		s.Local = &info
		if !info.Administration {
			return nil
		}
	}
	if !a.elevated || a.Machine == nil {
		return nil
	}
	items, err := a.Machine.List(ctx)
	if err != nil {
		s.SiteError = err.Error()
		return err
	}
	s.Sites = deploy.Inventory(items)
	return nil
}
