package agent

import (
	"context"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// Receipt 在本机部署或云端任务成功后保存公开定位信息，不缓存证书文件或凭据。
type Receipt struct {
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
func (r Receipt) Manual() bool { return r.CertKey == "" && !r.At.IsZero() }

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

// inspect 将本机读取与网络查询分开，允许离线查看。普通进程不读取 IIS 站点。
func (a *Agent) inspect(ctx context.Context, s *Snapshot) error {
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
