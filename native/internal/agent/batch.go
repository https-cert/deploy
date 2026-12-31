package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// CertificateOutcome 按管理员确认的顺序记录每个副本，不因部分失败而丢失已完成的结论。
type CertificateOutcome struct {
	ID     deploy.Identity // ID 只标识一个证书库中的一个版本。
	Name   string          // Name 仅用于展示。
	Detail string          // Detail 是检查依据或未能执行的原因。
	Done   bool            // Done 为真表示该项操作已经完成。
}

// ReplacedVersions 仅当最近成功的替换记录和对应绑定当前实际使用的版本吻合，才标记为已替换。
func ReplacedVersions(s *Snapshot) []deploy.Identity {
	active := make(map[string]deploy.Identity, len(s.Sites))
	for _, b := range s.Sites {
		if b.Ref == "" || b.Reason != "" || len(b.Hash) != 40 || b.BoundHash != "" && b.BoundHash != b.Hash {
			continue
		}
		active[b.Ref] = deploy.Identity{Store: b.Store, Hash: b.Hash}
	}
	var replaced []deploy.Identity
	for _, result := range s.Results {
		id, found := active[result.Ref]
		if result.State != Applied || !found {
			continue
		}
		delete(active, result.Ref)
		if !result.Previous.Equal(id) && result.Next.Equal(id) && len(result.Previous.Hash) == 40 {
			replaced = append(replaced, result.Previous)
		}
	}
	return replaced
}

// BatchRemovalProblem 只清理有本机来源且已过期或明确被替换的旧版本。判断时间来自重新读取的副本。
func BatchRemovalProblem(s *Snapshot, cert deploy.LocalCertificate, now time.Time) string {
	if issue := RemovalProblem(s, cert); issue != "" {
		return issue
	}
	if !slices.ContainsFunc(s.Installed, func(r Receipt) bool { return r.ID.Equal(cert.ID) && !r.At.IsZero() && !r.Adopted }) {
		return "缺少本程序的导入或部署记录，需单独核对用途"
	}
	if slices.ContainsFunc(ReplacedVersions(s), cert.ID.Equal) {
		return ""
	}
	for _, current := range s.Local.Items {
		if current.ID.Equal(cert.ID) && !current.NotAfter.IsZero() && !now.Before(current.NotAfter) {
			return ""
		}
	}
	return "证书仍在有效期内，缺少已替换的绑定记录"
}

// manageBatch 逐项获取整机锁，单个外部变更不影响其他条目的复核。超时后标明未执行项。
func (a *Agent) manageBatch(ctx context.Context, r Request) ([]CertificateOutcome, error) {
	if _, files := a.Machine.(fileMachine); files || !a.elevated || len(r.Batch) == 0 {
		return nil, errors.New("请选择要管理的 Windows 证书")
	}
	seen := map[deploy.Identity]bool{}
	for _, c := range r.Batch {
		key := auditIdentity(c.ID)
		if seen[key] || key.Hash == "" || key.Store == "" {
			return nil, errors.New("批量选择包含无效或重复的副本，请刷新")
		}
		seen[key] = true
	}
	var fresh Snapshot
	if r.Action == "batchCheck" {
		_, fresh = a.snapshot()
		if err := a.inspect(ctx, &fresh); err != nil {
			fresh.SiteError = err.Error()
		}
	}
	rows := make([]CertificateOutcome, 0, len(r.Batch))
	stop := false
	for _, c := range r.Batch {
		result := CertificateOutcome{ID: c.ID, Name: c.Name}
		switch {
		case stop:
			result.Detail = "上一项的变更记录未能保存，此项未执行"
		case ctx.Err() != nil:
			result.Detail = "操作超时或取消，此项未执行"
		case r.Action == "batchCheck":
			result.Detail = RemovalProblem(&fresh, c)
			if result.Detail == "" {
				result.Done = true
				result.Detail = "未发现 IIS、HTTP.sys、FTP 引用或版本保护"
			}
		default:
			req := Request{Action: r.Action, Installed: &c, Remove: &c}
			err := a.changeStore(ctx, req)
			switch {
			case errors.Is(err, errStoreRecord):
				stop = true
				result.Detail = err.Error()
			case err != nil:
				result.Detail = err.Error()
			default:
				result.Done = true
				result.Detail = map[string]string{"batchRetain": "已保留该版本", "batchAdopt": "已纳入本机管理", "batchRemove": "已移除证书条目"}[r.Action]
			}
		}
		rows = append(rows, result)
	}
	return rows, nil
}

// adopt 将明确选定的第三方副本加入本机清单，不接管绑定、私钥或云端部署权限。
func (a *Agent) adopt(ctx context.Context, m storeMachine, c Config, cert *deploy.LocalCertificate) error {
	if cert == nil || !cert.Website || len(cert.DER) == 0 || cert.ID.Store != "My" && cert.ID.Store != "WebHosting" {
		return errors.New("请选择个人或 WebHosting 库中的网站证书")
	}
	inv := m.Inspect(ctx)
	if inv.Problem != "" || !slices.ContainsFunc(inv.Items, func(current deploy.LocalCertificate) bool {
		return current.Website && current.ID.Equal(cert.ID) && current.HasKey == cert.HasKey && bytes.Equal(current.DER, cert.DER)
	}) {
		return errors.New("原副本已变化，请刷新后核对")
	}
	if slices.ContainsFunc(c.Installed, func(r Receipt) bool { return r.ID.Equal(cert.ID) }) {
		return errors.New("此副本已有本机记录")
	}
	if len(c.Installed) >= 1000 {
		return errors.New("安装记录已满，请先整理本机副本")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.Installed = append([]Receipt{{ID: cert.ID, At: time.Now(), Adopted: true}}, c.Installed...)
	return a.commit(c, "本机证书 · 纳入本机管理 · "+cert.ID.Store+" · "+cert.ID.Hash)
}
