package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// Monitoring 允许没有云端账号的本机管理员只监控现有 IIS 网站。
type Monitoring struct {
	Hourly bool // Hourly 在管理员窗口或接管任务的服务中每小时检查一次。
	Muted  bool // Muted 停止通知，保留巡检结果供主动查看。
}

// SiteAudit 只保存公开指纹和本机检查结论，界面另外合并已获取的云端规则。
type SiteAudit struct {
	TLS        deploy.TLSObservation // TLS 保存送达和可信路径的独立摘要。
	LocalLeaf  string                // LocalLeaf 只来自证书库中的公开 DER。
	Binding    deploy.Binding        // Binding 是发起握手前的绑定信息。
	Local      string                // Local 描述精确匹配的证书库副本和私钥关联。
	NotAfter   time.Time             // NotAfter 是绑定所指证书的实际到期时间。
	Presented  string                // Presented 为本机握手收到的指纹，信任失败也可展示。
	TLSProblem string                // TLSProblem 区分未验证、握手失败和版本不同。
	External   bool                  // External 表示与原授权或上次巡检不同且无本机操作可以解释。
	Issue      string                // Issue 汇总到期、绑定、核验和长期未完成的异常。
}

// CompareVersion 只使用同一条规则和公开摘要，不将系统补建的可信路径作为服务实际送达的证据。
func (row SiteAudit) CompareVersion(version openapi.PublicVersion) (string, bool) {
	for _, value := range []string{version.Leaf, version.Presented, version.Chain} {
		if raw, err := hex.DecodeString(value); err != nil || len(raw) != sha256.Size {
			return "云端摘要缺失，版本未知", false
		}
	}
	switch {
	case row.LocalLeaf != "" && !strings.EqualFold(version.Leaf, row.LocalLeaf):
		return "本机叶证书与云端不同", true
	case row.TLS.Leaf == "" || row.TLS.Presented == "":
		return "送达版本未知", false
	case !strings.EqualFold(row.TLS.Leaf, version.Leaf):
		return "送达叶证书与云端不同", true
	case !strings.EqualFold(row.TLS.Presented, version.Presented):
		return "送达中间链与云端不同", true
	case row.TLS.Verified == "":
		return "已送达，信任未确认", false
	case row.TLS.Verified != row.TLS.Presented:
		return "送达一致，系统信任路径不同", false
	default:
		return "送达版本一致", false
	}
}

// AuditReport 在整轮结束后一次发布，防止读取未完成的并行检查。
type AuditReport struct {
	At           time.Time   // At 是最近一次完成检查的时间。
	Sites        []SiteAudit // Sites 按 IIS 原始枚举顺序排列。
	CloudProblem string      // CloudProblem 为已配置设备的云端核对异常，离线巡检仍可只读执行。
	Problem      string      // Problem 表示清单读取不完整，不能当作零故障。
	WarningCount int         // WarningCount 为需要处理的站点数。
	Notice       string      // Notice 仅在有新情况或恢复时生成匿名计数。
}

// setMonitoring 将开关与当前用户配置同时保存，允许离线模式。
func (a *Agent) setMonitoring(next Monitoring) error {
	if !a.elevated {
		return errAdmin
	}
	if _, ok := a.Machine.(fileMachine); ok {
		return errors.New("仅 Windows 支持 IIS 巡检")
	}
	a.write.Lock()
	defer a.write.Unlock()
	c, _ := a.snapshot()
	c.Monitoring = next
	return a.commit(c, "")
}

// monitorSites 按本机时间判断下次检查，确保用户关闭定时检查后无需重启。
func (a *Agent) monitorSites(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for ctx.Err() == nil {
		_ = a.runAudit(ctx, true)
		select {
		case <-ctx.Done():
			return
		case <-a.Handoff:
			return
		case <-tick.C:
		}
	}
}

// runAudit 将只读巡检与写操作解耦。检查期间若更换账号或服务交接，丢弃旧结果。
func (a *Agent) runAudit(ctx context.Context, scheduled bool) error {
	if !a.elevated {
		return errAdmin
	}
	if !a.auditLock.TryLock() {
		return errors.New("站点巡检正在进行")
	}
	defer a.auditLock.Unlock()
	a.mu.Lock()
	settings, prev, version := a.config.Monitoring, a.audit, a.accountVersion
	since := time.Since(prev.At)
	skip := a.draining || scheduled && (!settings.Hourly || since >= 0 && since < time.Hour)
	a.mu.Unlock()
	if skip {
		return nil
	}
	reader, ok := a.Machine.(inspector)
	if _, files := a.Machine.(fileMachine); files || !ok {
		return errors.New("当前平台无法读取 IIS 清单")
	}
	work, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	report := a.auditInventory(work, reader, prev)
	if scheduled && len(report.Sites) > 0 {
		c, snap := a.snapshot()
		if c.Key != "" && snap.Online {
			report.compareRules(work, openapi.New(c.Key), c.ID)
		} else if c.Key != "" {
			report.CloudProblem = "任务通道离线，云端版本待核对"
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	report.At = time.Now()
	a.mu.Lock()
	if a.draining || version != a.accountVersion || scheduled && !a.config.Monitoring.Hourly {
		a.mu.Unlock()
		return nil
	}
	if !a.config.Monitoring.Muted {
		report.Notice = auditNotice(prev, report)
	}
	a.audit = report
	a.mu.Unlock()
	if a.NotifyAudit != nil && report.Notice != "" {
		a.NotifyAudit(report.Notice, report.WarningCount > 0 || report.Problem != "")
	}
	return nil
}

// compareRules 服务无人登录时也能发现只更换了中间链的站点。复用只读列表，不读取私钥。
func (report *AuditReport) compareRules(ctx context.Context, api *openapi.Client, device string) {
	work, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	set, err := api.Rules(work, device)
	if err != nil {
		report.CloudProblem = "无法核对云端规则"
		return
	}
	if len(set.Bindings) == 0 {
		return
	}
	certs, err := api.Certificates(work)
	if err != nil {
		report.CloudProblem = "无法核对云端证书摘要"
		return
	}
	versions := make(map[string]openapi.PublicVersion, len(certs))
	for _, cert := range certs {
		versions[cert.Key] = cert.Version
	}
	byRef := map[string]string{}
	for _, rule := range set.Bindings {
		for _, target := range rule.Targets {
			if target.Kind == "iis" && target.Enabled && rule.Auto {
				ref := target.LocalRef()
				if key, found := byRef[ref]; found && key != rule.CertKey {
					byRef[ref] = ""
				} else {
					byRef[ref] = rule.CertKey
				}
			}
		}
	}
	for i := range report.Sites {
		row := &report.Sites[i]
		key, exists := byRef[row.Binding.Ref]
		if !exists {
			continue
		}
		reason, mismatch := row.CompareVersion(versions[key])
		if key == "" {
			reason, mismatch = "自动部署关联冲突", true
		}
		if mismatch {
			if row.Issue == "" {
				report.WarningCount++
			} else {
				row.Issue += "、"
			}
			row.Issue += reason
		}
	}
}

// auditInventory 对每轮绑定只读取两次，第二次用于识别握手期间的配置变化。
func (a *Agent) auditInventory(ctx context.Context, reader inspector, prev AuditReport) AuditReport {
	info := reader.Inspect(ctx)
	if !info.Administration {
		return AuditReport{Problem: "缺少 IIS 管理组件，无法读取站点"}
	}
	raw, err := a.Machine.List(ctx)
	if err != nil {
		return AuditReport{Problem: "读取 IIS 绑定失败，请检查本机权限及管理组件"}
	}
	report := AuditReport{Problem: info.Problem, Sites: make([]SiteAudit, len(raw))}
	for i, b := range deploy.Inventory(raw) {
		report.Sites[i].Binding = b
	}
	a.probeSites(ctx, report.Sites)
	current := make(map[string]deploy.Binding, len(raw))
	after, err := a.Machine.List(ctx)
	if err != nil || ctx.Err() != nil {
		report.Problem = "未能完成巡检回读，请稍后重试"
	} else {
		for _, b := range deploy.Inventory(after) {
			current[b.Ref] = b
		}
		if len(current) != len(raw) {
			report.Problem = "巡检期间绑定数量发生变化，请重新检查"
		}
	}
	_, snap := a.snapshot()
	report.assess(info, current, prev, snap, time.Now())
	return report
}

// probeSites 最多四个并发连接，每个站点只握手一次，不请求网页内容。
func (a *Agent) probeSites(ctx context.Context, sites []SiteAudit) {
	jobs := make(chan *SiteAudit)
	var workers sync.WaitGroup
	for range min(4, len(sites)) {
		workers.Go(func() {
			for item := range jobs {
				b := item.Binding
				if b.Host == "" || b.State != "Started" {
					item.TLSProblem = "缺少明确主机名或站点未运行"
					continue
				}
				if ctx.Err() != nil {
					item.TLSProblem = "巡检超时"
					continue
				}
				obs, err := a.probeTLS(ctx, b)
				item.TLS, item.Presented = obs, obs.Hash
				switch {
				case err != nil:
					item.TLSProblem = err.Error()
				case obs.Hash == "" || !strings.EqualFold(obs.Hash, cmp.Or(b.BoundHash, b.Hash)):
					item.TLSProblem = "送达证书与绑定不同"
				}
			}
		})
	}
	for i := range sites {
		jobs <- &sites[i]
	}
	close(jobs)
	workers.Wait()
}

// auditIdentity 只按实际库名和指纹匹配，不根据域名推测关联关系。
func auditIdentity(id deploy.Identity) deploy.Identity {
	return deploy.Identity{Store: strings.ToUpper(id.Store), Hash: strings.ToUpper(id.Hash)}
}

// assess 汇总实际引用、证书有效期、部署历史和回读结果。第三方证书不需要授权即可检查。
func (report *AuditReport) assess(info deploy.LocalInventory, current map[string]deploy.Binding, prev AuditReport, snap Snapshot, now time.Time) {
	local := make(map[deploy.Identity]deploy.LocalCertificate, len(info.Items))
	for _, cert := range info.Items {
		local[auditIdentity(cert.ID)] = cert
	}
	before := make(map[string]SiteAudit, len(prev.Sites))
	for _, row := range prev.Sites {
		before[row.Binding.Ref] = row
	}
	changed := make(map[string]deploy.Identity)
	for _, result := range snap.Results {
		if _, seen := changed[result.Ref]; !seen && result.State == Applied && !result.At.Before(prev.At) {
			changed[result.Ref] = result.Next
		}
	}
	pending := make(map[string]bool)
	for _, op := range snap.Pending {
		if op.NextCheck.IsZero() || now.Sub(op.Started) >= 15*time.Minute {
			pending[op.Ref] = true
		}
	}
	nextOpen := snap.Window.NextOpen(now)
	for i := range report.Sites {
		row := &report.Sites[i]
		b := row.Binding
		hash := cmp.Or(b.BoundHash, b.Hash)
		id := auditIdentity(deploy.Identity{Store: b.Store, Hash: hash})
		cert, found := local[id]
		row.Local = "已安装，已关联私钥"
		var issues []string
		switch {
		case hash == "":
			row.Local = "绑定无指纹"
		case !found && info.Problem != "":
			row.Local = "读取不完整"
		case !found:
			row.Local = "找不到绑定证书"
		case !cert.HasKey:
			row.Local = "未关联私钥"
		}
		if !found || !cert.HasKey {
			issues = append(issues, row.Local)
		}
		if found {
			row.NotAfter = cert.NotAfter
			if len(cert.DER) != 0 {
				row.LocalLeaf = fmt.Sprintf("%x", sha256.Sum256(cert.DER))
				if row.TLS.Leaf != "" && row.LocalLeaf != row.TLS.Leaf {
					issues = append(issues, "证书库和送达的叶证书不同")
				}
			}
			if warning := expiryWarning(cert, now); warning != "" {
				issues = append(issues, warning)
			}
			if _, ok := snap.Allowed[b.Ref]; ok && cert.NotAfter.After(now) && !cert.NotAfter.After(nextOpen) {
				issues = append(issues, "将在下次维护时段前到期，请手动部署或调整时段")
			}
		}
		if b.State != "Started" {
			issues = append(issues, "站点未运行")
		} else if row.TLSProblem != "" {
			issues = append(issues, row.TLSProblem)
		}
		after, exists := current[b.Ref]
		if !exists || after.Hash != b.Hash || after.BoundHash != b.BoundHash || after.State != b.State || after.KeyState != b.KeyState {
			issues = append(issues, "绑定发生变化或无法回读")
		} else if hash != "" {
			old := before[b.Ref]
			oldHash := cmp.Or(old.Binding.BoundHash, old.Binding.Hash)
			allowed := snap.Allowed[b.Ref]
			// 同一外部版本在下一轮依然需要核对。仅授权当前版本或确认本机已切换后才提示恢复。
			row.External = allowed != "" && !strings.EqualFold(allowed, hash) ||
				allowed == "" && !changed[b.Ref].Equal(id) && oldHash != "" && (old.External || !strings.EqualFold(oldHash, hash))
			if row.External {
				issues = append(issues, "检测到外部换证，请核对授权")
			}
		}
		if pending[b.Ref] {
			issues = append(issues, "部署仍待复查")
		}
		row.Issue = strings.Join(issues, "、")
		if row.Issue != "" {
			report.WarningCount++
		}
	}
}

// expiryWarning 提前量取证书寿命的三分之一，最长三十天，短期证书不会刚签发即报警。
func expiryWarning(cert deploy.LocalCertificate, now time.Time) string {
	switch {
	case now.Before(cert.NotBefore):
		return "尚未生效"
	case !now.Before(cert.NotAfter):
		return "已过期"
	case cert.NotAfter.Sub(now) <= min(30*24*time.Hour, cert.NotAfter.Sub(cert.NotBefore)/3):
		return "即将到期"
	}
	return ""
}

// auditNotice 同一版本的相同问题只提醒一次，清单缺失或站点消失时不误报恢复。
func auditNotice(previous, next AuditReport) string {
	byRef := make(map[string]SiteAudit, len(previous.Sites))
	for _, row := range previous.Sites {
		byRef[row.Binding.Ref] = row
	}
	var added, recovered int
	for _, row := range next.Sites {
		old := byRef[row.Binding.Ref]
		if row.Issue != "" && (row.Issue != old.Issue || row.Binding.BoundHash != old.Binding.BoundHash || row.Binding.Hash != old.Binding.Hash) {
			added++
		} else if row.Issue == "" && old.Issue != "" && next.Problem == "" && next.CloudProblem == "" {
			recovered++
		}
	}
	var notices []string
	if next.Problem != previous.Problem {
		if next.Problem != "" {
			notices = append(notices, "站点巡检未完整读取")
		} else {
			notices = append(notices, "巡检读取已恢复")
		}
	}
	if added > 0 {
		notices = append(notices, fmt.Sprintf("%d 个绑定出现新异常", added))
	}
	if recovered > 0 {
		notices = append(notices, fmt.Sprintf("%d 个绑定已恢复", recovered))
	}
	return strings.Join(notices, "，")
}
