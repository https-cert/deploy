package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// endpointProvider 只由支持本机服务的系统实现。云端能力注册和普通证书库操作不暴露这些目标。
type endpointProvider interface {
	// EndpointMachine 返回只能操作对应监听器的适配器。
	EndpointMachine(deploy.Endpoint) (deploy.Machine, error)
}

// EndpointPreview 公开具体服务、前后副本、版本和授权的有效期限。
type EndpointPreview struct {
	Binding       deploy.Binding  `json:"binding"`                 // Binding 固定实际应用标识、协议策略和原证书。
	Next          deploy.Identity `json:"next"`                    // Next 为同库内已有的目标副本。
	NotAfter      time.Time       `json:"notAfter"`                // NotAfter 是新证书的到期时间。
	Confirmation  string          `json:"confirmation"`            // Confirmation 覆盖端点及新旧原始证书，预览变化后失效。
	Authorization string          `json:"authorization,omitempty"` // Authorization 仅供同一账号指定一次部署或撤销。
	Expires       time.Time       `json:"expires,omitzero"`        // Expires 为授权最晚可使用时间。
}

// EndpointRequest 仅允许本机 CLI 请求，不通过 WebSocket 解析。
type EndpointRequest struct {
	Action        string          `json:"-"`             // Action 是预览、授权、执行、查询或撤销。
	Service       deploy.Endpoint `json:"service"`       // Service 仅在预览和授权时指定。
	Next          deploy.Identity `json:"next"`          // Next 是管理员明确选中的证书。
	Confirmation  string          `json:"confirmation"`  // Confirmation 要求授权前核对预览。
	Authorization string          `json:"authorization"` // Authorization 要求执行和撤销时核对原授权。
}

// machineFor 从持久化快照恢复同一协议的只读核验器，无法识别的目标绝不退回到 IIS。
func (a *Agent) machineFor(b deploy.Binding) (deploy.Machine, error) {
	if b.Service.Kind == "" {
		return a.Machine, nil
	}
	m, ok := a.Machine.(endpointProvider)
	if !ok {
		return nil, errors.New("本机不支持所选服务")
	}
	return m.EndpointMachine(b.Service)
}

// endpointPlan 验证真实的旧站点、两张证书的机器密钥及 HTTPS 或 FTPS 握手。
func (a *Agent) endpointPlan(ctx context.Context, selector deploy.Endpoint, next deploy.Identity) (EndpointPreview, deploy.LocalCertificate, error) {
	var plan EndpointPreview
	var current, replacement deploy.LocalCertificate
	service, err := selector.Normalize()
	if err != nil {
		return plan, replacement, err
	}
	m, err := a.machineFor(deploy.Binding{Service: service})
	if err != nil {
		return plan, replacement, err
	}
	raw, err := m.List(ctx)
	if err != nil {
		return plan, replacement, err
	}
	if len(raw) != 1 {
		return plan, replacement, errors.New("无法确认唯一的服务监听器")
	}
	b := deploy.Inventory(raw)[0]
	if !service.Matches(b) || b.Reason != "" || b.Shared || !strings.EqualFold(b.Store, next.Store) || strings.EqualFold(b.Hash, next.Hash) {
		return plan, replacement, errors.New("请确认服务归属、原证书与同库的不同新版本")
	}
	reader, ok := a.Machine.(inspector)
	if !ok {
		return plan, replacement, errors.New("无法核对本机证书库")
	}
	inv := reader.Inspect(ctx)
	if inv.Problem != "" {
		return plan, replacement, errors.New("证书库未能完整读取")
	}
	for _, item := range inv.Items {
		switch {
		case item.ID.Equal(deploy.Identity{Store: b.Store, Hash: b.Hash}):
			current = item
		case item.ID.Equal(next):
			replacement = item
		}
	}
	checker, ok := m.(interface {
		// CheckInstalled 检查系统身份和密钥状态，不导出密钥。
		CheckInstalled(context.Context, deploy.Binding, deploy.LocalCertificate) error
	})
	if !ok {
		return plan, replacement, errors.New("无法验证系统证书")
	}
	for _, cert := range []deploy.LocalCertificate{current, replacement} {
		if !cert.Website || !cert.HasKey || len(cert.DER) == 0 {
			return plan, replacement, errors.New("回退和新证书都必须含有可用的机器密钥")
		}
		if err = checker.CheckInstalled(ctx, b, cert); err != nil {
			return plan, replacement, err
		}
	}
	if err = deploy.Confirm(ctx, m, b, current.DER); err != nil {
		return plan, replacement, err
	}
	confirmation := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s/%x/%x", b.Ref, sha256.Sum256(current.DER), sha256.Sum256(replacement.DER))))
	plan = EndpointPreview{Binding: b, Next: replacement.ID, NotAfter: replacement.NotAfter, Confirmation: confirmation}
	return plan, replacement, nil
}

// ManageEndpoint 授权一次只能执行一个具体动作。执行前再次核对预览并先持久化消费授权。
func (a *Agent) ManageEndpoint(ctx context.Context, r EndpointRequest) ([]EndpointPreview, error) {
	if !a.elevated || a.Observer && r.Action != "endpoint-preview" {
		return nil, errAdmin
	}
	if !a.write.TryLock() {
		return nil, errBusy
	}
	defer a.write.Unlock()
	cfg, s := a.snapshot()
	if s.StartupRecovery {
		return nil, errors.New("请先恢复开机部署配置")
	}
	now := time.Now()
	maps.DeleteFunc(cfg.EndpointGrants, func(_ string, p EndpointPreview) bool { return !now.Before(p.Expires) })
	switch r.Action {
	case "endpoint-list":
		var plans []EndpointPreview
		for _, id := range slices.Sorted(maps.Keys(cfg.EndpointGrants)) {
			plans = append(plans, cfg.EndpointGrants[id])
		}
		return plans, nil
	case "endpoint-revoke":
		if _, ok := cfg.EndpointGrants[r.Authorization]; !ok {
			return nil, errors.New("授权不存在或已经过期")
		}
		delete(cfg.EndpointGrants, r.Authorization)
		return nil, a.commit(cfg, "已撤销单次本机服务授权")
	case "endpoint-preview":
		preview, _, err := a.endpointPlan(ctx, r.Service, r.Next)
		if err != nil {
			return nil, err
		}
		return []EndpointPreview{preview}, nil
	case "endpoint-authorize", "endpoint-apply":
	default:
		return nil, errors.New("不支持的服务操作")
	}
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.close()
	cfg, _ = a.snapshot()
	maps.DeleteFunc(cfg.EndpointGrants, func(_ string, p EndpointPreview) bool { return !now.Before(p.Expires) })
	var approved EndpointPreview
	if r.Action == "endpoint-apply" {
		var ok bool
		approved, ok = cfg.EndpointGrants[r.Authorization]
		if !ok || approved.Authorization != r.Authorization {
			return nil, errors.New("授权不存在或已经过期")
		}
		r.Service, r.Next, r.Confirmation = approved.Binding.Service, approved.Next, approved.Confirmation
	}
	plan, cert, err := a.endpointPlan(ctx, r.Service, r.Next)
	if err != nil {
		return nil, err
	}
	if r.Confirmation != plan.Confirmation {
		return nil, errors.New("服务状态或证书版本已改变，请重新预览")
	}
	if err = tx.conflict(plan.Binding.Ref); err != nil {
		return nil, err
	}
	for _, p := range tx.rows {
		if deploy.SharedSlot(p.Before, plan.Binding) {
			return nil, errManual
		}
	}
	if r.Action == "endpoint-authorize" {
		if cfg.EndpointGrants == nil {
			cfg.EndpointGrants = map[string]EndpointPreview{}
		}
		maps.DeleteFunc(cfg.EndpointGrants, func(_ string, p EndpointPreview) bool { return deploy.SharedSlot(p.Binding, plan.Binding) })
		if len(cfg.EndpointGrants) >= 64 {
			return nil, errors.New("待执行授权已达上限，请先撤销旧授权")
		}
		plan.Authorization = uuid.New().String()
		plan.Expires = time.Now().Add(15 * time.Minute)
		cfg.EndpointGrants[plan.Authorization] = plan
		if err = a.commit(cfg, "已授权本机服务单次换证"); err != nil {
			return nil, err
		}
		return []EndpointPreview{plan}, nil
	}
	if !time.Now().Before(approved.Expires) || !deploy.SameBinding(approved.Binding, plan.Binding) || approved.Binding.Hash != plan.Binding.Hash {
		return nil, errors.New("授权已过期或服务绑定发生变化")
	}
	delete(cfg.EndpointGrants, r.Authorization)
	if err = a.commit(cfg, "已使用本机服务单次授权"); err != nil {
		return nil, err
	}
	p := tx.newJournal(cfg, plan.Binding.Ref, "", "", "", false)
	p.Before, p.Installed, p.Leaf = plan.Binding, true, cert.DER
	err = tx.runDeployment(ctx, p, openapi.Target{}, nil, p.Before.Hash, &cert)
	return []EndpointPreview{plan}, err
}
