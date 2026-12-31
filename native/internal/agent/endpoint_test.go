package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// serviceFixture 通过独立适配器提供两个计算机副本，避免借用云端 IIS 授权。
type serviceFixture struct {
	*recoveryMachine                         // recoveryMachine 提供不可确认写入和外部改绑。
	old              deploy.LocalCertificate // old 用于预检和失败后的回退。
	next             deploy.LocalCertificate // next 是唯一通过授权的新版本。
}

// EndpointMachine 仅返回预先登记的专用监听器。
func (m *serviceFixture) EndpointMachine(s deploy.Endpoint) (deploy.Machine, error) {
	if s != m.site.Service {
		return nil, errors.New("服务选择错误")
	}
	return m, nil
}

// Inspect 只暴露测试生成的机器副本。
func (m *serviceFixture) Inspect(context.Context) deploy.LocalInventory {
	return deploy.LocalInventory{Items: []deploy.LocalCertificate{m.old, m.next}}
}

// CheckInstalled 只接受本机已有密钥和确切 DER。
func (m *serviceFixture) CheckInstalled(_ context.Context, b deploy.Binding, c deploy.LocalCertificate) error {
	if !c.HasKey || b.Service != m.site.Service || !bytes.Equal(c.DER, m.old.DER) && !bytes.Equal(c.DER, m.next.DER) {
		return errors.New("不匹配的机器证书")
	}
	return nil
}

// Verify 分别验证预览的旧副本、切换结果及回滚后的实际版本。
func (m *serviceFixture) Verify(_ context.Context, b deploy.Binding, der []byte) error {
	if b.Hash != m.site.Hash {
		return errors.New("意外变更")
	}
	if b.Hash == m.old.ID.Hash && (len(der) == 0 || bytes.Equal(der, m.old.DER)) {
		m.calls = append(m.calls, "old")
		return nil
	}
	m.calls = append(m.calls, "new")
	if m.mode == "restore" || b.Hash != m.next.ID.Hash || !bytes.Equal(der, m.next.DER) {
		return errors.New("未看到所选证书")
	}
	return nil
}

// TestEndpointAuthorization 检查授权范围、过期撤销、写入前持久化、回滚和异常退出后只读恢复。
func TestEndpointAuthorization(t *testing.T) {
	// sample 构造两张域名相同、指纹不同的公开副本。
	sample := func() deploy.LocalCertificate {
		_, _, _, bundle := localSample(t)
		cert, err := deploy.ParseLocal("My", bundle.Leaf.Raw, true)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	old, next := sample(), sample()
	for _, name := range []string{"ftps", "http-sys", "winrm", "revoked", "expired", "changed", "refused", "restore", "interrupted", "disk", "invalid", "readonly", "busy"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			a, m, j, _ := testDeployment("", false)
			f := &serviceFixture{recoveryMachine: m, old: old, next: next}
			a.Machine = f
			s := deploy.Endpoint{Kind: deploy.FTPS, Host: old.Names[0], IP: "127.0.0.1", SiteID: 7, Port: 21}
			if name == "http-sys" || name == "winrm" {
				s.Kind, s.SiteID, s.AppID, s.Port = name, 0, "97c0eb37-e3c8-48d7-8419-b49b41e32fbd", 9443
			}
			m.site = deploy.Inventory([]deploy.Binding{{Site: "Test", State: "Started", SiteID: s.SiteID, Info: "listener", Policy: "policy", KeyState: "ready", Store: "My", Service: s, IP: s.IP, Host: s.Host, Port: s.Port, Hash: old.ID.Hash, BoundHash: old.ID.Hash}})[0]
			req := EndpointRequest{Action: "endpoint-preview", Service: s, Next: next.ID}
			if name == "readonly" {
				a.elevated = false
			}
			if name == "refused" {
				f.old.HasKey = false
			}
			plans, err := a.ManageEndpoint(ctx, req)
			if name == "readonly" || name == "refused" {
				if err == nil || len(m.calls) > 0 {
					t.Fatal("预览放行权限或密钥问题")
				}
				return
			}
			if err != nil || len(plans) != 1 || plans[0].Authorization != "" {
				t.Fatal("预览错误", err)
			}
			req.Action, req.Confirmation = "endpoint-authorize", plans[0].Confirmation
			if name == "invalid" {
				req.Confirmation = "obsolete"
			}
			plans, err = a.ManageEndpoint(ctx, req)
			if name == "invalid" {
				if err == nil || len(a.config.EndpointGrants) > 0 {
					t.Fatal("错误的预览获得了授权")
				}
				return
			}
			if err != nil || len(plans) != 1 || plans[0].Authorization == "" {
				t.Fatal("授权错误", err)
			}
			id := plans[0].Authorization
			req = EndpointRequest{Action: "endpoint-apply", Authorization: id}
			m.calls = nil
			switch name {
			case "expired":
				p := plans[0]
				p.Expires = time.Now().Add(-time.Hour)
				a.config.EndpointGrants[id] = p
			case "changed":
				m.site.Policy = "another"
			case "revoked":
				if _, err = a.ManageEndpoint(ctx, EndpointRequest{Action: "endpoint-revoke", Authorization: id}); err != nil {
					t.Fatal(err)
				}
			case "restore":
				m.mode = "restore"
			case "interrupted":
				m.mode = "empty"
			case "disk":
				j.writeErr = errors.New("disk full")
			case "busy":
				j.mu.Lock()
			}
			_, err = a.ManageEndpoint(ctx, req)
			if name == "busy" {
				j.mu.Unlock()
			}
			if m.downloads != 0 || len(a.config.Allowed) != 0 {
				t.Fatal("扩大了云端授权或下载了证书")
			}
			switch name {
			case "ftps", "http-sys", "winrm":
				if err != nil || len(j.rows) != 0 || !slices.Equal(m.calls, []string{"old", "switch", "new"}) || a.config.Results[0].State != Applied {
					t.Fatal("未完成", err, m.calls)
				}
				if _, err = a.ManageEndpoint(ctx, req); err == nil {
					t.Fatal("单次授权被重复使用")
				}
			case "restore":
				if err == nil || len(j.rows) != 0 || !slices.Equal(m.calls, []string{"old", "switch", "new", "switch", "old"}) || a.config.Results[0].State != Restored {
					t.Fatal("未恢复", err, m.calls)
				}
			case "interrupted":
				if err == nil || len(j.rows) != 1 {
					t.Fatal("缺少恢复记录", err)
				}
				m.site.Hash, m.site.BoundHash, m.site.KeyState = next.ID.Hash, next.ID.Hash, "ready"
				m.calls = nil
				for op := range j.rows {
					if err = a.review(ctx, Request{OperationID: op, Action: "reviewDeployment"}); err != nil {
						t.Fatal(err)
					}
				}
				if len(j.rows) != 0 || !slices.Equal(m.calls, []string{"new"}) {
					t.Fatal("恢复重复写入", m.calls)
				}
			default:
				if err == nil || slices.Contains(m.calls, "switch") {
					t.Fatal("意外切换", err, m.calls)
				}
			}
		})
	}
}
