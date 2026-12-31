package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// installedMachine 用内存模拟机器证书库，只有原始副本通过复核才能切换。
type installedMachine struct {
	*recoveryMachine                         // recoveryMachine 提供相同的故障注入和写入计数。
	cert             deploy.LocalCertificate // cert 是已安装的公开副本，私钥留在机器上。
	reject           bool                    // reject 表示系统验证未能确认有效期、私钥或信任。
}

// CheckInstalled 验证测试内容确实来自同一商定副本，任何失败都应发生在正式切换之前。
func (m *installedMachine) CheckInstalled(_ context.Context, b deploy.Binding, c deploy.LocalCertificate) error {
	if m.reject || !c.HasKey || !m.cert.ID.Equal(c.ID) || !bytes.Equal(m.cert.DER, c.DER) || b.Store != c.ID.Store {
		return errors.New("本机副本不可用")
	}
	return nil
}

// Verify 按给定的公开材料确认新版本，并保留对旧版本的独立握手。
func (m *installedMachine) Verify(ctx context.Context, b deploy.Binding, der []byte) error {
	if len(der) == 0 {
		return m.recoveryMachine.Verify(ctx, b, der)
	}
	m.calls = append(m.calls, "new")
	if !bytes.Equal(der, m.cert.DER) || b.Hash != m.cert.ID.Hash {
		return errors.New("错误的本机副本")
	}
	return nil
}

// TestInstalledDeployment 验证无账号部署、历史回退、重新授权与预览过期，全程没有下载或导入。
func TestInstalledDeployment(t *testing.T) {
	_, _, _, bundle := localSample(t)
	cert, err := deploy.ParseLocal("My", bundle.Leaf.Raw, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"offline", "history", "stale", "trust", "old-hash", "unknown-history", "interrupted", "viewer"} {
		t.Run(name, func(t *testing.T) {
			a, original, j, _ := testDeployment("", true)
			m := &installedMachine{recoveryMachine: original, cert: cert}
			a.Machine = m
			m.site.Host = cert.Names[0]
			m.site.Info = "*:443:" + m.site.Host
			m.site = deploy.Inventory([]deploy.Binding{m.site})[0]
			a.config.Allowed = map[string]string{m.site.Ref: m.site.Hash}
			a.config.Results = []DeploymentResult{{ID: "old", State: Applied, Previous: cert.ID, Ref: m.site.Ref}}
			a.config.Events = []string{"previous"}
			a.config.Installed = []Receipt{{ID: cert.ID, CertKey: "original-source"}}
			requested := cert
			r := Request{Action: "deployInstalled", Target: openapi.Target{Kind: "iis", Ref: m.site.Ref}, Installed: &requested, Hash: m.site.Hash}
			switch name {
			case "offline", "interrupted":
				a.config = Config{LocalOnly: true, Allowed: map[string]string{}}
				if name == "interrupted" {
					m.mode = "empty"
				}
			case "history":
				r.OperationID = "old"
			case "stale":
				requested.DER = []byte("changed")
			case "trust":
				m.reject = true
			case "old-hash":
				r.Hash = strings.Repeat("D", 40)
			case "unknown-history":
				r.OperationID = "expired"
			case "viewer":
				a.elevated = false
			}
			s := a.Handle(t.Context(), r)
			if m.downloads != 0 || !a.config.ValidIdentity() {
				t.Fatal("本机操作访问云端或破坏账号")
			}
			switch name {
			case "offline", "history":
				if s.Error != "" || len(j.rows) != 0 || len(s.Allowed) != 0 || !slices.Equal(m.calls, []string{"switch", "new"}) || !s.Results[0].Installed || s.Results[0].Previous.Hash != r.Hash || !s.Results[0].Next.Equal(cert.ID) {
					t.Fatal("切换失败或授权未暂停", s.Error, m.calls)
				}
				if name == "history" && (len(s.Installed) != 1 || s.Installed[0].CertKey != "original-source") {
					t.Fatal("历史来源发生变化")
				}
			case "interrupted":
				if s.Error == "" || len(j.rows) != 1 {
					t.Fatal("中断后未保护本机证书")
				}
				m.site.Hash, m.site.BoundHash, m.site.KeyState = cert.ID.Hash, cert.ID.Hash, "ready"
				next := New(m, a.config, a.Save, "test", true)
				next.Journal = j.store("admin")
				next.retryRecords(t.Context())
				if len(j.rows) != 0 || next.config.Results[0].State != Applied || !slices.Equal(m.calls, []string{"switch", "new"}) {
					t.Fatal("未恢复离线部署或擅自再次切换", m.calls)
				}
			default:
				if s.Error == "" || len(m.calls) != 0 || len(j.rows) != 0 || s.Allowed[m.site.Ref] != m.site.Hash {
					t.Fatal("失效或未授权的请求触发了变更", m.calls)
				}
			}
		})
	}
}
