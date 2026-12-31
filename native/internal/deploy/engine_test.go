package deploy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
	"software.sslmate.com/src/go-pkcs12"
)

// testBundle 使用临时测试根证书签发一张多域名证书，不使用系统信任或线上密钥。
func testBundle(t *testing.T) (openapi.Material, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"*.example.org", "example.net"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf, err := x509.CreateCertificate(rand.Reader, template, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf)
	return openapi.Material{FullChain: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))}, hex.EncodeToString(sum[:]), roots
}

// TestParseLocal 验证独立清单与部署结果使用相同指纹，即使没有通用名也能定位。
func TestParseLocal(t *testing.T) {
	m, v, roots := testBundle(t)
	b, err := Parse(m, v, "www.example.org", roots)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseLocal("My", b.Leaf.Raw, true)
	if err != nil || !pub.HasKey || pub.Name != "*.example.org" || pub.Algorithm != "EC256" || !slices.Equal(pub.Names, b.Leaf.DNSNames) {
		t.Fatal("公开信息不完整", err)
	}
	if !pub.ID.Equal(Identity{"my", strings.ToLower(b.Hash)}) || pub.ID.Equal(Identity{"WebHosting", b.Hash}) || !pub.NotAfter.Equal(b.Leaf.NotAfter) {
		t.Fatal("证书库、指纹或到期时间有误")
	}
	if _, err = ParseLocal("My", []byte("broken"), false); err == nil {
		t.Fatal("未拒绝无法解析的 DER")
	}
}

// TestBundle 校验指纹、SAN、密钥配对和内存 PFX 的可读性。
func TestBundle(t *testing.T) {
	m, v, roots := testBundle(t)
	b, err := Parse(m, v, "www.example.org", roots)
	if err != nil {
		t.Fatal(err)
	}
	raw, password, err := b.PFX()
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, err := pkcs12.Decode(raw, password)
	if err != nil || !leaf.Equal(b.Leaf) {
		t.Fatalf("PFX 无法往返 %v", err)
	}
	if _, err = Parse(m, strings.Repeat("0", 64), "www.example.org", roots); err == nil {
		t.Fatal("未拒绝旧版本")
	}
	if _, err = Parse(m, v, "www.example.org", x509.NewCertPool()); err == nil {
		t.Fatal("未拒绝不受信任证书")
	}
	for host, ok := range map[string]bool{"www.example.org": true, "EXAMPLE.net": true, "example.org": false, "a.b.example.org": false, "other.net": false} {
		_, err = Parse(m, v, host, roots)
		if (err == nil) != ok || Matches(openapi.Certificate{Domain: "*.example.org", Domains: []string{"example.net"}}, host) != ok {
			t.Fatalf("%s 匹配结果错误 %v", host, err)
		}
	}
	other, _, _ := testBundle(t)
	m.PrivateKey = other.PrivateKey
	if _, err = Parse(m, v, "", roots); err == nil {
		t.Fatal("未拒绝错误密钥")
	}
}

// testSite 返回一个具备可回滚旧证书的 SNI 绑定。
func testSite() Binding {
	return Inventory([]Binding{{State: "Started", SiteID: 1, Info: "*:443:a.example.org", Host: "a.example.org", Port: 443, IP: "*", Flags: 1, Hash: strings.Repeat("A", 40)}})[0]
}

// TestInventory 确认绑定引用不随续签变化，且共享证书槽无法单站操作。
func TestInventory(t *testing.T) {
	one := testSite()
	two := one
	two.Hash = strings.Repeat("B", 40)
	if Inventory([]Binding{two})[0].Ref != one.Ref {
		t.Fatal("指纹改变了引用")
	}
	for _, store := range []string{"My", "WebHosting"} {
		b := one
		b.Store = store
		original := Inventory([]Binding{b})[0]
		b.Store = strings.ToUpper(store)
		if got := Inventory([]Binding{b})[0]; got.Store != store || got.Ref != original.Ref || got.Reason != "" {
			t.Fatalf("证书库名称的大小写影响目标识别 %+v", got)
		}
	}
	two.SiteID = 2
	for _, flags := range []int{0, 1} {
		one.Flags = flags
		two.Flags = flags
		items := Inventory([]Binding{one, two})
		if items[0].Reason == "" || items[1].Reason == "" {
			t.Fatal("共享绑定未被阻止")
		}
	}
	for _, kind := range []string{"ccs", "empty", "missing", "unknown"} {
		b := testSite()
		switch kind {
		case "ccs":
			b.Flags = 3
		case "empty":
			b.Host = ""
		case "missing":
			b.Hash = ""
		case "unknown":
			b.Store = "Root"
		}
		if Inventory([]Binding{b})[0].Reason == "" {
			t.Fatalf("错误允许 %s", kind)
		}
	}
}

// TestLargeInventory 保证大批独立 SNI、IPv6、映射 IP 和通配地址按实际槽标记，不扩大到同端口其他 SNI。
func TestLargeInventory(t *testing.T) {
	base := testSite()
	items := make([]Binding, 10000)
	for i := range items {
		b := base
		b.SiteID = int64(i + 1)
		b.Host = fmt.Sprintf("site%d.example.org", i)
		b.Site = b.Host
		b.Info = "*:443:" + b.Host
		items[i] = b
	}
	items[9999].Host = "SITE0.example.ORG."
	for i, ip := range []string{"192.0.2.2", "::ffff:192.0.2.2", "::1", "[invalid]", "*", "::", "2001:db8::1", "127.0.0.1"} {
		b := &items[i+1]
		b.Flags, b.IP = 0, ip
		if i >= 4 {
			b.Port = 8443
		}
	}
	got := Inventory(items)
	for i, b := range got {
		expected := i == 0 || i == 9999 || i == 1 || i == 2 || i >= 5 && i <= 8
		if b.Shared != expected {
			t.Fatalf("第 %d 项共享判断错误 %v", i, b)
		}
	}
}

// fakeMachine 模拟写入成功后实际握手失败或被第三方修改。
type fakeMachine struct {
	b     Binding  // b 为模拟绑定当前值。
	calls []string // calls 记录写入顺序。
	mode  string   // mode 决定故障类型。
}

// List 返回可独立修改的快照，可分别模拟回滚前、回滚后的读取失败。
func (m *fakeMachine) List(context.Context) ([]Binding, error) {
	if m.mode == "unreadable" && len(m.calls) == 3 || m.mode == "recheck" && len(m.calls) == 4 {
		return nil, errors.New("IIS 暂时不可读")
	}
	switch m.mode {
	case "deleted":
		return nil, nil
	case "duplicate":
		return []Binding{m.b, m.b}, nil
	case "shared":
		other := m.b
		other.SiteID++
		return []Binding{m.b, other}, nil
	}
	return []Binding{m.b}, nil
}

// Import 只记录目标证书库。
func (m *fakeMachine) Import(_ context.Context, name string, _ *Bundle) error {
	m.calls = append(m.calls, "import "+name)
	return nil
}

// Switch 模拟按原值比较后才更新的 IIS 管理调用。
func (m *fakeMachine) Switch(_ context.Context, b Binding, hash string) error {
	if m.b.Hash != b.Hash {
		return errors.New("stale")
	}
	if m.mode == "rollbackFailed" && len(m.calls) == 3 {
		return errors.New("回滚写入失败")
	}
	m.b.Hash = hash
	m.calls = append(m.calls, "switch")
	return nil
}

// Verify 支持模拟校验失败和其他管理员并发更新。
func (m *fakeMachine) Verify(_ context.Context, b Binding, der []byte) error {
	m.calls = append(m.calls, "verify")
	if m.mode == "rollback" && len(der) == 0 && b.Hash == testSite().Hash {
		return nil
	}
	if m.mode == "foreign" {
		m.b.Hash = strings.Repeat("C", 40)
	}
	if m.mode != "" {
		return errors.New("TLS mismatch")
	}
	return nil
}

// TestAmbiguousRollback 模拟提交后注册丢失，只有原站点、原监听器和唯一空槽一致时才能补回原证书。
func TestAmbiguousRollback(t *testing.T) {
	before := testSite()
	before.Store, before.Site, before.Flags = "WebHosting", "网站", 5
	before = Inventory([]Binding{before})[0]
	next := Identity{Store: before.Store, Hash: strings.Repeat("B", 40)}
	for _, mode := range []string{"unknown", "deleted", "duplicate", "shared", "stopped", "renamed", "store", "flags", "address", "foreign", "no-key"} {
		t.Run(mode, func(t *testing.T) {
			b := before
			b.Hash, b.BoundHash, b.Store, b.KeyState = "", "", "", "empty"
			cause := ErrCommitAttempt
			switch mode {
			case "unknown":
				cause = context.DeadlineExceeded
			case "stopped":
				b.State = "Stopped"
			case "renamed":
				b.Site = "其他网站"
			case "store":
				b.Store = "My"
			case "flags":
				b.Flags = 1
			case "address":
				b.IP = "127.0.0.1"
			case "foreign":
				b.Hash, b.Store, b.KeyState = strings.Repeat("C", 40), before.Store, "ready"
			case "no-key":
				b.BoundHash, b.Store, b.KeyState = next.Hash, before.Store, "no-key"
			}
			m := &fakeMachine{b: b, mode: mode}
			err := rollback(t.Context(), m, before, next, cause, func(string, Binding, Identity) error {
				t.Fatal("不能进入回滚写入阶段")
				return nil
			})
			if len(m.calls) != 0 || errors.Is(err, ErrRestored) || !errors.Is(err, ErrIISConflict) && !errors.Is(err, ErrIISUnconfirmed) {
				t.Fatal("未保留现场", m.calls, err)
			}
		})
	}
}

// TestUnreachableBinding 在写入证书库和 IIS 之前拒绝当前机器无法直连验证的监听地址。
func TestUnreachableBinding(t *testing.T) {
	b := testSite()
	b.IP, b.Info = "192.0.2.254", "192.0.2.254:443:a.example.org"
	b = Inventory([]Binding{b})[0]
	m := &fakeMachine{b: b}
	bundle := &Bundle{Hash: strings.Repeat("B", 40), Leaf: &x509.Certificate{DNSNames: []string{b.Host}}}
	_, err := Deploy(t.Context(), m, openapi.Target{Kind: "iis", Ref: b.Ref}, bundle, b.Hash, func(string, Binding, Identity) error {
		t.Fatal("无法本机核验的站点不应进入写入阶段")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "网卡") || len(m.calls) != 0 {
		t.Fatal("未拦截失效的监听地址", err, m.calls)
	}
}

// runDeployment 模拟执行器在锁外校验下载材料、持锁后记录操作阶段。
func runDeployment(ctx context.Context, m Machine, target openapi.Target, mat openapi.Material, v, expected string, roots *x509.CertPool, failStage func(Binding, Identity, []byte) error) (Identity, error) {
	bundle, err := Parse(mat, v, "", roots)
	if err != nil {
		return Identity{}, err
	}
	return Deploy(ctx, m, target, bundle, expected, func(phase string, b Binding, id Identity) error {
		if failStage != nil && target.Kind == "iis" && phase == PhasePrepared {
			return failStage(b, id, bundle.Leaf.Raw)
		}
		return nil
	})
}

// TestDeploy 验证部署幂等、手工改动保护、握手失败回滚及证书库独立导入。
func TestDeploy(t *testing.T) {
	mat, v, roots := testBundle(t)
	b := testSite()
	target := openapi.Target{Kind: "iis", Ref: b.Ref}
	for _, mode := range []string{"", "rollback", "foreign", "unreadable", "rollbackFailed", "recheck"} {
		m := &fakeMachine{b: b, mode: mode}
		installed, err := runDeployment(t.Context(), m, target, mat, v, b.Hash, roots, nil)
		switch mode {
		case "":
			if err != nil || m.b.Hash != installed.Hash || installed.Store != "My" || !slices.Equal(m.calls, []string{"import My", "switch", "verify"}) {
				t.Fatalf("部署失败 %v %v", m.calls, err)
			}
			m.calls = nil
			if _, err = runDeployment(t.Context(), m, target, mat, v, installed.Hash, roots, nil); err != nil || !slices.Equal(m.calls, []string{"verify"}) {
				t.Fatal("重复部署写入了系统")
			}
			if _, err = runDeployment(t.Context(), m, target, mat, v, b.Hash, roots, nil); err == nil || len(m.calls) != 1 {
				t.Fatal("手动更换为同一张证书时跳过了授权检查")
			}
		case "rollback":
			if err == nil || errors.Is(err, ErrIISUnconfirmed) || !errors.Is(err, ErrRestored) || m.b.Hash != b.Hash || len(m.calls) != 5 {
				t.Fatal("未恢复原证书")
			}
		case "foreign":
			if err == nil || errors.Is(err, ErrIISUnconfirmed) || m.b.Hash != strings.Repeat("C", 40) || len(m.calls) != 3 {
				t.Fatal("错误覆盖了第三方改动")
			}
		case "unreadable", "rollbackFailed", "recheck":
			if !errors.Is(err, ErrIISUnconfirmed) {
				t.Fatalf("未标记需要继续核验的部署 %s %v", mode, err)
			}
		}
	}
	m := &fakeMachine{b: b}
	if _, err := runDeployment(t.Context(), m, target, mat, v, "stale", roots, nil); err == nil || len(m.calls) > 0 {
		t.Fatal("过期授权触发了写入")
	}
	// 预写失败必须发生在导入和切换之前，避免产生无法跟踪的系统变更。
	failStage := func(before Binding, next Identity, leaf []byte) error {
		if before.Ref != b.Ref || next.Hash == b.Hash || len(leaf) == 0 {
			t.Fatal("预写信息不完整")
		}
		return errors.New("模拟磁盘已满")
	}
	if _, err := runDeployment(t.Context(), m, target, mat, v, b.Hash, roots, failStage); err == nil || len(m.calls) > 0 {
		t.Fatal("状态目录不可写时仍然执行了部署")
	}
	if _, err := runDeployment(t.Context(), m, openapi.Target{Kind: "store"}, mat, v, "", roots, failStage); err != nil || !slices.Equal(m.calls, []string{"import My"}) {
		t.Fatalf("证书库导入意外操作 IIS %v", err)
	}
}

// trialSite 记录预检顺序，并允许在预检期间模拟其他管理员变更绑定。
type trialSite struct {
	fakeMachine        // fakeMachine 只在内存中执行部署。
	condition   string // condition 模拟冲突和预检失败。
}

// CheckBindingKey 模拟旧证书仍显示私钥属性，但实际密钥不可读的情况。
func (m *trialSite) CheckBindingKey(_ context.Context, id Identity) error {
	m.calls = append(m.calls, "check old")
	if id.Store != m.b.Store || id.Hash != m.b.Hash || m.condition == "no-old-key" {
		return ErrKeyUnavailable
	}
	return nil
}

// Trial 断言预检获得限时上下文与对应的证书。
func (m *trialSite) Trial(ctx context.Context, id Identity, der []byte) error {
	m.calls = append(m.calls, "trial")
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 10*time.Second || len(der) == 0 || id.Store != "My" || len(id.Hash) != 40 {
		return errors.New("预检参数错误")
	}
	switch m.condition {
	case "reject":
		return errors.New("预检拒绝")
	case "changed":
		m.b.Hash = strings.Repeat("C", 40)
	}
	return nil
}

// TestTrialBeforeSwitch 验证试绑与正式切换之间再次检查原绑定，证书库任务独立运行。
func TestTrialBeforeSwitch(t *testing.T) {
	mat, version, roots := testBundle(t)
	b := testSite()
	for _, tc := range []struct {
		condition string   // condition 指定模拟预检现场。
		calls     []string // calls 按顺序限制系统副作用。
		success   bool     // success 是对外可报告结果。
	}{
		{"normal", []string{"check old", "import My", "trial", "switch", "verify"}, true},
		{"no-old-key", []string{"check old"}, false},
		{"reject", []string{"check old", "import My", "trial"}, false},
		{"changed", []string{"check old", "import My", "trial"}, false},
		{"store", []string{"import My"}, true},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			m := &trialSite{fakeMachine: fakeMachine{b: b}, condition: tc.condition}
			target := openapi.Target{Kind: "iis", Ref: b.Ref}
			if tc.condition == "store" {
				target = openapi.Target{Kind: "store"}
			}
			_, err := runDeployment(t.Context(), m, target, mat, version, b.Hash, roots, nil)
			if (err == nil) != tc.success || !slices.Equal(m.calls, tc.calls) {
				t.Fatal(err, m.calls)
			}
		})
	}
}
