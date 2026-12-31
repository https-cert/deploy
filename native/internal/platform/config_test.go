package platform

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// testTransform 在非 Windows 的文件测试中标记字节是否经过保护函数，真实 DPAPI 另有 Windows 测试。
func testTransform(src []byte, _ bool) ([]byte, error) {
	out := bytes.Clone(src)
	for i := range out {
		out[i] ^= 0xff
	}
	return out, nil
}

// TestConfigRoundTrip 模拟两次正常保存和一次保护失败，验证设备标识、授权和记录不丢失。
func TestConfigRoundTrip(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	cfg, err := store.load()
	if err != nil || cfg.ID != "" {
		t.Fatal("初次启动不能要求已有配置", err)
	}
	cfg = agent.Config{ID: "test-device", Key: "sample-only", Allowed: map[string]string{"store": ""}, Events: []string{"测试"}}
	if err := store.save(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.RefreshMinutes = 15
	cfg.Installed = []agent.Receipt{{ID: deploy.Identity{Store: "My", Hash: "ABC"}, CertKey: "cert_example", At: time.Now().UTC()}}
	cfg.Events = append(cfg.Events, "再保存一次")
	if err := store.save(cfg); err != nil {
		t.Fatal(err)
	}
	failed := store
	failed.protect = func([]byte, bool) ([]byte, error) { return nil, errors.New("simulated failure") }
	if err := failed.save(agent.Config{ID: "changed", Key: "replace"}); err == nil {
		t.Fatal("加密失败却仍然写入")
	}
	loaded, err := store.load()
	if err != nil || !reflect.DeepEqual(loaded, cfg) {
		t.Fatal("重启后状态丢失", err)
	}
	path := filepath.Join(store.dir, "ANSSL Desktop")
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 1 || entries[0].Name() != configFile {
		t.Fatal("意外的配置文件或未清理的临时文件", err)
	}
	data, err := os.ReadFile(filepath.Join(path, configFile))
	if err != nil || bytes.Contains(data, []byte(cfg.Key)) {
		t.Fatal("未保护配置数据", err)
	}
}

// TestOfflineConfigRoundTrip 验证离线用户可保留手动导入记录，部分账号信息不能覆盖原配置。
func TestOfflineConfigRoundTrip(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	cfg := agent.Config{
		LocalOnly: true,
		Allowed:   map[string]string{},
		Events:    []string{"本机证书 · 导入公开证书 · My · ABC"},
		Installed: []agent.Receipt{{ID: deploy.Identity{Store: "My", Hash: "ABC"}, At: time.Now().UTC()}},
	}
	if err := store.save(cfg); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []agent.Config{
		{}, {LocalOnly: true, ID: "partial"}, {LocalOnly: true, Key: "partial"},
		{LocalOnly: true, Allowed: map[string]string{"store": ""}},
		{LocalOnly: true, Installed: []agent.Receipt{{CertKey: "cert_example"}}},
	} {
		if err := store.save(invalid); err == nil {
			t.Fatal("离线配置接受了不完整的身份或云端授权")
		}
	}
	loaded, err := store.load()
	if err != nil || !reflect.DeepEqual(loaded, cfg) || !loaded.Installed[0].Manual() {
		t.Fatal("重启后未保留离线记录", err)
	}
}

// TestConfigRejectDamage 保证损坏、非本用户或缺失设备身份的配置不会被当成首次启动。
func TestConfigRejectDamage(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	if _, err := store.load(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.dir, "ANSSL Desktop", configFile)
	for _, content := range []string{"", "bad", `{}`, `{"ID":"missing-key"}`} {
		data, _ := testTransform([]byte(content), true)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.load(); err == nil {
			t.Fatal("接受了不完整的配置")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(after, data) {
			t.Fatal("损坏配置被覆盖")
		}
	}
	store.protect = func([]byte, bool) ([]byte, error) { return nil, errors.New("other user") }
	if _, err := store.load(); err == nil {
		t.Fatal("解密失败时继续运行")
	}
}

// TestUpgradeFrom031 验证缺少安装记录的用户可保留设备、证书库授权和刷新偏好，旧日志不能用来推测证书所属关系。
func TestUpgradeFrom031(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	if _, err := store.load(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.dir, "ANSSL Desktop", configFile)
	data, _ := testTransform([]byte(`{"ID":"test-device","Key":"sample-only","Allowed":{"store":""},"RefreshMinutes":15,"Events":["本机 · cert_a · store · 部署成功"]}`), true)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.load()
	_, granted := cfg.Allowed["store"]
	if err != nil || cfg.ID != "test-device" || !granted || len(cfg.Installed) != 0 || len(cfg.Events) != 1 || cfg.RefreshMinutes != 15 {
		t.Fatal("旧版配置未能无损读取", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, data) {
		t.Fatal("读取时改写了旧版本配置")
	}
}

// TestUpgradeFrom020 验证缺少定时刷新字段的旧版配置可直接使用，读入时不改写文件。
func TestUpgradeFrom020(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	if _, err := store.load(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.dir, "ANSSL Desktop", configFile)
	data, _ := testTransform([]byte(`{"ID":"test-device","Key":"sample-only","Allowed":{"store":""},"Events":["旧记录"]}`), true)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.load()
	if err != nil || cfg.ID != "test-device" || len(cfg.Allowed) != 1 || len(cfg.Events) != 1 || cfg.RefreshMinutes != 0 {
		t.Fatal("旧配置未保留或意外打开定时刷新", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(data, after) {
		t.Fatal("初次读取覆盖了旧版文件")
	}
}

// TestConfigMigration 复现升级写回扩展字段丢失，模拟备份后中断和新版本接管。
func TestConfigMigration(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	dir, err := store.openDir()
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	legacy, _ := testTransform([]byte(`{"ID":"test-only","Key":"fixture-only","FutureState":{"RecoveryJob":"example"}}`), true)
	if err = dir.WriteFile(configFile, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	if err = saveBackup(dir, legacy); err != nil {
		t.Fatal(err)
	}
	cfg.RefreshMinutes = 15
	if err = store.save(cfg); err != nil {
		t.Fatal(err)
	}
	doc, _, err := store.readConfig(dir)
	if err != nil || doc.SchemaVersion != configVersion || !bytes.Contains(doc.Extensions, []byte("RecoveryJob")) || doc.RefreshMinutes != 15 {
		t.Fatal("未保留兼容扩展或配置版本", err)
	}
	if data, err := dir.ReadFile(configBackup); err != nil || !bytes.Equal(legacy, data) {
		t.Fatal("备份不是原始密文", err)
	}
	future, _ := testTransform([]byte(`{"ID":"test-only","Key":"fixture-only","SchemaVersion":99,"FutureState":{}}`), true)
	if err = dir.WriteFile(configFile, future, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.load(); !errors.Is(err, errNewerConfig) {
		t.Fatal("加载了更高版本配置", err)
	}
	if err = store.save(cfg); !errors.Is(err, errNewerConfig) {
		t.Fatal("旧快照覆盖了新文件", err)
	}
	if now, err := dir.ReadFile(configFile); err != nil || !bytes.Equal(now, future) {
		t.Fatal("已更改新版文件", err)
	}
}

// TestJournalDocument 验证整机密文保留中断状态和历史保护，未知版本与不完整内容一律拒绝。
func TestJournalDocument(t *testing.T) {
	store := configStore{dir: t.TempDir(), protect: testTransform}
	want := agent.JournalData{
		Operations: map[string]agent.DeploymentJournal{"test": {ID: "test", Device: "test-device", Owner: "machine-user", Ref: "store", Leaf: []byte("public-certificate"), Issuers: []string{"test-issuer"}, Next: deploy.Identity{Store: "My", Hash: "test-hash"}}},
		Retained:   []agent.CertificateHold{{Owner: "other", ID: deploy.Identity{Store: "WebHosting", Hash: "sample"}}},
	}
	if err := store.writeJournal(want); err != nil {
		t.Fatal(err)
	}
	got, err := store.readJournal()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("操作记录与保留项未能完整往返", err)
	}
	path := filepath.Join(store.dir, journalFile)
	if raw, err := os.ReadFile(path); err != nil || bytes.Contains(raw, []byte("machine-user")) {
		t.Fatal("整机记录未保护", err)
	}
	for _, bad := range []string{`{"Version":2,"Operations":{}}`, `{"Version":1,"Operations":{},"unknown":true}`, `{"Version":1}`, "broken"} {
		raw, _ := testTransform([]byte(bad), true)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.readJournal(); err == nil {
			t.Fatal("接受了不兼容或损坏的记录")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, after) {
			t.Fatal("覆盖了无法读取的记录", err)
		}
	}
}
