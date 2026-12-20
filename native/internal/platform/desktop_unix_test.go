//go:build darwin || linux

package platform

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/egoist/mygo"
	"github.com/https-cert/deploy/native/internal/agent"
)

// memoryKeys 在测试进程中模拟系统密钥服务，禁止触碰真实钥匙串。
type memoryKeys struct {
	key  []byte // key 只保存测试创建的加密密钥副本。
	err  error  // err 模拟未提供密钥服务或拒绝访问。
	sets int    // sets 记录是否发生意外的密钥重建。
}

// Get 返回独立副本，使调用方可立即清除明文内存。
func (m *memoryKeys) Get(name string) ([]byte, error) {
	if m.err != nil {
		return nil, m.err
	}
	if name != userKey || m.key == nil {
		return nil, mygo.ErrSecretNotFound
	}
	return slices.Clone(m.key), nil
}

// Set 只接受应用约定的配置加密密钥。
func (m *memoryKeys) Set(name string, key []byte, _ ...mygo.SecretOptions) error {
	if m.err != nil || name != userKey || len(key) != 32 {
		return errors.New("测试密钥服务拒绝写入")
	}
	m.sets++
	m.key = slices.Clone(key)
	return nil
}

// TestEncryptedDesktop 重启后保留文件规则，配置文件中不出现访问凭据。密钥丢失和内容损坏均不覆盖旧配置。
func TestEncryptedDesktop(t *testing.T) {
	dir := t.TempDir()
	keys := &memoryKeys{}
	client, err := openUserDesktop(dir, "test", keys)
	if err != nil || keys.sets != 0 || client.Temporary {
		t.Fatal("首次启动不应写入密钥服务", err)
	}
	cfg := agent.Config{ID: "native-device", Key: "test-credential", FileRules: []agent.FileRule{{Key: "cert_sample", Auto: true, Domain: "test.example.org"}}}
	path := filepath.Join(dir, configDirectory, configFile)
	if err := client.Save(cfg); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil || bytes.Contains(first, []byte(cfg.Key)) || bytes.Contains(first, keys.key) {
		t.Fatal("配置未正确加密", err)
	}
	if err := client.Save(cfg); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(path)
	if err != nil || bytes.Equal(first, second) || keys.sets != 1 {
		t.Fatal("修改配置应复用原密钥，每次使用新的随机数", err)
	}
	again, err := openUserDesktop(dir, "test", keys)
	if err != nil {
		t.Fatal(err)
	}
	s := again.Handle(t.Context(), agent.Request{Action: "status"})
	if s.ID != cfg.ID || s.Directory != filepath.Join(dir, configDirectory, "certificates") || !slices.Equal(s.FileRules, cfg.FileRules) {
		t.Fatal("重启未恢复目录规则")
	}
	missing := &memoryKeys{}
	if _, err := openUserDesktop(dir, "test", missing); err == nil || missing.sets != 0 {
		t.Fatal("丢失原密钥时不应重建或覆盖")
	}
	second[len(second)-1] ^= 1
	if err := os.WriteFile(path, second, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openUserDesktop(dir, "test", keys); err == nil {
		t.Fatal("错误接受损坏的配置")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, second) {
		t.Fatal("应保留原文件以供恢复")
	}
}

// TestTemporaryDesktop 系统没有用户密钥服务时，可用单次会话配置，重启后不能暗中恢复账号。
func TestTemporaryDesktop(t *testing.T) {
	dir := t.TempDir()
	keys := &memoryKeys{err: errors.ErrUnsupported}
	client, err := openUserDesktop(dir, "test", keys)
	if err != nil || !client.Temporary {
		t.Fatal("密钥服务不可用时应显示临时会话", err)
	}
	if err := client.Save(agent.Config{ID: "test", Key: "sample"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, configDirectory, configFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("临时会话落盘")
	}
	s := client.Handle(t.Context(), agent.Request{Action: "local"})
	if !s.Temporary || s.ReadOnly || s.Directory == "" || s.Local == nil || s.Local.Problem != "" || s.Local.IIS {
		t.Fatal("临时会话仍应提供普通用户的本地证书管理")
	}
}
