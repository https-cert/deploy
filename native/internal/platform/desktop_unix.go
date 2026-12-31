//go:build darwin || linux

// Package platform 在 macOS 和 Linux 使用当前用户的证书目录及系统密钥服务，绝不申请系统管理权限。
package platform

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/egoist/mygo"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/filestore"
)

// keyService 将小型配置加密密钥交给系统，证书文件与配置数据不写入密钥服务。
type keyService interface {
	// Get 读取本应用的加密密钥。
	Get(string) ([]byte, error)
	// Set 只在首次保存且尚无密钥时写入系统密钥服务。
	Set(string, []byte, ...mygo.SecretOptions) error
}

// userCipher 将配置保护绑定至当前系统账号，认证失败时不覆盖旧密文。
type userCipher struct {
	service keyService  // service 为 MyGo Secrets 或测试替身。
	mu      sync.Mutex  // mu 避免多次同时初始化密钥。
	box     cipher.AEAD // box 只在第一次真正保存或读取配置时加载。
}

const userKey = "desktop-config-v1"

// protect 使用随机 nonce 和完整性校验。原配置存在时决不重新生成缺失的密钥。
func (v *userCipher) protect(data []byte, encrypt bool) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.box == nil {
		key, err := v.service.Get(userKey)
		if errors.Is(err, mygo.ErrSecretNotFound) && encrypt {
			key = make([]byte, 32)
			rand.Read(key)
			err = v.service.Set(userKey, key)
		}
		defer clear(key)
		if err != nil || len(key) != 32 {
			return nil, errors.New("无法读取系统密钥服务，请先解锁当前用户的钥匙串或密钥环")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		v.box, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
	}
	aad := []byte("cn.anssl.desktop/config/v1")
	if encrypt {
		return v.box.Seal(nil, nil, data, aad), nil
	}
	return v.box.Open(nil, nil, data, aad)
}

// Open 只使用当前用户配置目录。缺少系统密钥服务时，首次使用允许仅在本次进程内保存账号和规则。
func Open(version string) (*agent.Agent, error) {
	dir, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(dir) {
		return nil, errors.New("无法定位当前用户配置目录")
	}
	return openUserDesktop(dir, version, mygo.Secrets)
}

// openUserDesktop 集中初始化文件存储和用户配置，测试使用临时目录和模拟密钥服务。
func openUserDesktop(dir, version string, service keyService) (*agent.Agent, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("无法创建当前用户配置目录")
	}
	vault := &userCipher{service: service}
	storage := configStore{dir: dir, protect: vault.protect}
	cfg, err := storage.load()
	if err != nil {
		return nil, err
	}
	files, err := filestore.New(filepath.Join(dir, configDirectory, "certificates"))
	if err != nil {
		return nil, err
	}
	persist := storage.save
	temporary := false
	if !cfg.ValidIdentity() {
		key, probe := service.Get(userKey)
		clear(key)
		if errors.Is(probe, errors.ErrUnsupported) {
			temporary = true
			persist = func(agent.Config) error { return nil }
		}
	}
	client := agent.New(files, cfg, persist, version, true)
	client.Temporary = temporary
	return client, nil
}

// RestartAsAdmin 用户文件部署不要求也不接受提权。
func RestartAsAdmin() error { return errors.ErrUnsupported }

// WaitForExit 交接参数只属于 Windows 管理员重启协议。
func WaitForExit(uint32) error { return errors.ErrUnsupported }

// OpenConsole 仅 Windows 分支能打开 MMC 与 IIS，其他系统从界面打开明确的受管目录。
func OpenConsole(bool) error { return errors.ErrUnsupported }

// RunService 非 Windows 平台只进入桌面启动参数校验。
func RunService([]string, string) (bool, error) { return false, nil }

// OpenManagement 无界面的机器证书库与服务控制只由 Windows 实现。
func OpenManagement(string, bool) (*agent.Agent, error) { return nil, errors.ErrUnsupported }
