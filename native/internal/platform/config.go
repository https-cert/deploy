package platform

import (
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"uuid"

	"github.com/https-cert/deploy/native/internal/agent"
)

const configFile = "desktop.dat"
const configDirectory = "ANSSL Desktop"

// backup 只复制原始密文。配置已丢失时无需复制，权限异常或非常规文件必须阻止重置。
func (s configStore) backup(dst string) error {
	dir, err := s.openDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Lstat(configFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("配置文件无效，已停止备份")
	}
	f, err := dir.Open(configFile)
	if err != nil {
		return err
	}
	defer f.Close()
	return copyToFile(f, dst)
}

// configStore 把所有读写限制在当前用户的 ANSSL 目录内。测试使用临时目录及模拟的保护函数。
type configStore struct {
	dir     string                             // dir 是当前用户的数据或配置根目录。
	protect func([]byte, bool) ([]byte, error) // protect 只在内存中完成加解密。
}

// openDir 使用目录句柄限定文件操作范围，不跟随指向外部的链接。
func (s configStore) openDir() (*os.Root, error) {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	const dir = configDirectory
	if err := root.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := root.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("ANSSL 用户数据目录无效")
	}
	return root.OpenRoot(dir)
}

// load 只有首次使用才返回空配置，解密或解析失败不能静默覆盖原设备标识。
func (s configStore) load() (agent.Config, error) {
	var cfg agent.Config
	dir, err := s.openDir()
	if err != nil {
		return cfg, errors.New("无法打开 ANSSL 用户数据目录")
	}
	defer dir.Close()
	file, err := dir.Open(configFile)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, errors.New("无法读取本机配置，请检查当前用户的文件权限")
	}
	defer file.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return cfg, errors.New("本机配置大小异常，已保留原文件")
	}
	raw, err := s.protect(data, false)
	if err != nil {
		return cfg, errors.New("无法解密本机配置，请使用原系统账号并检查凭据存储。原文件已保留")
	}
	defer clear(raw)
	if json.Unmarshal(raw, &cfg) != nil || !cfg.ValidIdentity() {
		return agent.Config{}, errors.New("本机配置不完整，已保留原文件")
	}
	return cfg, nil
}

// save 先加密再创建临时文件，写入成功后在同一目录一次性替换旧配置。
func (s configStore) save(cfg agent.Config) error {
	if !cfg.ValidIdentity() {
		return errors.New("本机配置不完整，已保留原文件")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	defer clear(raw)
	data, err := s.protect(raw, true)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > 4<<20 {
		return errors.New("本机配置大小异常")
	}
	dir, err := s.openDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	temp := ".anssl-" + uuid.New().String()
	file, err := dir.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(temp)
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return dir.Rename(temp, configFile)
}
