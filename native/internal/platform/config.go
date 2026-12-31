package platform

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"uuid"

	"github.com/https-cert/deploy/native/internal/agent"
)

const configFile = "desktop.dat"
const configDirectory = "ANSSL Desktop"
const configBackup = "desktop.v0.bak"
const configVersion = 1

var errNewerConfig = errors.New("本机配置来自更新版本，请先升级 ANSSL，原文件已保留")

// configDocument 仅在存储层附加版本，缺少版本号的旧文档延迟到首次写入时迁移。
type configDocument struct {
	agent.Config         // Config 与旧文件使用相同的顶层字段。
	SchemaVersion uint32 // SchemaVersion 大于当前版本时禁止接管和覆盖。
}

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
	dir, err := s.openDir()
	if err != nil {
		return agent.Config{}, errors.New("无法打开 ANSSL 用户数据目录")
	}
	defer dir.Close()
	doc, _, err := s.readConfig(dir)
	return doc.Config, err
}

// readCipher 限制密文大小且拒绝非常规文件，返回 nil 表示尚未创建。
func readCipher(dir *os.Root, name string, limit int) ([]byte, error) {
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("本机数据文件无效，已保留原文件")
	}
	file, err := dir.Open(name)
	if err != nil {
		return nil, errors.New("无法读取本机配置，请检查当前用户的文件权限")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return nil, errors.New("本机配置大小异常，已保留原文件")
	}
	return data, nil
}

// readConfig 先检查格式再返回账号，避免不兼容的配置触发服务重置。
func (s configStore) readConfig(dir *os.Root) (configDocument, []byte, error) {
	var doc configDocument
	data, err := readCipher(dir, configFile, 4<<20)
	if err != nil || data == nil {
		return doc, nil, err
	}
	raw, err := s.protect(data, false)
	if err != nil {
		return doc, nil, errors.New("无法解密本机配置，请使用原系统账号并检查凭据存储。原文件已保留")
	}
	defer clear(raw)
	var header struct {
		SchemaVersion uint32 // SchemaVersion 单独解码以兼容未来字段类型变化。
	}
	if json.Unmarshal(raw, &header) != nil {
		return configDocument{}, nil, errors.New("本机配置无法解析，已保留原文件")
	}
	if header.SchemaVersion > configVersion {
		return configDocument{}, nil, errNewerConfig
	}
	if json.Unmarshal(raw, &doc) != nil || !doc.ValidIdentity() {
		return configDocument{}, nil, errors.New("本机配置不完整，已保留原文件")
	}
	return doc, data, nil
}

// save 先加密再创建临时文件，写入成功后在同一目录一次性替换旧配置。
func (s configStore) save(cfg agent.Config) error {
	if !cfg.ValidIdentity() {
		return errors.New("本机配置不完整，已保留原文件")
	}
	dir, err := s.openDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	// 重新读取磁盘，防止启动后由新版本写入的文件被旧快照覆盖。
	previous, encrypted, err := s.readConfig(dir)
	if err != nil {
		return err
	}
	if encrypted != nil && previous.SchemaVersion == 0 {
		if err = saveBackup(dir, encrypted); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(configDocument{Config: cfg, SchemaVersion: configVersion})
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
	return replaceData(dir, configFile, data)
}

// saveBackup 同一次迁移中断后只接受完全匹配的旧密文，避免覆盖已有备份。
func saveBackup(dir *os.Root, data []byte) error {
	existing, err := readCipher(dir, configBackup, 4<<20)
	if err != nil {
		return err
	}
	if existing != nil {
		if bytes.Equal(existing, data) {
			return nil
		}
		return errors.New("已有不同的旧版备份，请先移存备份再迁移")
	}
	return replaceData(dir, configBackup, data)
}

// replaceData 在同一受限目录落盘后原子替换，写入失败时保留上一个完整版本。
func replaceData(dir *os.Root, name string, data []byte) error {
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
	return dir.Rename(temp, name)
}
