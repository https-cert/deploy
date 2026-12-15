//go:build darwin || linux

// Package filestore 将网站证书保存在当前用户的独立目录中，供 macOS 与 Linux 上的 TLS 服务引用。
package filestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
)

const (
	chainFile = "fullchain.pem"
	keyFile   = "private.key"
	stampFile = ".anssl"
)

// Store 只管理自己创建的版本目录，并通过相对链接切换活动版本。
type Store struct {
	dir string     // dir 是绝对路径，不接受来自 OpenAPI 的路径。
	mu  sync.Mutex // mu 防止界面刷新读到正在提交的文件。
}

// New 创建或复用独立的用户证书目录，拒绝跟随目录链接或继承开放权限。
func New(dir string) (*Store, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("证书目录必须是绝对路径")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, errors.New("无法创建用户证书目录")
	}
	s := &Store{dir: dir}
	root, err := s.open()
	if err != nil {
		return nil, err
	}
	root.Close()
	return s, nil
}

// Directory 为界面提供只读目录位置。除本机显式操作外，不发送给云端。
func (s *Store) Directory() string { return s.dir }

// open 通过目录句柄约束所有文件访问，已打开的目录必须与核对时一致。
func (s *Store) open() (*os.Root, error) {
	info, err := os.Lstat(s.dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("证书目录不可用，请确认目录为当前用户专用（0700）")
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, errors.New("无法打开证书目录")
	}
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		root.Close()
		return nil, errors.New("证书目录已变化")
	}
	return root, nil
}

// validHash 防止把非受管目录、隐藏文件或任意相对路径解析为证书版本。
func validHash(name string) bool {
	if len(name) != 40 || strings.ToUpper(name) != name {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil
}

// versionDir 只允许存在应用规定的普通文件，不跟随用户另行放置的链接。
func versionDir(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("证书版本目录不可用")
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, errors.New("无法读取证书版本")
	}
	current, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		dir.Close()
		return nil, errors.New("证书版本已变化")
	}
	return dir, nil
}

// readVersion 只读取标识、公开链和文件元数据，私钥内容不会进入证书清单。
func readVersion(root *os.Root, name string) (deploy.LocalCertificate, error) {
	var empty deploy.LocalCertificate
	if !validHash(name) {
		return empty, errors.New("证书指纹无效")
	}
	dir, err := versionDir(root, name)
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return empty, errors.New("无法核对证书文件")
	}
	hasKey := false
	for _, e := range entries {
		stat, err := dir.Lstat(e.Name())
		if err != nil || !stat.Mode().IsRegular() || stat.Size() <= 0 || stat.Size() > 8<<20 || stat.Mode().Perm()&0077 != 0 {
			return empty, errors.New("证书文件类型、大小或权限异常")
		}
		switch e.Name() {
		case chainFile, stampFile:
		case keyFile:
			hasKey = true
		default:
			return empty, errors.New("版本目录包含其他文件，请先移出并核对")
		}
	}
	stamp, err := dir.ReadFile(stampFile)
	if err != nil || len(stamp) > 256 {
		return empty, errors.New("证书目录标识不匹配")
	}
	raw, err := dir.ReadFile(chainFile)
	if err != nil {
		return empty, errors.New("未找到证书链")
	}
	if err := verifyMarker(stamp, name, raw, hasKey, nil); err != nil {
		return empty, err
	}
	first, _ := pem.Decode(raw)
	if first == nil || first.Type != "CERTIFICATE" {
		return empty, errors.New("证书链格式错误")
	}
	cert, err := deploy.ParseLocal(deploy.FileStore, first.Bytes, hasKey)
	if err != nil || cert.ID.Hash != name || !cert.Website {
		return empty, errors.New("证书与目录名称不匹配")
	}
	return cert, nil
}

// marker 记录两个文件的摘要，删除时遇到用户替换过的材料应停止操作。
func marker(hash string, chain, key []byte) []byte {
	digest := "-"
	if len(key) != 0 {
		digest = fmt.Sprintf("%x", sha256.Sum256(key))
	}
	return fmt.Appendf(nil, "ANSSL-1 %s %x %s\n", hash, sha256.Sum256(chain), digest)
}

// verifyMarker 常规列表只核对公开文件，实际删除私钥前额外核对私钥内容。
func verifyMarker(stamp []byte, hash string, chain []byte, hasKey bool, key []byte) error {
	if hasKey && key == nil {
		prefix := fmt.Sprintf("ANSSL-1 %s %x ", hash, sha256.Sum256(chain))
		value, found := strings.CutPrefix(string(stamp), prefix)
		digest, err := hex.DecodeString(strings.TrimSuffix(value, "\n"))
		if found && err == nil && len(digest) == sha256.Size {
			return nil
		}
	} else if bytes.Equal(stamp, marker(hash, chain, key)) {
		return nil
	}
	return errors.New("受管证书文件已更改，请先核对目录内容")
}

// activeVersions 从一次枚举中同时构建链接清单与被引用的指纹集合。
func activeVersions(root *os.Root, entries []fs.DirEntry) (map[string]string, map[string]bool, error) {
	links := make(map[string]string)
	active := make(map[string]bool)
	var problem error
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "live-") {
			continue
		}
		target, err := root.Readlink(e.Name())
		if err != nil || !validHash(target) {
			problem = errors.New("活动目录链接异常，请检查证书目录")
			continue
		}
		links[e.Name()] = target
		active[target] = true
	}
	return links, active, problem
}

// Inspect 只枚举本程序维护的证书，不扫描家目录、登录钥匙串或系统信任根。
func (s *Store) Inspect(ctx context.Context) deploy.LocalInventory {
	s.mu.Lock()
	defer s.mu.Unlock()
	var inv deploy.LocalInventory
	root, err := s.open()
	if err != nil {
		inv.Problem = err.Error()
		return inv
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		inv.Problem = "无法枚举证书目录"
		return inv
	}
	links, active, err := activeVersions(root, entries)
	inv.Links = links
	if err != nil {
		inv.Problem = err.Error()
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			inv.Problem = "已取消读取证书目录"
			break
		}
		if !validHash(e.Name()) {
			continue
		}
		cert, err := readVersion(root, e.Name())
		if err != nil {
			inv.Problem = err.Error()
			continue
		}
		cert.Active = active[e.Name()]
		if cert.HasKey {
			delete(active, e.Name())
		}
		inv.Items = append(inv.Items, cert)
	}
	if len(active) > 0 && inv.Problem == "" {
		inv.Problem = "部署链接缺少对应的证书或私钥，请核对证书目录"
	}
	return inv
}

// writeNew 只创建新文件，数据落盘后才允许发布整个版本。
func writeNew(dir *os.Root, name string, data []byte) error {
	f, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// writeBundle 写入标准 PEM 全链及可选的匹配私钥，根证书不进入服务链。
func writeBundle(dir *os.Root, b *deploy.Bundle) error {
	var chain bytes.Buffer
	for _, cert := range append([]*x509.Certificate{b.Leaf}, b.Chain...) {
		if cert == nil || len(cert.Raw) == 0 {
			return errors.New("证书链不完整")
		}
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return err
		}
	}
	if err := writeNew(dir, chainFile, chain.Bytes()); err != nil {
		return err
	}
	var encoded []byte
	if b.Key != nil {
		der, err := x509.MarshalPKCS8PrivateKey(b.Key)
		if err != nil {
			return errors.New("无法保存此类型的私钥")
		}
		defer clear(der)
		encoded = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(encoded)
		if err = writeNew(dir, keyFile, encoded); err != nil {
			return err
		}
	}
	return writeNew(dir, stampFile, marker(b.Hash, chain.Bytes(), encoded))
}

// Add 只在提交时才把临时内容移入可见目录。补私钥时保留原公开副本直到整个版本写入成功。
func (s *Store) Add(ctx context.Context, b *deploy.Bundle, upgrade bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(ctx, b, upgrade)
}

// add 持锁期间只允许同一网站证书的精确副本，不能覆盖已有私钥。
func (s *Store) add(ctx context.Context, b *deploy.Bundle, upgrade bool) error {
	if b == nil || b.Leaf == nil || !validHash(b.Hash) {
		return errors.New("网站证书无效")
	}
	parsed, err := deploy.ParseLocal(deploy.FileStore, b.Leaf.Raw, b.Key != nil)
	if err != nil || !parsed.Website || parsed.ID.Hash != b.Hash {
		return errors.New("网站证书指纹不匹配")
	}
	if b.Key != nil {
		if err = deploy.CheckPair(b.Leaf, b.Key); err != nil {
			return err
		}
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := ".stage-" + uuid.New().String()
	if err = root.Mkdir(tmp, 0700); err != nil {
		return errors.New("无法创建证书临时目录")
	}
	defer root.RemoveAll(tmp)
	staged, err := versionDir(root, tmp)
	if err != nil {
		return err
	}
	err = writeBundle(staged, b)
	staged.Close()
	if err != nil {
		return errors.New("无法写入证书文件，请检查空间和目录权限")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if !upgrade {
		if _, err = root.Lstat(b.Hash); !errors.Is(err, fs.ErrNotExist) {
			return errors.New("该证书版本已存在，请刷新后核对")
		}
		if err = root.Rename(tmp, b.Hash); err != nil {
			return errors.New("无法保存证书目录")
		}
		return nil
	}
	current, err := readVersion(root, b.Hash)
	if err != nil || current.HasKey || b.Key == nil || !bytes.Equal(current.DER, b.Leaf.Raw) {
		return errors.New("原公开证书已变化，无法补充私钥")
	}
	backup := ".previous-" + uuid.New().String()
	if err = root.Rename(b.Hash, backup); err != nil {
		return errors.New("无法保留原公开证书")
	}
	if err = root.Rename(tmp, b.Hash); err != nil {
		if root.Rename(backup, b.Hash) != nil {
			return errors.New("恢复失败，请在证书目录检查 .previous- 备份")
		}
		return errors.New("无法补充私钥，原公开证书已恢复")
	}
	return cleanVersion(root, backup, false)
}

// cleanVersion 只移除已经核对过的固定文件，额外内容即便在操作中出现也不会被递归删除。
func cleanVersion(root *os.Root, name string, withKey bool) error {
	dir, err := versionDir(root, name)
	if err != nil {
		return err
	}
	defer dir.Close()
	files := []string{chainFile, stampFile}
	if withKey {
		files = append(files, keyFile)
	}
	for _, file := range files {
		if err := dir.Remove(file); err != nil {
			return errors.New("未能清理全部受管文件，请核对证书目录")
		}
	}
	if err = root.Remove(name); err != nil {
		return errors.New("目录中仍有其他内容，请核对证书目录")
	}
	return nil
}

// Remove 确认当前没有活动部署链接，再次比较完整 DER 和私钥状态。
func (s *Store) Remove(ctx context.Context, c deploy.LocalCertificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	current, err := readVersion(root, c.ID.Hash)
	if err != nil || !current.ID.Equal(c.ID) || current.HasKey != c.HasKey || !bytes.Equal(current.DER, c.DER) {
		return errors.New("证书信息有变化，请刷新再试")
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return errors.New("无法核对活动目录")
	}
	_, active, err := activeVersions(root, entries)
	if err != nil || active[c.ID.Hash] {
		return errors.New("此证书仍有部署目录引用，无法删除")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if c.HasKey {
		dir, err := versionDir(root, c.ID.Hash)
		if err != nil {
			return err
		}
		defer dir.Close()
		stamp, err1 := dir.ReadFile(stampFile)
		chain, err2 := dir.ReadFile(chainFile)
		key, err3 := dir.ReadFile(keyFile)
		defer clear(key)
		if errors.Join(err1, err2, err3) != nil || verifyMarker(stamp, c.ID.Hash, chain, true, key) != nil {
			return errors.New("本机证书或私钥已更改，已取消删除")
		}
	}
	return cleanVersion(root, c.ID.Hash, c.HasKey)
}

// Live 返回受管链接当前引用的版本，拒绝接管任何普通文件或目录。
func (s *Store) Live(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return "", err
	}
	defer root.Close()
	hash, err := currentHash(root, deploy.LiveName(key))
	if err != nil || hash == "" {
		return hash, err
	}
	if cert, err := readVersion(root, hash); err != nil || !cert.HasKey {
		return "", errors.New("部署链接指向的证书或私钥无效")
	}
	return hash, nil
}

// currentHash 将未部署状态与链接冲突区分开，绝不跟随目标外部路径。
func currentHash(root *os.Root, name string) (string, error) {
	dest, err := root.Readlink(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil || !validHash(dest) {
		return "", errors.New("部署路径已被占用或修改")
	}
	return dest, nil
}

// Publish 以同目录重命名原子切换证书链和私钥。旧版本留在清单中以便核对和清理。
func (s *Store) Publish(ctx context.Context, key, previous string, b *deploy.Bundle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	if key == "" || b == nil || b.Leaf == nil || b.Key == nil || !validHash(b.Hash) {
		return errors.New("需要完整的网站证书和私钥")
	}
	name := deploy.LiveName(key)
	before, err := currentHash(root, name)
	if err != nil || before != previous {
		return errors.New("部署路径已变化，请刷新后确认")
	}
	if _, err = root.Lstat(b.Hash); errors.Is(err, fs.ErrNotExist) {
		if err = s.add(ctx, b, false); err != nil {
			return err
		}
	} else {
		cert, err := readVersion(root, b.Hash)
		if err != nil || !bytes.Equal(cert.DER, b.Leaf.Raw) {
			return errors.New("已有副本与待部署证书不匹配")
		}
		if !cert.HasKey {
			if err = s.add(ctx, b, true); err != nil {
				return err
			}
		}
	}
	if err = verifyPair(root, b); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	target, err := currentHash(root, name)
	if err != nil || target != before {
		return errors.New("部署路径已变化，请重新确认")
	}
	if target == b.Hash {
		return nil
	}
	tmp := ".target-" + uuid.New().String()
	if err = root.Symlink(b.Hash, tmp); err != nil {
		return errors.New("文件系统不支持部署链接")
	}
	defer root.Remove(tmp)
	if err = root.Rename(tmp, name); err != nil {
		return errors.New("切换部署目录失败，原版本仍保留")
	}
	return nil
}

// verifyPair 在发布已有副本前核对链及私钥是否仍对应刚校验的内容，不能传播被替换的文件。
func verifyPair(root *os.Root, b *deploy.Bundle) error {
	dir, err := versionDir(root, b.Hash)
	if err != nil {
		return err
	}
	defer dir.Close()
	pub, err := dir.ReadFile(chainFile)
	if err != nil {
		return errors.New("无法核对已保存的证书链")
	}
	for _, cert := range append([]*x509.Certificate{b.Leaf}, b.Chain...) {
		block, rest := pem.Decode(pub)
		if cert == nil || block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, cert.Raw) {
			return errors.New("已保存的证书链与当前版本不一致")
		}
		pub = rest
	}
	if len(bytes.TrimSpace(pub)) != 0 {
		return errors.New("已保存的证书链包含额外的内容")
	}
	raw, err := dir.ReadFile(keyFile)
	if err != nil {
		return errors.New("无法核对已保存的私钥")
	}
	defer clear(raw)
	pair, rest := pem.Decode(raw)
	if pair == nil {
		return errors.New("已保存的私钥无法解析")
	}
	defer clear(pair.Bytes)
	expected, err := x509.MarshalPKCS8PrivateKey(b.Key)
	if err != nil {
		return errors.New("私钥格式无效")
	}
	defer clear(expected)
	if len(bytes.TrimSpace(rest)) != 0 || pair.Type != "PRIVATE KEY" || !bytes.Equal(pair.Bytes, expected) {
		return errors.New("私钥文件有变化，请先核对本机证书")
	}
	return nil
}

// Unpublish 只解除经确认的一个受管链接，绝不移除已安装版本。
func (s *Store) Unpublish(ctx context.Context, key, previous string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.open()
	if err != nil {
		return err
	}
	defer root.Close()
	name := deploy.LiveName(key)
	current, err := currentHash(root, name)
	if err != nil || current == "" || current != previous {
		return errors.New("活动证书已经变化，请刷新后核对")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = root.Remove(name); err != nil {
		return errors.New("无法移除部署链接")
	}
	return nil
}

// List 文件目录没有 IIS 绑定，不访问系统服务。
func (*Store) List(context.Context) ([]deploy.Binding, error) { return nil, nil }

// Import 不接受来自 Windows 通道的存储部署，文件发布必须逐证书授权。
func (*Store) Import(context.Context, string, *deploy.Bundle) error { return errors.ErrUnsupported }

// Switch 文件目标不能执行 IIS 切换。
func (*Store) Switch(context.Context, deploy.Binding, string) error { return errors.ErrUnsupported }

// Verify 文件部署无本机 IIS 端口，验证由 Publish 在目录切换前完成。
func (*Store) Verify(context.Context, deploy.Binding, []byte) error { return errors.ErrUnsupported }
