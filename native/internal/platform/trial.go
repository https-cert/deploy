package platform

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// 每次试绑前及执行器重启后检查同一受限目录中上次中断的写入意图。
const trialFile = "http-trial.json"

// trialEntry 只能描述回环地址的动态端口，不接受站点、正式地址或外部配置内容。
type trialEntry struct {
	Port        int             // Port 来自本机占用的临时 TCP 端口。
	Owner       string          // Owner 是为这一次试绑生成的随机 HTTP.sys AppId。
	Certificate deploy.Identity // Certificate 必须和注册中读回的存储及指纹同时匹配。
}

// trialRegistry 隔离系统调用，便于用内存模拟断电、取消和外部接管。
type trialRegistry interface {
	// lookup 仅精确查询 127.0.0.1 的指定端口，空条目表示没有注册。
	lookup(int) (trialEntry, error)
	// create 只能新增，已有注册时失败。
	create(trialEntry) error
	// remove 删除前再次核对归属。
	remove(trialEntry) error
}

// owns 同时比较端点、AppId 和证书，防止因复用相同端口误删其他服务的注册。
func (e trialEntry) owns(current trialEntry) bool {
	return e.Port == current.Port && e.Owner != "" && strings.EqualFold(e.Owner, current.Owner) && e.Certificate.Equal(current.Certificate)
}

// recoverTrial 读取预写记录并检查注册归属。结果不确定时保留证据，下次接管继续处理。
func recoverTrial(dir *os.Root, registry trialRegistry) error {
	raw, err := readCipher(dir, trialFile, 2048)
	if err != nil || raw == nil {
		return err
	}
	var saved trialEntry
	if json.Unmarshal(raw, &saved, json.RejectUnknownMembers(true)) != nil || validateTrial(saved.Port, saved.Certificate) != nil {
		return errors.New("试绑记录损坏，已停止操作")
	}
	if _, err := uuid.Parse(saved.Owner); err != nil {
		return errors.New("试绑归属标识无效")
	}
	current, err := registry.lookup(saved.Port)
	if err != nil {
		return err
	}
	if current.Port != 0 {
		if !saved.owns(current) {
			return errors.New("试绑位置已由其他注册占用，需人工核对")
		}
		if err = registry.remove(saved); err != nil {
			return err
		}
		if after, err := registry.lookup(saved.Port); err != nil || after.Port != 0 {
			return errors.New("无法确认试绑注册已清理")
		}
	}
	return dir.Remove(trialFile)
}

// validateTrial 限制意图与恢复使用同一套参数，防止写入随后无法清理的注册。
func validateTrial(port int, cert deploy.Identity) error {
	if port < 1024 || port > 65535 || cert.Store != "My" && cert.Store != "WebHosting" {
		return errors.New("试绑端口或证书库无效")
	}
	if hash, err := hex.DecodeString(cert.Hash); err != nil || len(hash) != 20 {
		return errors.New("试绑证书指纹无效")
	}
	return nil
}

// runTrial 在写入前落盘，失败、取消或成功时都通过独立的回读清理本次注册。
func runTrial(ctx context.Context, dir *os.Root, registry trialRegistry, port int, cert deploy.Identity) (err error) {
	if err = validateTrial(port, cert); err != nil {
		return err
	}
	if err = recoverTrial(dir, registry); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	current, err := registry.lookup(port)
	if err != nil {
		return err
	}
	if current.Port != 0 {
		return errors.New("试绑端口已被占用")
	}
	intent := trialEntry{Port: port, Owner: uuid.New().String(), Certificate: cert}
	raw, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	if err = replaceData(dir, trialFile, raw); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, recoverTrial(dir, registry)) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = registry.create(intent); err != nil {
		return err
	}
	current, err = registry.lookup(port)
	if err != nil || !intent.owns(current) {
		return errors.New("试绑注册回读不一致")
	}
	return ctx.Err()
}
