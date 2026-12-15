package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fileMachine 隔离 Windows 证书库和用户文件部署，后者只按证书 ID 生成固定目录名。
type fileMachine interface {
	storeMachine // storeMachine 复用受管证书的预览、新增、移除和清单。
	// Directory 返回本机证书的用户目录。
	Directory() string
	// Live 读取当前活动链接实际指向的指纹。
	Live(string) (string, error)
	// Publish 校验原指纹并切换活动版本。
	Publish(context.Context, string, string, *deploy.Bundle) error
	// Unpublish 只移除固定的部署链接。
	Unpublish(context.Context, string, string) error
}

// fileCloud 用于按需检查续签更新。测试使用临时材料，从不向外部服务发送数据。
type fileCloud interface {
	convert.CloudReader // CloudReader 在下载之前读取最新证书元数据。
	// Certificates 一轮检查只获取一次可用证书列表。
	Certificates(context.Context) ([]openapi.Certificate, error)
}

// fileSource 在一次检查中复用同一云端账号。生产环境仅使用系统信任根，测试隔离临时 CA。
type fileSource struct {
	fileCloud                // fileCloud 提供证书列表、详情与材料。
	roots     *x509.CertPool // roots 为 nil 时交给系统校验信任链。
}

// FileRule 只在 macOS 或 Linux 当前用户下生效，未经明确选择的证书不轮询、不发布。
type FileRule struct {
	Key       string // Key 是用户同意跟踪的证书 ID。
	Domain    string // Domain 固定本次授权的网站主域名。
	Start     string // Start 是已发布证书的生效时间。
	End       string // End 是已发布证书的过期时间。
	Algorithm string // Algorithm 是已发布版本的公钥算法。
	Hash      string // Hash 是上次发布的叶证书指纹，防止覆盖用户的手动切换。
	Revision  string // Revision 使过期确认和已取消任务不能覆盖新选择。
	Auto      bool   // Auto 关闭后不会发起自动下载。
	Problem   string // Problem 记录最近一次受控错误，不含 PEM、路径和账号凭据。
}

// rule 仅供现有证书筛选和展示使用。文件规则不会进入远端的绑定接口。
func (j FileRule) rule(id string) openapi.Rule {
	return openapi.Rule{ClientID: id, CertKey: j.Key, Revision: j.Revision, Auto: j.Auto, Targets: []openapi.Target{{Kind: "files", Enabled: true}}}
}

// fileRuleIndex 同一客户端只保留每张证书的一条本地续签规则。
func fileRuleIndex(jobs []FileRule, key string) int {
	return slices.IndexFunc(jobs, func(f FileRule) bool { return f.Key == key })
}

// matchingRule 校验账号和规则版本。在网络请求结束后再检查一次，旧任务不能越过暂停操作。
func matchingRule(c Config, r Request) (int, error) {
	if c.ID == "" || c.Key == "" || c.ID != r.Rule.ClientID || !openapi.ValidKey(r.Rule.CertKey) {
		return -1, errors.New("请选择当前账号的云端证书")
	}
	i := fileRuleIndex(c.FileRules, r.Rule.CertKey)
	if i < 0 && r.Rule.Revision != "" || i >= 0 && c.FileRules[i].Revision != r.Rule.Revision {
		return -1, errors.New("本机规则已变化，请刷新后重试")
	}
	return i, nil
}

// editFiles 只接受用户明确选择的证书与本机规则。移除链接、暂停或取消均不依赖网络。
func (a *Agent) editFiles(ctx context.Context, c Config, r Request, api fileSource) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := matchingRule(c, r); err != nil {
		return err
	}
	if r.Action == "publish" || r.Action == "subscribe" || r.Action == "renew" {
		if r.Certificate.Key != r.Rule.CertKey || r.Certificate.Domain == "" || api.fileCloud == nil {
			return errors.New("所选证书发生变化，请重新核对")
		}
		// 列表请求期间可能已切换账号、暂停规则或撤销授权，先核对再下载。
		current, _ := a.snapshot()
		i, err := matchingRule(current, r)
		if err != nil || current.Key != c.Key || r.Action == "renew" && (i < 0 || !current.FileRules[i].Auto) {
			return errors.New("账号或本机规则已变化，请刷新后重试")
		}
		b, err := convert.Prepare(ctx, convert.Job{Mode: convert.CloudPFX, Cloud: r.Certificate}, api, api.roots)
		if err != nil {
			return err
		}
		return a.publishFiles(ctx, c, r, b)
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	now, _ := a.snapshot()
	if c.Key != now.Key {
		return errors.New("账号已变化，请刷新")
	}
	i, err := matchingRule(now, r)
	if err != nil {
		return err
	}
	files, ok := a.Machine.(fileMachine)
	if !ok {
		return errors.ErrUnsupported
	}
	key := r.Rule.CertKey
	if r.Action == "unpublish" {
		if i >= 0 {
			return errors.New("请先解除本机自动部署规则")
		}
		if err = files.Unpublish(ctx, key, r.Hash); err != nil {
			return err
		}
		return a.commit(now, "移除部署链接 · "+key)
	}
	if i < 0 {
		return errors.New("未找到本机规则")
	}
	job := &now.FileRules[i]
	switch r.Action {
	case "pauseFile", "resumeFile":
		enable := r.Action == "resumeFile"
		if enable {
			active, err := files.Live(key)
			if err != nil || active == "" || active != job.Hash {
				return errors.New("部署链接已变化，请先核对并重新部署")
			}
		}
		job.Auto = enable
		job.Problem = ""
		job.Revision = uuid.New().String()
		action := "已暂停本机自动部署"
		if enable {
			action = "已恢复本机自动部署"
		}
		return a.commit(now, action+" · "+key)
	case "forgetFile":
		now.FileRules = slices.Delete(now.FileRules, i, i+1)
		return a.commit(now, "已解除本机自动部署 · "+key)
	default:
		return errors.New("无效的本机规则操作")
	}
}

// publishFiles 下载和证书链验证在锁外执行，提交时检查用户看到的目标、规则版本和当前账号。
func (a *Agent) publishFiles(ctx context.Context, c Config, r Request, b *deploy.Bundle) error {
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	now, _ := a.snapshot()
	files, ok := a.Machine.(fileMachine)
	if !ok || now.Key != c.Key {
		return errors.New("账号或本机目标已变化")
	}
	i, err := matchingRule(now, r)
	if err != nil {
		return err
	}
	cert := r.Certificate
	if cert.Key != r.Rule.CertKey || b == nil || b.Leaf == nil || b.Key == nil {
		return errors.New("部署材料不完整")
	}
	if r.Action == "renew" {
		if i < 0 || !now.FileRules[i].Auto || r.Hash != now.FileRules[i].Hash || !strings.EqualFold(now.FileRules[i].Domain, cert.Domain) {
			return errors.New("规则已暂停或部署位置变化，请重新核对")
		}
	}
	if err = files.Publish(ctx, cert.Key, r.Hash, b); err != nil {
		return err
	}
	if i >= 0 || r.Action == "subscribe" {
		job := FileRule{Key: cert.Key, Domain: cert.Domain, Algorithm: cert.Algorithm, Start: cert.NotBefore, End: cert.NotAfter, Hash: b.Hash, Auto: true, Revision: uuid.New().String()}
		if i < 0 {
			now.FileRules = append(now.FileRules, job)
		} else {
			job.Auto = now.FileRules[i].Auto || r.Action == "subscribe"
			now.FileRules[i] = job
		}
	}
	now.remember(deploy.Identity{Store: deploy.FileStore, Hash: b.Hash}, cert.Key, time.Now())
	label := "证书目录"
	if r.Action == "renew" {
		label = "自动更新证书目录"
	}
	if err = a.commit(now, "本机 · "+cert.Key+" · "+label+" · 部署成功"); err != nil {
		return errors.New("文件已部署，规则或安装记录保存失败，请先核对目录")
	}
	return nil
}

// runFileChecks 仅已启用文件规则时才访问 OpenAPI，不冒充 Windows 客户端或创建后台服务。
func (a *Agent) runFileChecks(ctx context.Context) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	for ctx.Err() == nil {
		cfg, _ := a.snapshot()
		if cfg.Key != "" && slices.ContainsFunc(cfg.FileRules, func(j FileRule) bool { return j.Auto }) {
			a.checkFiles(ctx, cfg, fileSource{fileCloud: openapi.New(cfg.Key)})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// checkFiles 自动检查依赖当前进程；一轮只取一次证书列表，版本未变化时不下载私钥。
func (a *Agent) checkFiles(ctx context.Context, c Config, api fileSource) {
	list, err := api.Certificates(ctx)
	if ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	if a.config.Key != c.Key || !slices.ContainsFunc(a.config.FileRules, func(j FileRule) bool { return j.Auto }) {
		a.mu.Unlock()
		return
	}
	a.fileCheck = time.Now()
	a.fileProblem = ""
	if err != nil {
		a.fileProblem = "自动检查失败，保留已部署版本。" + err.Error()
	}
	a.mu.Unlock()
	if err != nil {
		return
	}
	lookup := map[string]openapi.Certificate{}
	for _, cert := range list {
		lookup[cert.Key] = cert
	}
	for _, job := range c.FileRules {
		if !job.Auto || ctx.Err() != nil {
			continue
		}
		cert := lookup[job.Key]
		problem := ""
		active, err := a.Machine.(fileMachine).Live(job.Key)
		switch {
		case err != nil || active != job.Hash:
			problem = "活动目录已变化，请手动核对后部署"
		case cert.Key == "" || cert.Status != "normal" || !strings.EqualFold(cert.Domain, job.Domain):
			problem = "证书不可用或主域名已变化"
		case job.End == cert.NotAfter && job.Start == cert.NotBefore && job.Algorithm == cert.Algorithm:
			// 没有变更，若上次遇到错误则恢复正常标识。
		default:
			old, e1 := time.Parse(time.RFC3339, job.End)
			latest, e2 := time.Parse(time.RFC3339, cert.NotAfter)
			if e1 != nil || e2 != nil || !latest.After(old) {
				problem = "到期时间未延长，请手动核对证书版本"
			} else {
				req := Request{Action: "renew", Rule: job.rule(c.ID), Hash: job.Hash, Certificate: cert}
				if err = a.editFiles(ctx, c, req, api); err == nil {
					continue
				}
				problem = err.Error()
			}
		}
		if ctx.Err() == nil && job.Problem != problem {
			a.recordFileProblem(c, job, problem)
		}
	}
}

// recordFileProblem 只记录新出现的故障，切换账号或变更规则时丢弃已过期的检查结果。
func (a *Agent) recordFileProblem(c Config, job FileRule, problem string) {
	a.write.Lock()
	defer a.write.Unlock()
	current, _ := a.snapshot()
	i := fileRuleIndex(current.FileRules, job.Key)
	if current.Key != c.Key || i < 0 || current.FileRules[i].Revision != job.Revision {
		return
	}
	current.FileRules[i].Problem = problem
	event := "本机自动部署已恢复 · " + job.Key
	if problem != "" {
		event = fmt.Sprintf("本机 · %s · 证书目录 · %s", job.Key, problem)
	}
	if err := a.commit(current, event); err != nil {
		a.mu.Lock()
		a.fileProblem = err.Error()
		a.mu.Unlock()
	}
}
