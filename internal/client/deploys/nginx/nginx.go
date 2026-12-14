package nginx

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/https-cert/deploy/internal/client/deploys/shared"
	"github.com/https-cert/deploy/internal/config"
	"github.com/https-cert/deploy/pkg/logger"
)

// Outcome 是可直接用于 Deployment v2 消息的固定文案，不含本地路径、配置或命令输出。
type Outcome string

const (
	Saved        Outcome = "Certificate files saved. Automatic Nginx reload is disabled."
	Unavailable  Outcome = "Certificate files saved. Nginx was not found. Activation is pending."
	Stopped      Outcome = "Certificate files saved. No running Nginx master was found. Activation is pending."
	Unknown      Outcome = "Certificate files saved. The Nginx instance could not be confirmed. Reload skipped."
	Unreferenced Outcome = "Certificate files saved. No matching certificate reference was found in the Nginx configuration. Reload skipped."
	Requested    Outcome = "Certificate files saved. Nginx reload requested. Configuration and certificate activation remain unverified."
	Reloaded     Outcome = "Certificate files saved. New Nginx workers are running. TLS certificate activation remains unverified."
	Verified     Outcome = "Nginx certificate verified by a TLS handshake and matching SHA-256 fingerprint."
)

// 同一客户端的 Nginx 发布共享一个实例，配置测试到回滚完成期间不能交叉切换其它域名目录。
var publishSlot = make(chan struct{}, 1)

// applied 保存本进程最后一次确认的配置和证书版本，避免仅凭磁盘文件相同跳过首次实际重载。
type applied struct {
	master    processes // master 是上一次确认完成切换的进程快照。
	configSum [32]byte  // configSum 是展开配置的摘要，不保留配置原文。
	certSum   [32]byte  // certSum 包括证书链和密钥文件的摘要。
}

// known 仅在持有 publishSlot 时读写。实例重启、用户改配置或外部重载都会使记录失效。
var known = make(map[string]applied)

// Deploy 部署证书到 Nginx 目录并生成配置文件。
func Deploy(sourceDir, nginxPath, folderName, safeDomain string) error {
	return DeployWithContext(context.Background(), sourceDir, nginxPath, folderName, safeDomain)
}

// DeployWithContext 仅保存文件，保留其他调用方已有的行为。
func DeployWithContext(ctx context.Context, sourceDir, nginxPath, folderName, safeDomain string) error {
	_, err := Publish(ctx, sourceDir, nginxPath, folderName, safeDomain, config.NginxConfig{DeployOnly: true})
	return err
}

// DeployAndReloadWithContext 兼容使用默认 Nginx 实例的调用方。
func DeployAndReloadWithContext(ctx context.Context, sourceDir, nginxPath, folderName, safeDomain string) error {
	_, err := Publish(ctx, sourceDir, nginxPath, folderName, safeDomain, config.NginxConfig{})
	return err
}

// deployment 保存本次事务的运行态证据，失败后仅对原来的 Master 执行必要的恢复。
type deployment struct {
	dir           string        // dir 是本次发布的域名目录。
	instance      *instance     // instance 是当前本机 Nginx 实例。
	before        processes     // before 是发送重载请求前的进程快照。
	sent          bool          // sent 标记已经发送过信号，回滚时需核实运行状态。
	probe         *probe        // probe 是可选的本机 TLS 验证器。
	wait          time.Duration // wait 限制每次等待 Worker 的时间。
	verifyTimeout time.Duration // verifyTimeout 限制证书握手重试时间。
}

// Publish 将配置、标签、Master 重载和可选的 TLS 验证放在同一目录事务中。
func Publish(ctx context.Context, sourceDir, nginxPath, folderName, domain string, cfg config.NginxConfig) (Outcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := shared.ValidateCertificateFiles(sourceDir, domain); err != nil {
		return "", err
	}
	if err := shared.ValidateSafeDomainName(folderName); err != nil {
		return "", err
	}
	dir, err := shared.SafeJoinUnderBase(nginxPath, folderName)
	if err != nil {
		return "", err
	}
	select {
	case publishSlot <- struct{}{}:
		defer func() { <-publishSlot }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	content, err := snippetContent(dir, domain, certificatePath(sourceDir), cfg.MinimalConfig)
	if err != nil {
		return "", fmt.Errorf("准备 Nginx SSL 片段失败: %w", err)
	}
	leaf, err := shared.ParseLeafCertificate(filepath.Join(sourceDir, "cert.pem"))
	if err != nil {
		return "", err
	}
	d := &deployment{dir: dir, wait: 5 * time.Second, verifyTimeout: 5 * time.Second, probe: newProbe(cfg, domain, leaf)}
	var outcome Outcome
	validate := func() error {
		file := filepath.Join(dir, domain+".ssl.conf")
		if err := os.WriteFile(file, content, 0644); err != nil {
			return fmt.Errorf("写入 Nginx SSL 片段失败: %w", err)
		}
		if err := restoreLabels(ctx, dir); err != nil {
			return err
		}
		logger.InfoLocal("Nginx 证书文件已写入，可在 server 块中 include 此片段", "file", file)
		if cfg.DeployOnly {
			outcome = Saved
			return nil
		}
		instance, err := discover(ctx, cfg)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
				outcome = Unavailable
			} else {
				outcome = Unknown
			}
			logger.WarnLocal("无法定位 Nginx，已跳过重载", "error", err)
			return ctx.Err()
		}
		d.instance = instance
		outcome, err = d.activate(ctx, leaf)
		return err
	}
	err = shared.PublishDirectoryWithHooks(ctx, sourceDir, dir, shared.PublishHooks{
		Validate:   validate,
		Recover:    d.recover,
		KeepBackup: func() bool { return outcome == Requested },
	})
	if err != nil {
		delete(known, dir)
		return "", err
	}
	if outcome != Reloaded && outcome != Verified {
		delete(known, dir)
	}
	return outcome, nil
}

// materialSum 纳入完整证书链和密钥变动，防止叶证书相同但中间证书更新时跳过重载。
func materialSum(dir string) ([32]byte, error) {
	var content []byte
	for _, name := range []string{"cert.pem", "fullchain.pem", "privateKey.key"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if name == "fullchain.pem" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return [32]byte{}, err
		}
		sum := sha256.Sum256(data)
		content = append(content, sum[:]...)
	}
	return sha256.Sum256(content), nil
}

// activate 将文件落盘、发送请求、Worker 接管和指纹验证区分为不同结果。
func (d *deployment) activate(ctx context.Context, leaf *x509.Certificate) (Outcome, error) {
	i := d.instance
	before, err := i.current(ctx)
	if errors.Is(err, errStopped) {
		return Stopped, nil
	}
	if err != nil {
		logger.WarnLocal("无法确认 Nginx Master，已跳过重载", "error", err)
		return Unknown, ctx.Err()
	}
	d.before = before
	configSum, referenced, err := i.check(ctx, d.dir)
	if err != nil {
		return "", err
	}
	if !referenced {
		return Unreferenced, nil
	}
	certSum, err := materialSum(d.dir)
	if err != nil {
		return "", err
	}
	last := known[d.dir]
	unchanged := last.configSum == configSum && last.certSum == certSum && before.sameMaster(last.master) && slices.Equal(before.workers, last.master.workers)
	state := before
	if !unchanged {
		if err := i.signal(ctx, before); err != nil {
			// 命令被取消时，Master 可能已经收到信号，按需要恢复的情况处理。
			d.sent = errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
			return "", err
		}
		d.sent = true
		// 信号已发出时，仍需观察本次切换的结果，避免取消导致旧目录与新 Worker 并存。
		state, err = i.waitWorkers(context.WithoutCancel(ctx), before, d.wait)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", err
		}
	} else {
		logger.Info("Nginx 配置、证书及 Worker 未变化，跳过重复重载")
	}
	if len(state.workers) > 0 {
		known[d.dir] = applied{master: state, configSum: configSum, certSum: certSum}
	}
	if d.probe != nil {
		if err := d.probe.verify(ctx, leaf, d.verifyTimeout); err != nil {
			return "", err
		}
		return Verified, nil
	}
	if len(state.workers) == 0 {
		return Requested, nil
	}
	return Reloaded, nil
}

// recover 即使原请求已取消，也为旧目录恢复标签。仅当运行态可能切换时尝试补偿重载，绝不重启。
func (d *deployment) recover(hasOld bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if hasOld {
		if err := restoreLabels(ctx, d.dir); err != nil {
			return err
		}
	}
	if !d.sent {
		return nil
	}
	i := d.instance
	current, err := i.current(ctx)
	if err != nil {
		return err
	}
	if !current.sameMaster(d.before) {
		return fmt.Errorf("原 Nginx Master 已变化，未对其他实例执行恢复操作")
	}
	if len(current.workers) == 0 || !slices.Equal(current.workers, d.before.workers) {
		if !hasOld {
			return fmt.Errorf("首次部署没有可恢复的旧证书，运行中的配置需人工确认")
		}
		if _, referenced, err := i.check(ctx, d.dir); err != nil {
			return err
		} else if !referenced {
			return fmt.Errorf("旧证书未被引用，无法确认运行态恢复")
		}
		if err := i.signal(ctx, current); err != nil {
			return err
		}
		state, err := i.waitWorkers(ctx, current, d.wait)
		if err != nil {
			return err
		}
		if len(state.workers) == 0 && d.probe == nil {
			return fmt.Errorf("已请求重载旧配置，无法确认 Worker 切换")
		}
	}
	if hasOld && d.probe != nil {
		leaf, err := shared.ParseLeafCertificate(filepath.Join(d.dir, "cert.pem"))
		if err != nil {
			return err
		}
		if err := d.probe.verify(ctx, leaf, d.verifyTimeout); err != nil {
			return fmt.Errorf("旧证书验证失败: %w", err)
		}
		logger.Info("已验证 Nginx 恢复提供旧证书")
	}
	return nil
}

// Description 为客户端日志提供与 v2 消息一致的中文状态。
func (o Outcome) Description() string {
	switch o {
	case Saved:
		return "Nginx 证书文件已保存，已关闭自动重载"
	case Unavailable:
		return "证书文件已保存，未找到 Nginx 命令，等待生效"
	case Stopped:
		return "证书文件已保存，未找到运行中的 Nginx Master，等待启动"
	case Unreferenced:
		return "证书文件已保存，未找到证书引用，请检查站点配置中的 include，已跳过重载"
	case Requested:
		return "证书文件已保存，已发送 Nginx 重载请求，配置和证书生效状态待确认"
	case Reloaded:
		return "Nginx 新一代 Worker 已运行，尚未通过 TLS 验证证书生效"
	case Verified:
		return "Nginx 证书已通过 TLS 握手和 SHA-256 指纹验证"
	default:
		return "证书文件已保存，无法确认 Nginx 实例，已跳过重载"
	}
}
