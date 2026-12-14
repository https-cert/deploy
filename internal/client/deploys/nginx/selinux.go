package nginx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/https-cert/deploy/pkg/logger"
)

// selinuxMode 优先读取内核状态。旧系统或非标准挂载点可由 getenforce 补充判断。
func selinuxMode(ctx context.Context) (string, error) {
	if runtime.GOOS != "linux" {
		return "disabled", nil
	}
	for _, path := range []string{"/sys/fs/selinux/enforce", "/selinux/enforce"} {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("读取 SELinux 状态失败: %w", err)
		}
		switch strings.TrimSpace(string(data)) {
		case "1":
			return "enforcing", nil
		case "0":
			return "permissive", nil
		default:
			return "", fmt.Errorf("无法识别 SELinux 状态")
		}
	}
	command, err := exec.LookPath("getenforce")
	if errors.Is(err, exec.ErrNotFound) {
		return "disabled", nil
	}
	if err != nil {
		return "", err
	}
	out, err := exec.CommandContext(ctx, command).Output()
	if err != nil {
		return "", fmt.Errorf("执行 getenforce 失败: %w", err)
	}
	return strings.ToLower(strings.TrimSpace(string(out))), nil
}

// restoreLabels 对新发布或回滚后的域名目录重新应用系统策略，不改变文件的传统权限。
func restoreLabels(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	mode, err := selinuxMode(ctx)
	if err != nil {
		return err
	}
	return relabel(ctx, dir, mode)
}

// relabel 在宽容模式下也尝试修复标签，但工具缺失或失败只产生本地警告。
func relabel(ctx context.Context, dir, mode string) error {
	switch mode {
	case "disabled":
		return nil
	case "enforcing", "permissive":
	default:
		return fmt.Errorf("无法识别 SELinux 模式 %q", mode)
	}
	output, err := exec.CommandContext(ctx, "restorecon", "-R", dir).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		err = fmt.Errorf("恢复 Nginx 证书目录的 SELinux 标签失败: %w %s", err, strings.TrimSpace(string(output)))
		if mode == "enforcing" {
			return err
		}
		logger.WarnLocal("SELinux 宽容模式下未能恢复标签", "error", err)
	}
	return nil
}
