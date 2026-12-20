package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"uuid"
)

// copyProgram 只在服务专用目录创建新文件，完整写入并刷盘后才能作为启动映像。
func copyProgram(src, dst string) error {
	from, err := os.Open(src)
	if err != nil {
		return err
	}
	defer from.Close()
	return copyToFile(from, dst)
}

// copyToFile 仅创建不存在的目标；写入失败时原件和既有备份均保持不变。
func copyToFile(from io.Reader, dst string) error {
	to, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return err
	}
	if _, err = io.Copy(to, from); err == nil {
		err = to.Sync()
	}
	if err = errors.Join(err, to.Close()); err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// replaceProgram SCM 报告已停止后，Windows 可能仍短暂占用旧程序。只在同目录做覆盖重命名。
func replaceProgram(ctx context.Context, src, dst string) error {
	deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		err := os.Rename(src, dst)
		if err == nil {
			return nil
		}
		select {
		case <-deadline.Done():
			return err
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// syncProgram 在停服前准备新文件和可回滚的副本。升级失败独立恢复，禁止因窗口关闭而跳过回滚。
func syncProgram(ctx context.Context, src, dst string, stop, start func(context.Context) error) error {
	dir := filepath.Dir(dst)
	next := filepath.Join(dir, ".next-"+uuid.New().String())
	prev := filepath.Join(dir, ".prev-"+uuid.New().String())
	if err := copyProgram(src, next); err != nil {
		return fmt.Errorf("准备后台程序失败: %w", err)
	}
	defer os.Remove(next)
	info, err := os.Lstat(dst)
	exists := err == nil
	if exists {
		if !info.Mode().IsRegular() {
			return errors.New("后台程序路径无效，已停止更新")
		}
		if err = copyProgram(dst, prev); err != nil {
			return fmt.Errorf("备份后台程序失败: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// 仅在恢复原文件失败时保留备份，便于管理员人工处理。
	keep := false
	defer func() {
		if exists && !keep {
			_ = os.Remove(prev)
		}
	}()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = stop(ctx); err != nil {
		return fmt.Errorf("停止后台服务失败: %w", err)
	}
	swapped := false
	if err = replaceProgram(ctx, next, dst); err == nil {
		swapped = true
		if err = start(ctx); err == nil {
			return nil
		}
	}
	if !exists {
		return fmt.Errorf("无法启动修复后的服务: %w", err)
	}
	rollback, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if swapped {
		if restoreErr := stop(rollback); restoreErr != nil {
			keep = true
			return fmt.Errorf("更新失败，无法停止新服务，已保留原程序备份: %w", errors.Join(err, restoreErr))
		}
		if restoreErr := replaceProgram(rollback, prev, dst); restoreErr != nil {
			keep = true
			return fmt.Errorf("更新失败，已保留原程序备份，请人工恢复: %w", errors.Join(err, restoreErr))
		}
	}
	if restartErr := start(rollback); restartErr != nil {
		return fmt.Errorf("已恢复原程序，但启动失败: %w", errors.Join(err, restartErr))
	}
	return fmt.Errorf("后台升级失败，已重新启动原版本: %w", err)
}
