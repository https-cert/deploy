package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	testName    = regexp.MustCompile(`^Test[A-Za-z0-9_]+$`)
	passedTest  = regexp.MustCompile(`^--- PASS: (Test[A-Za-z0-9_]+) `)
	environment = regexp.MustCompile(`^desktop_windows_test\.go:\d+: (Windows \d+\.\d+\.\d+ type=\d+ elevated=(?:true|false) iis=(?:true|false) management=(?:true|false) ftp=(?:true|false) certificates=\d+)$`)
)

// desktop 从实际测试二进制枚举界面用例，避免新增页面后验收清单漏跑。
func (r *report) desktop(ctx context.Context, exe, views string) error {
	list, _, err := run(ctx, exe, nil, "-test.list=^Test")
	if err != nil {
		return fmt.Errorf("枚举桌面用例: %w", err)
	}
	var names, flags []string
	for line := range strings.Lines(string(list)) {
		name := strings.TrimSpace(line)
		if testName.MatchString(name) {
			names = append(names, name)
		}
	}
	for _, name := range []string{"TestWorkspaceLayout", "TestAccessibleManagement", "TestDeviceChannelStatus", "TestTrayLifecycle"} {
		if !slices.Contains(names, name) {
			return fmt.Errorf("缺少桌面用例 %s", name)
		}
	}
	if views != "" {
		if err := os.Mkdir(views, 0700); err != nil {
			return fmt.Errorf("新建界面目录: %w", err)
		}
		flags = append(flags, "ANSSL_PREVIEW_DIR="+views)
	}
	if err := r.tests(ctx, exe, names, flags); err != nil {
		return err
	}
	if views != "" {
		for _, name := range []string{"compact", "batch-contrast", "device-disabled", "certificates", "audit-small"} {
			info, err := os.Lstat(filepath.Join(views, name+".png"))
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return fmt.Errorf("缺少模拟界面 %s", name)
			}
		}
	}
	return nil
}

// tests 只运行固定平台用例或已枚举的桌面用例，避免误启隔离机的写入测试。
func (r *report) tests(ctx context.Context, exe string, names, flags []string) error {
	output, _, err := run(ctx, exe, flags, "-test.v", "-test.count=1", "-test.timeout=5m", "-test.run=^("+strings.Join(names, "|")+")$")
	result := r.results(names, string(output))
	if err != nil || result != nil {
		// 现场保留测试失败原因，只将固定字段写入可归档报告。
		fmt.Fprintln(os.Stderr, string(output))
		return errors.Join(err, result)
	}
	return nil
}

// results 每个顶层项目都须通过。即使父项成功，也不能接受子测试跳过或输出提前结束。
func (r *report) results(names []string, output string) error {
	passed := make(map[string]bool)
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "--- FAIL:") || strings.HasPrefix(line, "--- SKIP:") {
			return errors.New("测试存在跳过或失败项")
		}
		if match := passedTest.FindStringSubmatch(line); match != nil {
			passed[match[1]] = true
		}
		if match := environment.FindStringSubmatch(line); match != nil {
			r.Environment = match[1]
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(output), "\nPASS") {
		return errors.New("测试未正常结束")
	}
	for _, name := range names {
		if !passed[name] {
			return fmt.Errorf("未通过 %s", name)
		}
		r.Checks = append(r.Checks, name)
	}
	return nil
}
