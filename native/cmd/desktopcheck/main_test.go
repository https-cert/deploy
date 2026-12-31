package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestResults 模拟 Windows 换行和子用例跳过，防止普通账号的报告把漏测记成通过。
func TestResults(t *testing.T) {
	const evidence = "Windows 10.0.19045 type=1 elevated=false iis=false management=false ftp=false certificates=3"
	const success = "    desktop_windows_test.go:47: " + evidence + "\r\n--- PASS: TestLocalStores (0.01s)\r\nPASS\r\n"
	for _, tt := range []struct {
		name   string // name 标识模拟的测试进程状态。
		output string // output 是测试程序实际格式的标准输出。
		ok     bool   // ok 表示是否有完整通过证据。
	}{
		{"完整", success, true},
		{"其他测试", strings.Replace(success, "TestLocalStores ", "TestLocalStoresOther ", 1), false},
		{"子测试跳过", "    --- SKIP: TestLocalStores/child (0.01s)\n" + success, false},
		{"子测试失败", "    --- FAIL: TestLocalStores/child (0.01s)\n" + success, false},
		{"中断", strings.TrimSuffix(success, "PASS\r\n"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var r report
			err := r.results([]string{"TestLocalStores"}, tt.output)
			if (err == nil) != tt.ok || tt.ok && (r.Environment != evidence || len(r.Checks) != 1) {
				t.Fatal(err, r)
			}
		})
	}
	var r report
	if err := r.results([]string{"TestLocalStores"}, strings.Replace(success, evidence, evidence+" private", 1)); err != nil || r.Environment != "" {
		t.Fatal("混入其他内容的记录不能进入环境信息", err, r.Environment)
	}
}

// TestKeepReports 阻止验收程序覆盖现有报告或接受错误构建。
func TestKeepReports(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "桌面 检查")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "旧记录.json")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if execute(path, true) == nil {
		t.Fatal("现有记录被覆盖")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatal("旧记录损坏", err)
	}
	r := report{Artifacts: make(map[string]string)}
	if r.stage(path, t.TempDir(), strings.Repeat("0", 64)) == nil || len(r.Artifacts) != 0 {
		t.Fatal("错误构建通过")
	}
}
