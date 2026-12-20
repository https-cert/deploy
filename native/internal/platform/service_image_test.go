package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestServiceImageChange 通过临时文件模拟替换、启动失败回滚、外部取消和首轮准备失败。
func TestServiceImageChange(t *testing.T) {
	tests := []struct {
		name          string   // name 表示维护时的故障点。
		oldMissing    bool     // oldMissing 表示修复程序丢失的服务。
		sourceMissing bool     // sourceMissing 模拟新副本不可读。
		stopFail      bool     // stopFail 模拟系统不允许停止。
		startFail     bool     // startFail 使第一次启动失败并取消外部上下文。
		want          string   // want 是最终可用的程序内容。
		calls         []string // calls 只记录实际停止及启动的映像。
	}{
		{name: "升级", want: "new", calls: []string{"stop", "new"}},
		{name: "缺失副本", oldMissing: true, want: "new", calls: []string{"stop", "new"}},
		{name: "取消时回滚", startFail: true, want: "old", calls: []string{"stop", "new", "stop", "old"}},
		{name: "无法停服", stopFail: true, want: "old", calls: []string{"stop"}},
		{name: "准备失败", sourceMissing: true, want: "old"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "ANSSL.exe")
			src := filepath.Join(t.TempDir(), "ANSSL.exe")
			if !tc.oldMissing {
				if err := os.WriteFile(dst, []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.sourceMissing {
				if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			// stop 验证恢复分支使用独立上下文。
			stop := func(ctx context.Context) error {
				calls = append(calls, "stop")
				if tc.stopFail {
					return errors.New("停止失败")
				}
				return ctx.Err()
			}
			// start 读取实际落盘的副本，避免只检查回调返回码。
			start := func(ctx context.Context) error {
				data, err := os.ReadFile(dst)
				if err != nil {
					return err
				}
				calls = append(calls, string(data))
				if tc.startFail && string(data) == "new" {
					cancel()
					return errors.New("启动失败")
				}
				return ctx.Err()
			}
			err := syncProgram(ctx, src, dst, stop, start)
			if (err == nil) != (tc.want == "new") || !slices.Equal(calls, tc.calls) {
				t.Fatalf("调用顺序 %v，错误 %v", calls, err)
			}
			data, err := os.ReadFile(dst)
			if err != nil || string(data) != tc.want {
				t.Fatalf("最终副本 %q %v", data, err)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
				t.Fatal("留下多余文件", files, err)
			}
		})
	}
}

// TestBackupCorruptConfiguration 对不可解密的原密文执行只读备份，禁止覆盖已有备份。
func TestBackupCorruptConfiguration(t *testing.T) {
	s := configStore{dir: t.TempDir()}
	dir, err := s.openDir()
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	dst := filepath.Join(t.TempDir(), "backup.dat")
	if err := s.backup(dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("生成了不存在的备份")
	}
	const sample = "damaged ciphertext"
	if err := dir.WriteFile(configFile, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.backup(dst); err != nil {
		t.Fatal(err)
	}
	if err := s.backup(dst); err == nil {
		t.Fatal("备份被覆盖")
	}
	for _, path := range []string{dst, filepath.Join(s.dir, configDirectory, configFile)} {
		if got, err := os.ReadFile(path); err != nil || string(got) != sample {
			t.Fatalf("密文不完整 %v", err)
		}
	}
}
