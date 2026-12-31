// Command desktopcheck 在普通 Windows 账号下执行桌面验收。验收工具单独打包，避免依赖脚本执行策略。
package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// 由 make acceptance 从同一批产物写入。运行时只读取三个固定名称，不能从外部清单指定要启动的程序。
var (
	version     string
	portableSHA string
	desktopSHA  string
	platformSHA string
)

// report 仅保留验收结果、公开的构建和环境信息，不归档子进程输出。
type report struct {
	Version      string            `json:"version"`               // Version 对应同批已核对的便携版。
	Architecture string            `json:"architecture"`          // Architecture 标识实际运行的验收程序架构。
	Started      time.Time         `json:"started"`               // Started 记录本次验收开始时刻。
	Finished     time.Time         `json:"finished"`              // Finished 记录通过或中断时刻。
	Artifacts    map[string]string `json:"artifacts"`             // Artifacts 仅含通过校验的文件名与摘要。
	Environment  string            `json:"environment,omitempty"` // Environment 为 Windows 构建号、组件状态与公开证书数量。
	Checks       []string          `json:"checks"`                // Checks 仅追加已完整通过的项目。
	Service      *service          `json:"service,omitempty"`     // Service 单独记录服务状态，服务未配置也可进行桌面验收。
	Stage        string            `json:"stage"`                 // Stage 表示执行到的阶段，失败后可直接定位。
	Passed       bool              `json:"passed"`                // Passed 要求所有检查通过且没有跳过项。
}

// service 只输出服务登记、运行状态与健康命令结果，不导出设备、账号和证书数据。
type service struct {
	Enabled *bool `json:"enabled"` // Enabled 由只读 status 返回，缺失时不能按 false 处理。
	Running *bool `json:"running"` // Running 反映 SCM 查询结果。
	Health  int   `json:"health"`  // Health 为健康检查的退出码，4 表示尚未就绪。
}

// run 只向子进程传递本次指定的测试开关，阻止继承其他验收场景的授权。
func run(ctx context.Context, exe string, flags []string, args ...string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.WaitDelay = 5 * time.Second
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "ANSSL_TEST_") && !strings.EqualFold(key, "ANSSL_PREVIEW_DIR") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, flags...)
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	return output, cmd.ProcessState.ExitCode(), err
}

// stage 只启动本次校验过的临时副本，原目录被重新解压或同步时也不会切换到另一个构建。
func (r *report) stage(path, dest, expected string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return fmt.Errorf("文件类型或大小异常 %s", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	copyFile, err := os.OpenFile(filepath.Join(dest, filepath.Base(path)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(copyFile, hash), io.LimitReader(file, (256<<20)+1))
	if err := errors.Join(copyErr, copyFile.Close()); err != nil {
		return err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		return fmt.Errorf("文件摘要不符 %s", filepath.Base(path))
	}
	r.Artifacts[filepath.Base(path)] = expected
	return nil
}

// portable 仅把唯一的预期条目写入独立临时目录。图形程序由管道捕获响应并核对真实退出码。
func (r *report) portable(ctx context.Context, path string) error {
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	if len(archive.File) != 1 || archive.File[0].Name != "ANSSL/ANSSL.exe" || archive.File[0].UncompressedSize64 > 256<<20 {
		return errors.New("便携包内容不符合预期")
	}
	data, err := fs.ReadFile(archive, "ANSSL/ANSSL.exe")
	if err != nil {
		return err
	}
	exe := filepath.Join(filepath.Dir(path), "ANSSL.exe")
	if err := os.WriteFile(exe, data, 0700); err != nil {
		return err
	}
	var state service
	for _, name := range []string{"help", "status", "health"} {
		output, code, err := run(ctx, exe, nil, "--manage", name)
		if err != nil && !(name == "health" && code == 4) {
			return fmt.Errorf("%s 执行失败: %w", name, err)
		}
		var reply struct {
			Code    *int           `json:"code"`    // Code 必须与进程退出码一致。
			Version string         `json:"version"` // Version 检查运行的便携版与验收程序同批。
			Data    jsontext.Value `json:"data"`    // Data 分别解析命令清单和只读服务状态。
		}
		if json.Unmarshal(output, &reply) != nil || reply.Code == nil || *reply.Code != code || reply.Version != r.Version {
			return fmt.Errorf("%s 返回内容、版本或退出码异常", name)
		}
		switch name {
		case "help":
			var names []string
			if json.Unmarshal(reply.Data, &names) != nil || !slices.Contains(names, "health") {
				return errors.New("帮助缺少健康检查")
			}
		case "status":
			if json.Unmarshal(reply.Data, &state) != nil || state.Enabled == nil || state.Running == nil {
				return errors.New("缺少服务状态")
			}
		case "health":
			state.Health = code
		}
	}
	r.Service = &state
	r.Checks = append(r.Checks, "Portable")
	return nil
}

// check 执行普通账号可用的固定清单，机器证书库只读，配置迁移与互斥测试各用自己的临时目录。
func (r *report) check(ctx context.Context, dir, views string) error {
	arch := r.Architecture
	zipArch := arch
	if arch == "amd64" {
		zipArch = "x64"
	}
	r.Stage = "校验文件"
	tmp, err := os.MkdirTemp("", "anssl-desktop-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	archive := "ANSSL-" + r.Version + "-windows-" + zipArch + ".zip"
	desktop := "ANSSL-desktop-test-" + arch + ".exe"
	platform := "ANSSL-test-" + arch + ".exe"
	for name, expected := range map[string]string{archive: portableSHA, desktop: desktopSHA, platform: platformSHA} {
		if err := r.stage(filepath.Join(dir, name), tmp, expected); err != nil {
			return err
		}
	}
	r.Stage = "便携版"
	if err := r.portable(ctx, filepath.Join(tmp, archive)); err != nil {
		return err
	}
	fmt.Println("便携版通过，健康检查退出码", r.Service.Health)
	r.Stage = "桌面界面"
	if err := r.desktop(ctx, filepath.Join(tmp, desktop), views); err != nil {
		return err
	}
	fmt.Println("桌面界面与交互通过", len(r.Checks)-1, "项")
	r.Stage = "Windows 平台"
	names := []string{"TestUserDataProtection", "TestMemoryStore", "TestAccountLease", "TestConfigMigration",
		"TestUpgradeFrom020", "TestUpgradeFrom031", "TestConfigRejectDamage", "TestLocalStores"}
	if err := r.tests(ctx, filepath.Join(tmp, platform), names, []string{"ANSSL_TEST_STORES=1"}); err != nil {
		return err
	}
	if r.Environment == "" {
		return errors.New("缺少系统版本和组件检查结果")
	}
	fmt.Println(r.Environment)
	r.Stage, r.Passed = "完成", true
	return nil
}

// execute 双击时自动生成唯一报告名，自动化验收可指定新路径，失败时仍保存已完成的部分。
func execute(path string, views bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	if path == "" {
		path = filepath.Join(dir, "desktop-"+time.Now().Format("20060102-150405.000")+".json")
	}
	if !strings.EqualFold(filepath.Ext(path), ".json") {
		return errors.New("验收报告需要新的 JSON 文件")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	fmt.Println("报告", path)
	folder := ""
	if views {
		folder = strings.TrimSuffix(path, filepath.Ext(path)) + ".views"
	}
	r := report{Version: version, Architecture: runtime.GOARCH, Started: time.Now().UTC(), Artifacts: make(map[string]string)}
	err = r.check(context.Background(), dir, folder)
	r.Finished = time.Now().UTC()
	writeErr := json.MarshalWrite(file, r, jsontext.WithIndent("  "))
	if err := errors.Join(err, writeErr, file.Close()); err != nil {
		return fmt.Errorf("%s: %w", r.Stage, err)
	}
	fmt.Println("验收通过", len(r.Checks), "项")
	return nil
}

// main 交互启动时保留最终结果，命令行与持续集成直接返回退出码。
func main() {
	path := flag.String("report", "", "保存到新 JSON 文件")
	views := flag.Bool("save-views", true, "渲染测试界面到同名 .views 目录")
	flag.Parse()
	err := execute(*path, *views)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	if len(os.Args) == 1 {
		fmt.Println("按回车键关闭")
		fmt.Scanln()
	}
	if err != nil {
		os.Exit(1)
	}
}
