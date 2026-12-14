package nginx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// inspectProcesses 从 procfs 核对 Master 身份，不依赖 systemd 或容器内提供完整 ps。
func inspectProcesses(ctx context.Context, pid int, binary string) (processes, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	title, err := os.ReadFile(dir + "/cmdline")
	if errors.Is(err, os.ErrNotExist) {
		return processes{}, errStopped
	}
	if err != nil {
		return processes{}, err
	}
	state := processes{pid: pid, title: strings.TrimRight(string(title), "\x00 ")}
	if !strings.HasPrefix(state.title, "nginx: master process ") {
		return processes{}, errStopped
	}
	// 容器中非 root Master 的 exe 链接可能不可见，此时还需核对内核进程名和启动参数。
	if _, err := os.Stat(dir + "/exe"); err == nil {
		if !samePath(dir+"/exe", binary) {
			return processes{}, fmt.Errorf("Nginx Master 与指定的程序文件不符")
		}
	} else if comm, e := os.ReadFile(dir + "/comm"); e != nil || strings.TrimSpace(string(comm)) != filepath.Base(binary) {
		return processes{}, fmt.Errorf("无法确认 Nginx Master 的可执行文件: %w", err)
	}
	_, state.started = processStat(dir)
	if state.started == "" {
		return processes{}, fmt.Errorf("无法确认 Nginx Master 的启动时间")
	}
	children, err := os.ReadFile(dir + "/task/" + strconv.Itoa(pid) + "/children")
	ids := strings.Fields(string(children))
	if err != nil {
		// 部分内核未启用 CONFIG_CHECKPOINT_RESTORE，需按 stat 中的父进程号筛选。
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return state, nil
		}
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err == nil {
				ids = append(ids, entry.Name())
			}
		}
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return processes{}, err
		}
		child := "/proc/" + id
		if parent, _ := processStat(child); parent != pid {
			continue
		}
		name, err := os.ReadFile(child + "/cmdline")
		if err == nil && strings.TrimRight(string(name), "\x00 ") == "nginx: worker process" {
			worker, _ := strconv.Atoi(id)
			state.workers = append(state.workers, worker)
		}
	}
	return state, nil
}

// processStat 从最后一个右括号后读取字段 4 和 22，兼容带空格和括号的进程名。
func processStat(dir string) (int, string) {
	data, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return 0, ""
	}
	line := string(data)
	fields := strings.Fields(line[strings.LastIndexByte(line, ')')+1:])
	if len(fields) < 20 || fields[0] == "Z" {
		return 0, ""
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent, fields[19]
}
