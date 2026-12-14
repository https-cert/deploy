//go:build !linux && !windows

package nginx

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// inspectProcesses 在 macOS 和其他 Unix 上使用系统 ps 核对 Master 和活跃的直属 Worker。
func inspectProcesses(ctx context.Context, pid int, _ string) (processes, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-ww", "-axo", "pid=,ppid=,command=").Output()
	if err != nil {
		return processes{}, err
	}
	state := processes{pid: pid}
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		id, _ := strconv.Atoi(fields[0])
		parent, _ := strconv.Atoi(fields[1])
		if id == pid {
			state.title = strings.Join(fields[2:], " ")
		}
		if parent == pid && strings.Join(fields[2:], " ") == "nginx: worker process" {
			state.workers = append(state.workers, id)
		}
	}
	if state.title == "" {
		return processes{}, errStopped
	}
	return state, nil
}
