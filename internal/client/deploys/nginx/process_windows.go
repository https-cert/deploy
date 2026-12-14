package nginx

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// inspectProcesses Windows 没有 Unix 进程标题，使用 PID 文件、程序路径和直属同名子进程共同定位。
func inspectProcesses(ctx context.Context, pid int, binary string) (processes, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// 只把已校验的数值 PID 放入查询，程序路径由 Go 比较。
	query := fmt.Sprintf(`$p = @(Get-CimInstance Win32_Process -Filter "ProcessId=%d OR ParentProcessId=%d" | Select-Object ProcessId,ExecutablePath,CommandLine,CreationDate); ConvertTo-Json -Compress -InputObject $p`, pid, pid)
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query).Output()
	if err != nil {
		return processes{}, err
	}
	var rows []struct {
		PID     int    `json:"ProcessId"`      // PID 是 CIM 返回的进程号。
		Path    string `json:"ExecutablePath"` // Path 是可执行文件路径。
		Command string `json:"CommandLine"`    // Command 是启动命令。
		Created string `json:"CreationDate"`   // Created 是进程的创建时间。
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return processes{}, err
	}
	state := processes{pid: pid}
	for _, row := range rows {
		if !strings.EqualFold(filepath.Clean(row.Path), filepath.Clean(binary)) {
			continue
		}
		if row.PID == pid {
			state.started = row.Created
			state.title = "nginx: master process " + strings.ReplaceAll(row.Command, `"`, "")
		} else {
			state.workers = append(state.workers, row.PID)
		}
	}
	if state.title == "" || len(state.workers) == 0 {
		return processes{}, errStopped
	}
	return state, nil
}
