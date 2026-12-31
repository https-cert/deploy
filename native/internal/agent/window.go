package agent

import (
	"errors"
	"fmt"
	"time"
)

// MaintenanceWindow 使用 Windows 本机时间，小时区间左闭右开，零值允许全天接收新任务。
type MaintenanceWindow struct {
	Enabled bool // Enabled 由本机管理员显式开启。
	Start   int  // Start 表示每天允许新任务开始的整点。
	End     int  // End 表示停止接受新写入的整点，可小于 Start 以跨午夜。
}

var errOutsideWindow = errors.New("当前不在本机维护时段，请在允许时段内重试")

// Valid 拒绝无效的小时和含义不明确的零长度时段。
func (w MaintenanceWindow) Valid() bool {
	return w.Start >= 0 && w.Start < 24 && w.End >= 0 && w.End < 24 && (!w.Enabled || w.Start != w.End)
}

// Open 按任务检查时的本地时钟判断，损坏的设置禁止自动部署。
func (w MaintenanceWindow) Open(at time.Time) bool {
	if !w.Valid() {
		return false
	}
	if !w.Enabled {
		return true
	}
	hour := at.Hour()
	if w.Start < w.End {
		return hour >= w.Start && hour < w.End
	}
	return hour >= w.Start || hour < w.End
}

// NextOpen 按实际流逝时间搜索下一个可执行分钟，跳过夏令时缺失的整点，并允许重复出现的小时。
func (w MaintenanceWindow) NextOpen(now time.Time) time.Time {
	if !w.Valid() {
		return time.Time{}
	}
	if w.Open(now) {
		return now
	}
	end := now.Add(72 * time.Hour)
	for t := now.Truncate(time.Minute).Add(time.Minute); t.Before(end); t = t.Add(time.Minute) {
		if w.Open(t) {
			return t
		}
	}
	return time.Time{}
}

// gate 只限制新云端任务，回执复用、只读复查、回滚和管理员手动操作在时段外也可完成。
func (w MaintenanceWindow) gate(now time.Time) error {
	if !w.Valid() {
		return errors.New("本机维护时段无效，请管理员重新设置")
	}
	if w.Open(now) {
		return nil
	}
	if next := w.NextOpen(now); !next.IsZero() {
		return fmt.Errorf("%w（本机时间 %s）", errOutsideWindow, next.Format("01-02 15:04"))
	}
	return errOutsideWindow
}

// setWindow 沿用部署写锁，确保时段更新不会中途打断已有的换证事务。
func (a *Agent) setWindow(w MaintenanceWindow) error {
	if !a.elevated {
		return errAdmin
	}
	if _, ok := a.Machine.(fileMachine); ok || !w.Valid() {
		return errors.New("请为 Windows 自动部署选择有效的开始和结束时间")
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	c, _ := a.snapshot()
	c.Window = w
	event := "云端部署 · 允许全天执行"
	if w.Enabled {
		event = fmt.Sprintf("云端部署 · 每日维护时段 %02d:00 至 %02d:00", w.Start, w.End)
	}
	return a.commit(c, event)
}
