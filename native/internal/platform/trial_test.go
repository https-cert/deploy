package platform

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// trialMemory 模拟在 HTTP.sys 收到请求后、程序收到返回前发生故障。
type trialMemory struct {
	entry   trialEntry // entry 表示测试注册表中的唯一端点。
	created int        // created 统计真实写入次数。
	removed int        // removed 用于检测误删或重复删除。
	after   func()     // after 模拟试绑后立即取消或外部接管。
	stop    bool       // stop 模拟清理前进程退出。
}

// lookup 返回当前注册，不修改模拟状态。
func (m *trialMemory) lookup(int) (trialEntry, error) { return m.entry, nil }

// create 重复登记必须失败，禁止替换已有服务。
func (m *trialMemory) create(e trialEntry) error {
	if m.entry.Port != 0 {
		return os.ErrExist
	}
	m.created++
	m.entry = e
	if m.after != nil {
		m.after()
	}
	return nil
}

// remove 故障发生在实际删除前，便于模拟另一个进程读取磁盘记录。
func (m *trialMemory) remove(e trialEntry) error {
	if m.stop || !e.owns(m.entry) {
		return errors.New("拒绝移除")
	}
	m.removed++
	m.entry = trialEntry{}
	return nil
}

// TestTrialLifecycle 用临时文件复现启动恢复、外部抢占、端口占用、正常清理及取消。
func TestTrialLifecycle(t *testing.T) {
	id := deploy.Identity{Store: "My", Hash: strings.Repeat("A", 40)}
	for _, scenario := range []string{"normal", "busy", "cancel", "interrupted", "foreign", "different-certificate"} {
		t.Run(scenario, func(t *testing.T) {
			dir, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			m := new(trialMemory)
			switch scenario {
			case "busy":
				m.entry = trialEntry{Port: 55001, Owner: uuid.New().String(), Certificate: id}
			case "cancel":
				m.after = cancel
			case "interrupted":
				m.stop = true
			case "foreign":
				m.after = func() { m.entry.Owner = uuid.New().String() }
			case "different-certificate":
				m.after = func() { m.entry.Certificate.Store = "WebHosting" }
			}
			err = runTrial(ctx, dir, m, 55001, id)
			if (err == nil) != (scenario == "normal") {
				t.Fatal("试绑结果与现场不符", err)
			}
			switch scenario {
			case "busy", "foreign", "different-certificate":
				if m.removed != 0 || m.entry.Port == 0 || scenario == "busy" && m.created != 0 {
					t.Fatal("改写了其他服务的注册")
				}
				return
			case "interrupted":
				if m.entry.Port == 0 {
					t.Fatal("故障未保留现场")
				}
				m.stop = false
				if err := recoverTrial(dir, m); err != nil {
					t.Fatal(err)
				}
			}
			if err := recoverTrial(dir, m); err != nil || m.entry.Port != 0 || m.removed != 1 || m.created != 1 {
				t.Fatal("清理非幂等或有残留", err)
			}
		})
	}
}
