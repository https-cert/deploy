package agent

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
)

// recoveryMachine 只允许读取和验证已有站点，恢复过程不能再次导入或切换证书。
type recoveryMachine struct {
	*inventoryMachine        // inventoryMachine 为执行器提供独立站点快照。
	leaf              []byte // leaf 用于模拟握手时实际返回的公开证书。
}

// Verify 必须核对原站点和原材料，不能仅凭绑定指纹认定成功。
func (m *recoveryMachine) Verify(_ context.Context, b deploy.Binding, leaf []byte) error {
	if b.Ref != m.site.Ref || !bytes.Equal(leaf, m.leaf) {
		return errors.New("握手不匹配")
	}
	return nil
}

// TestDeploymentRecord 模拟预写成功、换证成功、最终配置保存失败，再从内存或磁盘恢复。
func TestDeploymentRecord(t *testing.T) {
	a, inv := testAgent()
	b := inv.site
	m := &recoveryMachine{inventoryMachine: inv, leaf: []byte("sample leaf")}
	a.Machine = m
	a.config.Allowed[b.Ref] = b.Hash
	next := deploy.Identity{Store: b.Store, Hash: strings.Repeat("B", 40)}
	var disk []byte
	// save 模拟真实 JSON 往返，避免引用同一份内存掩盖掉电时丢失的状态。
	save := func(c Config) error {
		data, err := json.Marshal(c)
		if err == nil {
			disk = data
		}
		return err
	}
	a.Save = save
	c, _ := a.snapshot()
	if err := a.stageIIS("demo")(b, next, m.leaf); err != nil {
		t.Fatal(err)
	}
	journal := bytes.Clone(disk)
	m.site.Hash = next.Hash
	c.Allowed[b.Ref] = next.Hash
	c.remember(next, "demo", time.Now())
	a.Save = func(Config) error { return errors.New("模拟磁盘空间不足") }
	err := a.saveDeployment(c, "部署完成")
	if !errors.Is(err, errDeploymentRecord) {
		t.Fatal("未区分部署和保存失败", err)
	}
	msg := &pb.DeploymentResponse{RequestId: "confirm", Data: &pb.DeploymentResponse_ExecuteRequest{ExecuteRequest: &pb.DeploymentExecuteRequest{}}}
	if result := executionReply(msg, err).GetExecuteResponse().Result; result.Status != pb.DeploymentExecutionResult_STATUS_SUCCESS || !strings.Contains(result.Message, "已生效") {
		t.Fatal("误报部署失败", result)
	}
	_, snap := a.snapshot()
	if snap.Allowed[b.Ref] != next.Hash || snap.DeployProblem == "" {
		t.Fatal("已生效的结果未发布")
	}
	a.Save = save
	a.retryRecords(t.Context())
	var restored Config
	if err := json.Unmarshal(disk, &restored); err != nil || restored.Allowed[b.Ref] != next.Hash || len(restored.PendingIIS) != 0 {
		t.Fatal("存储恢复后未补记", err)
	}
	for _, tc := range []struct {
		name     string // name 描述上次部署中断的位置。
		hash     string // hash 是重启时 IIS 的实际指纹。
		mismatch bool   // mismatch 模拟握手暂未返回新证书。
		revoke   bool   // revoke 模拟在核验前已撤销授权。
		want     string // want 是补记之后允许使用的指纹。
	}{
		{name: "已生效", hash: next.Hash, want: next.Hash},
		{name: "切换前中断", hash: b.Hash, want: b.Hash},
		{name: "手工更换", hash: strings.Repeat("C", 40), want: b.Hash},
		{name: "握手未生效", hash: next.Hash, mismatch: true, want: b.Hash},
		{name: "授权已撤销", hash: next.Hash, revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			if err := json.Unmarshal(journal, &cfg); err != nil {
				t.Fatal(err)
			}
			m.site.Hash = tc.hash
			m.leaf = []byte("sample leaf")
			if tc.mismatch {
				m.leaf = []byte("other leaf")
			}
			worker := New(m, cfg, save, "test", true)
			if tc.revoke {
				s := worker.Handle(t.Context(), Request{Action: "deny", Target: openapi.Target{Kind: "iis", Ref: b.Ref}})
				if s.Error != "" {
					t.Fatal(s.Error)
				}
			}
			worker.retryRecords(t.Context())
			after, _ := worker.snapshot()
			if after.Allowed[b.Ref] != tc.want || (len(after.PendingIIS) > 0) != tc.mismatch {
				t.Fatal("错误修改了授权或待恢复记录")
			}
			if (len(after.Installed) == 1) != (tc.want == next.Hash) {
				t.Fatal("错误补记安装记录")
			}
			if tc.mismatch {
				m.leaf = []byte("sample leaf")
				worker.retryRecords(t.Context())
				after, _ = worker.snapshot()
				if after.Allowed[b.Ref] != next.Hash || len(after.PendingIIS) != 0 {
					t.Fatal("握手恢复后未补记")
				}
			}
		})
	}
}
