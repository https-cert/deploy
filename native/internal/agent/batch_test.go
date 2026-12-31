package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/https-cert/deploy/native/internal/deploy"
)

// batchSample 模拟同域名不同证书，同一指纹分布在两个库的情况。
func batchSample(t *testing.T) (*Agent, *memoryStore, []deploy.LocalCertificate) {
	t.Helper()
	a, m, _, _ := localSample(t)
	for i, h := range []string{"A", "B", "C", "D", "D"} {
		id := deploy.Identity{Store: "My", Hash: strings.Repeat(h, 40)}
		if i == 4 {
			id.Store = "WebHosting"
		}
		m.info.Items = append(m.info.Items, deploy.LocalCertificate{ID: id, DER: []byte(h), Website: true, HasKey: true, Name: "shop.example.org", NotAfter: time.Now().Add(-time.Hour)})
		if i != 2 {
			a.config.remember(id, "", time.Now())
		}
	}
	return a, m, append([]deploy.LocalCertificate(nil), m.info.Items...)
}

// TestBatchRemoval 使用过期清单预览后增加真实引用，执行时逐项核对，允许安全项独立完成。
func TestBatchRemoval(t *testing.T) {
	a, m, rows := batchSample(t)
	s := a.Handle(t.Context(), Request{Action: "batchCheck", Batch: rows})
	for _, item := range s.Batch {
		if !item.Done {
			t.Fatalf("预览失败 %v", item)
		}
	}
	if len(s.Batch) != len(rows) || m.removes != 0 {
		t.Fatal("检查引用时有写入或漏项")
	}
	m.sites = []deploy.Binding{{Site: "其他站点", Store: "My", BoundHash: rows[0].ID.Hash}}
	m.ftpIDs = []deploy.Identity{rows[1].ID}
	m.httpIDs = []deploy.Identity{rows[3].ID}
	s = a.Handle(t.Context(), Request{Action: "batchRemove", Batch: rows})
	if len(s.Batch) != len(rows) || m.removes != 1 || !s.Batch[4].Done || len(m.info.Items) != 4 {
		t.Fatalf("部分结果错误 %v", s.Batch)
	}
	for i, why := range []string{"其他站点", "FTP", "导入或部署记录", "HTTP.sys"} {
		if s.Batch[i].Done || !strings.Contains(s.Batch[i].Detail, why) {
			t.Errorf("缺少原因 %s %v", why, s.Batch[i])
		}
	}
}

// TestBatchOrigin 批量纳管不会将第三方证书变成本程序导入的副本，保留标志与来源独立。
func TestBatchOrigin(t *testing.T) {
	a, m, rows := batchSample(t)
	s := a.Handle(t.Context(), Request{Action: "batchAdopt", Batch: rows[2:3]})
	if len(s.Batch) != 1 || !s.Batch[0].Done || !s.Installed[0].Adopted || s.Installed[0].Manual() {
		t.Fatalf("纳管失败 %v", s.Batch)
	}
	s = a.Handle(t.Context(), Request{Action: "batchRetain", Batch: rows[1:2]})
	if len(s.Batch) != 1 || !s.Batch[0].Done {
		t.Fatalf("保留失败 %v", s.Batch)
	}
	s = a.Handle(t.Context(), Request{Action: "batchRemove", Batch: rows[1:3]})
	if len(s.Batch) != 2 || s.Batch[0].Done || s.Batch[1].Done || m.removes != 0 {
		t.Fatalf("来源或保留保护失效 %v", s.Batch)
	}
	m.referenceErr = errors.New("无法读取")
	s = a.Handle(t.Context(), Request{Action: "batchRemove", Batch: rows})
	if len(s.Batch) != len(rows) || m.removes != 0 {
		t.Fatal("引用不明时移除了证书")
	}
}

// TestBatchVersion 只有最近一次实际切换的目标和回读一致，才允许清理有效期内的旧版本。
func TestBatchVersion(t *testing.T) {
	a, m, rows := batchSample(t)
	m.info.Items[0].NotAfter = time.Now().Add(time.Hour)
	s := a.Handle(t.Context(), Request{Action: "local"})
	if BatchRemovalProblem(&s, rows[0], time.Now()) == "" {
		t.Fatal("错误信任了预览中的过期时间")
	}
	binding := deploy.Binding{Ref: "site", Store: "My", Hash: rows[1].ID.Hash}
	s.Sites = []deploy.Binding{binding}
	r := DeploymentResult{Ref: "site", State: Applied, Next: rows[1].ID, Previous: rows[0].ID}
	s.Results = []DeploymentResult{r}
	if reason := BatchRemovalProblem(&s, rows[0], time.Now()); reason != "" {
		t.Fatal(reason)
	}
	s.Sites[0].BoundHash = rows[2].ID.Hash
	if BatchRemovalProblem(&s, rows[0], time.Now()) == "" {
		t.Fatal("回读证书不一致仍允许清理")
	}
	s.Sites[0] = binding
	r.Next = rows[2].ID
	s.Results = append([]DeploymentResult{r}, s.Results...)
	if BatchRemovalProblem(&s, rows[0], time.Now()) == "" {
		t.Fatal("旧记录不能覆盖新部署")
	}
}

// TestBatchInterrupted 拒绝同一条目重复提交，首项已写系统但未保存记录时停止继续修改。
func TestBatchInterrupted(t *testing.T) {
	a, m, rows := batchSample(t)
	s := a.Handle(t.Context(), Request{Action: "batchRemove", Batch: []deploy.LocalCertificate{rows[0], rows[0]}})
	if s.Error == "" || m.removes != 0 {
		t.Fatal("重复选择应在写入前中止")
	}
	a.Save = func(Config) error { return errors.New("full") }
	s = a.Handle(t.Context(), Request{Action: "batchRemove", Batch: rows})
	if len(s.Batch) != len(rows) || m.removes != 1 || !strings.Contains(s.Batch[0].Detail, "无需重复") || !strings.Contains(s.Batch[1].Detail, "未执行") {
		t.Fatalf("写入失败后继续修改 %v", s.Batch)
	}
}
