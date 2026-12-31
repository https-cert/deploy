package deploy

import (
	"testing"
	"time"
)

// TestRenewalAssessment 用固定时钟检查同一 SAN 集合跨 CA 的归属、泛域名、失败清理、限流和到期通知。
func TestRenewalAssessment(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	managed := false
	base := RenewalRequest{Names: []string{"Demo.example.org.", "*.例子.example"}, Directory: "https://ca1.example.org/dir", Challenge: "dns-01", Owner: "local", CloudManaged: &managed, NotBefore: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour)}
	original, err := base.Assess(now)
	if err != nil || !original.ReadOnly || len(original.Blocked) > 0 || !original.Next.Equal(now.Add(30*24*time.Hour)) {
		t.Fatal(original, err)
	}
	for _, name := range []string{"other-ca", "owner", "unknown", "active", "cleanup", "wildcard", "limited", "managed", "invalid", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			r := base
			switch name {
			case "other-ca":
				r.Directory = "https://ca2.example.org/directory"
				r.Names = []string{"*.xn--fsqu00a.example", "demo.example.org"}
			case "owner":
				r.Owner = "cloud"
			case "unknown":
				r.CloudManaged = nil
			case "active":
				r.Pending = true
			case "cleanup":
				r.Cleanup = true
			case "wildcard":
				r.Challenge = "http-01"
			case "limited":
				r.RetryAfter = r.NotAfter.Add(time.Hour)
			case "managed":
				on := true
				r.CloudManaged = &on
			case "invalid":
				r.Directory = "http://invalid.example/directory"
			case "duplicate":
				r.Names = []string{"demo.example.org", "DEMO.EXAMPLE.ORG."}
			}
			got, err := r.Assess(now)
			switch name {
			case "invalid", "duplicate":
				if err == nil {
					t.Fatal("无效输入未拦截")
				}
			case "other-ca":
				if err != nil || got.Scope != original.Scope || len(got.Blocked) > 0 {
					t.Fatal("同一名称集合被重复分配", got, err)
				}
			case "limited":
				if err != nil || !got.Next.Equal(r.RetryAfter) || len(got.Notify) < 2 {
					t.Fatal(got, err)
				}
			default:
				if err != nil || len(got.Blocked) == 0 {
					t.Fatal("应阻止重复订单或错误挑战", got, err)
				}
			}
		})
	}
}
