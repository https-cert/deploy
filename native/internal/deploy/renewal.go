package deploy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// RenewalRequest 描述一次独立签发评估，所有时间都由已有证书与 CA 回应提供。
type RenewalRequest struct {
	Names        []string  `json:"names"`        // Names 为要交给同一个负责人续签的完整 DNS 名单。
	Directory    string    `json:"directory"`    // Directory 为明确选择的 CA 目录，每次只能选择一个。
	Challenge    string    `json:"challenge"`    // Challenge 仅评估 http-01 或 dns-01。
	Owner        string    `json:"owner"`        // Owner 为 local、cloud 或 unknown。
	CloudManaged *bool     `json:"cloudManaged"` // CloudManaged 必须明确核对云端是否仍在续签。
	Pending      bool      `json:"pending"`      // Pending 标记已有未完订单或上次请求结果不明。
	Cleanup      bool      `json:"cleanup"`      // Cleanup 表示仍有上次挑战需要清理。
	NotBefore    time.Time `json:"notBefore"`    // NotBefore 与 NotAfter 共同定义现有证书寿命。
	NotAfter     time.Time `json:"notAfter"`     // NotAfter 为当前到期时间。
	RetryAfter   time.Time `json:"retryAfter"`   // RetryAfter 为 CA 要求最早可重试的时刻。
}

// RenewalAssessment 返回只读的计划时间和冲突，不持有下单权限或 CA 账户材料。
type RenewalAssessment struct {
	ReadOnly bool      `json:"readOnly"` // ReadOnly 固定为真，表示没有申请订单。
	Scope    string    `json:"scope"`    // Scope 是规范化名称集合的摘要，切换 CA 或验证方式不改变它。
	Next     time.Time `json:"next"`     // Next 是下一次允许评估的时间。
	Blocked  []string  `json:"blocked"`  // Blocked 是需要核对的归属、订单或挑战。
	Notify   []string  `json:"notify"`   // Notify 为本机运维需处理的续签与到期提示。
}

// Assess 先核对唯一负责人和未完成的订单，再评估 CA 限流、名称和验证方式。只计算计划，不发起网络请求。
func (r RenewalRequest) Assess(now time.Time) (RenewalAssessment, error) {
	out := RenewalAssessment{ReadOnly: true, Next: now}
	dir, err := url.ParseRequestURI(r.Directory)
	if err != nil || dir.Scheme != "https" || dir.Hostname() == "" || dir.User != nil || dir.RawQuery != "" || dir.Fragment != "" || dir.Path == "" || (r.Challenge != "dns-01" && r.Challenge != "http-01") {
		return out, errors.New("请指定一个 HTTPS CA 目录和有效的挑战方式")
	}
	names, err := RequestNames(strings.Join(r.Names, ","))
	if err != nil || len(names) != len(r.Names) {
		return out, errors.New("请逐项核对 DNS 名称、重复项及泛域名")
	}
	slices.Sort(names)
	out.Scope = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(names, "\x00"))))
	if r.Owner != "local" || r.CloudManaged == nil || *r.CloudManaged {
		out.Blocked = append(out.Blocked, "须先确认本机独立负责，且云端续签已关闭")
	}
	if r.Pending {
		out.Blocked = append(out.Blocked, "先核对原 CA 订单，确认结果后才能再次申请或切换 CA")
	}
	if r.Cleanup {
		out.Blocked = append(out.Blocked, "须先按原订单清理已登记的挑战内容")
	}
	if r.Challenge == "http-01" && slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, "*.") }) {
		out.Blocked = append(out.Blocked, "泛域名需要 DNS-01")
	}
	if !r.NotBefore.IsZero() || !r.NotAfter.IsZero() {
		if r.NotBefore.IsZero() || !r.NotAfter.After(r.NotBefore) || r.NotBefore.After(now) {
			return out, errors.New("请核对现有证书的有效期")
		}
		// 演练以已使用三分之二寿命为起点。真实续签还需遵循选定 CA 给出的续签窗口。
		renewAt := r.NotAfter.Add(-r.NotAfter.Sub(r.NotBefore) / 3)
		if renewAt.After(now) {
			out.Next = renewAt
		} else {
			out.Notify = append(out.Notify, "已进入续签期")
		}
	}
	if r.RetryAfter.After(out.Next) {
		out.Next = r.RetryAfter
		out.Notify = append(out.Notify, "已按 CA 限流时间推迟")
	}
	if !r.NotAfter.IsZero() && !out.Next.Before(r.NotAfter) {
		out.Notify = append(out.Notify, "到期前没有可用重试时间，请立即处理")
	}
	return out, nil
}
