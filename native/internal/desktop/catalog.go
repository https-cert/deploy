package desktop

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

const (
	allCerts     = "全部状态"
	linked       = "已关联"
	unlinked     = "未关联"
	expiring     = "30 天内到期"
	defaultOrder = "默认排序"
	expireFirst  = "到期日从早到晚"
	expireLast   = "到期日从晚到早"
	domainOrder  = "域名 A → Z"
)

// certRow 将检索和排序所需的数据一次性索引，避免翻页滚动时反复解析日期和规则。
type certRow struct {
	cert    openapi.Certificate // cert 是不含私钥的公开信息。
	rule    openapi.Rule        // rule 是同一证书在本机的规则。
	expires time.Time           // expires 是用于排序和临期提示的有效期。
	names   []string            // names 是已去重的主域名与备用域名。
	search  string              // search 包含域名、算法和可查询的证书标识。
}

// parsedDate 同时接受 OpenAPI 时间戳和 Windows 的本地日期。
func parsedDate(value string) time.Time {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.Local()
	}
	t, _ := time.ParseInLocation(time.DateOnly, value, time.Local)
	return t
}

// dateOnly 按当前 Windows 用户的时区显示日期。
func dateOnly(value string) string {
	if d := parsedDate(value); !d.IsZero() {
		return d.Format(time.DateOnly)
	}
	return "未知"
}

// certNames 让主域名只出现一次，保留 SAN 原有次序供用户核对。
func certNames(c openapi.Certificate) []string {
	seen := make(map[string]bool, len(c.Domains)+1)
	var out []string
	for _, name := range append([]string{c.Domain}, c.Domains...) {
		name = strings.TrimSpace(name)
		key := strings.ToLower(name)
		if name != "" && !seen[key] {
			seen[key] = true
			out = append(out, name)
		}
	}
	return out
}

// indexCertificates 在同一份快照中关联证书与规则，避免在每行重复扫描全部规则。
func indexCertificates(snap *agent.Snapshot) []certRow {
	rules := make(map[string]openapi.Rule, len(snap.Rules))
	for _, r := range snap.Rules {
		rules[r.CertKey] = r
	}
	rows := make([]certRow, 0, len(snap.Certs))
	seen := make(map[string]bool, len(snap.Certs))
	for _, c := range snap.Certs {
		if seen[c.Key] {
			continue
		}
		seen[c.Key] = true
		names := certNames(c)
		if c.Domain == "" && len(names) > 0 {
			c.Domain = names[0]
		}
		search := strings.ToLower(strings.Join(names, "\n") + "\n" + c.Key + "\n" + c.Algorithm)
		rows = append(rows, certRow{cert: c, rule: rules[c.Key], expires: parsedDate(c.NotAfter), names: names, search: search})
	}
	return rows
}

// withinMonth 使用本地自然日，已过期和缺少日期的项目不会计入临期结果。
func withinMonth(t, now time.Time) bool {
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	return !t.Before(start) && t.Before(start.AddDate(0, 0, 31))
}

// filterCertificates 不修改原始顺序。规则未知时不能误报为零关联，缺少日期的证书始终排在末尾。
func filterCertificates(rows []certRow, q, filter, order string, known bool, now time.Time) []certRow {
	q = strings.ToLower(strings.TrimSpace(q))
	out := make([]certRow, 0, len(rows))
	for _, item := range rows {
		if !strings.Contains(item.search, q) {
			continue
		}
		switch filter {
		case expiring:
			if !withinMonth(item.expires, now) {
				continue
			}
		case linked, unlinked:
			if !known || associated(item.rule) != (filter == linked) {
				continue
			}
		}
		out = append(out, item)
	}
	if order != defaultOrder {
		slices.SortStableFunc(out, func(a, b certRow) int {
			if order == domainOrder {
				return cmp.Compare(strings.ToLower(a.cert.Domain), strings.ToLower(b.cert.Domain))
			}
			if a.expires.IsZero() != b.expires.IsZero() {
				if a.expires.IsZero() {
					return 1
				}
				return -1
			}
			d := a.expires.Compare(b.expires)
			if order == expireLast {
				return -d
			}
			return d
		})
	}
	return out
}

// ruleFor 克隆完整目标集合，编辑或取消都不能污染执行器快照。
func ruleFor(snap *agent.Snapshot, key string) openapi.Rule {
	for _, r := range snap.Rules {
		if r.CertKey == key {
			r.Targets = slices.Clone(r.Targets)
			return r
		}
	}
	return openapi.Rule{ClientID: snap.ID, CertKey: key, Auto: true, Targets: []openapi.Target{}}
}

// certFor 只从当前清单解析标识，避免跨账号或删除后误用原证书。
func certFor(snap *agent.Snapshot, key string) openapi.Certificate {
	for _, c := range snap.Certs {
		if c.Key == key && key != "" {
			return c
		}
	}
	return openapi.Certificate{}
}

// canEdit 要求最近的规则查询成功，不能拿空列表覆盖现有配置。
func canEdit(snap *agent.Snapshot) bool {
	return snap.Online && snap.RulesLoaded && !snap.ReadOnly && snap.CertError == ""
}
