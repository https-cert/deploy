package desktop

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
)

const (
	allLocal      = "全部证书"
	localRecorded = "本程序部署"
	localManual   = "手动导入"
	localInIIS    = "IIS 已绑定"
	localExpired  = "已过期"
	localAdopted  = "第三方纳管"
	localRetained = "已保留"
	localReplaced = "已替换"
	localUnused   = "未发现引用"
)

// localRow 将已安装证书、最近部署凭据与当前可见的站点分开，不能用相同域名冒充指纹匹配。
type localRow struct {
	retained bool                    // retained 仅在本账号主动保留时为真。
	replaced bool                    // replaced 按历史部署与原绑定实际版本判定。
	unused   bool                    // unused 仅表示受支持的引用检查均已完成。
	cert     deploy.LocalCertificate // cert 为此存储中的某一个版本。
	receipt  agent.Receipt           // receipt 只有成功部署记录命中存储和指纹时才存在。
	sites    []string                // sites 是当前引用相同证书的 IIS 站点及地址。
	usage    string                  // usage 只描述 IIS，不推断其他服务是否使用此证书。
	search   string                  // search 包括备用域名、指纹、站点名和证书标识。
}

// iisState 组件未安装、未提权、读取失败和确实没有 HTTPS 绑定分别展示。
func iisState(snap *agent.Snapshot) string {
	switch {
	case snap.SiteError != "":
		return "IIS 读取失败，请检查管理组件及权限"
	case snap.Local != nil && !snap.Local.IIS && !snap.Local.Administration:
		return "未检测到本机 IIS 服务"
	case snap.Local != nil && !snap.Local.Administration:
		return "缺少 IIS 管理组件，无法读取绑定"
	case snap.ReadOnly:
		return "需管理员权限查看 IIS 绑定"
	case len(snap.Sites) == 0:
		return "未发现 IIS 的 HTTPS 绑定"
	}
	return fmt.Sprintf("%d 个 IIS 绑定", len(snap.Sites))
}

// identityKey 以固定格式将同一个库名及其指纹规范化为索引键。
func identityKey(id deploy.Identity) string {
	return strings.ToUpper(id.Store) + "/" + strings.ToUpper(id.Hash)
}

// localIndex 单次遍历各数据源，清单包含未由本程序部署以及已经解除关联的证书。
func localIndex(snap *agent.Snapshot) []localRow {
	if snap.Local == nil {
		return nil
	}
	history := map[string]agent.Receipt{}
	for _, r := range snap.Installed {
		history[identityKey(r.ID)] = r
	}
	uses := map[string][]string{}
	replaced := map[string]bool{}
	for _, id := range agent.ReplacedVersions(snap) {
		replaced[identityKey(id)] = true
	}
	protected := map[string]bool{}
	retained := map[string]bool{}
	for _, item := range snap.Protected {
		k := identityKey(item.ID)
		protected[k] = true
		retained[k] = retained[k] || item.Retained
	}
	for _, item := range snap.ExternalReferences {
		protected[identityKey(item.ID)] = true
	}
	checked := !snap.ReadOnly && snap.Directory == "" && snap.ReferenceProblem == "" && snap.ProtectionError == "" && snap.SiteError == "" && snap.Local.Problem == "" && (!snap.Local.IIS || snap.Local.Administration)
	for _, b := range snap.Sites {
		hash := cmp.Or(b.BoundHash, b.Hash)
		if hash == "" {
			continue
		}
		k := identityKey(deploy.Identity{Store: b.Store, Hash: hash})
		endpoint := b.Info
		if endpoint == "" {
			endpoint = fmt.Sprintf("%s:%d", b.Host, b.Port)
		}
		uses[k] = append(uses[k], b.Site+" · "+endpoint)
		if b.Hash != "" && !strings.EqualFold(hash, b.Hash) {
			stored := identityKey(deploy.Identity{Store: b.Store, Hash: b.Hash})
			uses[stored] = append(uses[stored], b.Site+" · "+endpoint)
		}
	}
	rows := make([]localRow, 0, len(snap.Local.Items))
	for _, cert := range snap.Local.Items {
		id := identityKey(cert.ID)
		item := localRow{cert: cert, receipt: history[id], sites: uses[id]}
		item.retained = retained[id]
		item.replaced = replaced[id]
		item.unused = checked && len(item.sites) == 0 && !protected[id] && cert.Website
		switch {
		case snap.Directory != "" && cert.Active:
			item.usage = "正在引用"
		case snap.Directory != "":
			item.usage = "未引用"
		case len(item.sites) > 0:
			item.usage = fmt.Sprintf("%d 个绑定", len(item.sites))
		case !snap.Local.IIS && !snap.Local.Administration && snap.SiteError == "":
			item.usage = "未检测到 IIS"
		case snap.ReadOnly || snap.SiteError != "" || !snap.Local.Administration:
			item.usage = "未核对"
		default:
			item.usage = "无直接绑定"
		}
		item.search = strings.ToLower(strings.Join([]string{cert.Name, strings.Join(cert.Names, "\n"), cert.ID.Hash, cert.ID.Store, cert.Issuer, strings.Join(item.sites, "\n"), item.receipt.CertKey}, "\n"))
		rows = append(rows, item)
	}
	slices.SortStableFunc(rows, func(a, b localRow) int {
		if byTime := b.receipt.At.Compare(a.receipt.At); byTime != 0 {
			return byTime
		}
		if byName := strings.Compare(a.cert.Name, b.cert.Name); byName != 0 {
			return byName
		}
		return b.cert.NotAfter.Compare(a.cert.NotAfter)
	})
	return rows
}

// localResults 支持从系统属性页粘贴带空格或分隔符的指纹。
func localResults(rows []localRow, query, filter string, now time.Time) []localRow {
	q := strings.ToLower(strings.TrimSpace(query))
	hash := strings.NewReplacer(" ", "", ":", "", "-", "", "\u200e", "").Replace(q)
	filtered := make([]localRow, 0, len(rows))
	for _, r := range rows {
		if !strings.Contains(r.search, q) && (len(hash) < 6 || !strings.Contains(strings.ToLower(r.cert.ID.Hash), hash)) {
			continue
		}
		switch filter {
		case localAdopted:
			if !r.receipt.Adopted {
				continue
			}
		case localRetained:
			if !r.retained {
				continue
			}
		case localUnused:
			if !r.unused {
				continue
			}
		case localReplaced:
			if !r.replaced {
				continue
			}
		case "正在引用":
			if !r.cert.Active {
				continue
			}
		case localInIIS:
			if len(r.sites) == 0 {
				continue
			}
		case localRecorded:
			if r.receipt.CertKey == "" {
				continue
			}
		case localManual:
			if !r.receipt.Manual() {
				continue
			}
		case localExpired:
			if !now.After(r.cert.NotAfter) {
				continue
			}
		case expiring:
			if now.After(r.cert.NotAfter) || !withinMonth(r.cert.NotAfter, now) {
				continue
			}
		}
		filtered = append(filtered, r)
	}
	return filtered
}
