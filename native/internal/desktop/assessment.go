package desktop

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// assessment 在列表和管理页共用同一判断，同时定位需要处理的目标。
type assessment struct {
	label string  // label 是列表中的短状态。
	hint  string  // hint 告诉用户阻止执行的原因和下一步操作。
	ref   string  // ref 是首个需要处理的目标，未指定时仅表示证书级状态。
	color s.Color // color 辅助区分状态，文字不依赖颜色。
}

// associated 控制台允许先创建证书关联再选目标，版本号能将它与从未关联的证书区分。
func associated(r openapi.Rule) bool {
	return r.Revision != "" || len(r.Targets) != 0
}

// targetAssessment 逐项判断本机权限、当前绑定和证书匹配，停用的目标不需要恢复授权。
func targetAssessment(d destination, enabled bool, snap *agent.Snapshot) assessment {
	issue := func(label, hint string) assessment { return assessment{label, hint, d.id, amber} }
	switch {
	case !enabled:
		return issue("目标已停用", "启用目标后才会接收云端部署。")
	case snap.ReadOnly:
		return issue("需管理员", "请以管理员身份重启 ANSSL，再核对本机授权。")
	case d.missing && snap.SiteError != "":
		return issue("IIS 读取失败", "请检查 IIS 管理组件和访问权限后刷新。")
	case d.missing:
		return issue("未找到绑定", "请恢复原 IIS 绑定，或移除此目标并添加新的绑定。")
	case d.site.Reason != "":
		return issue("绑定不可用", d.site.Reason)
	case d.reason != "":
		return issue("域名不匹配", d.reason)
	case !d.granted:
		return issue("本机未授权", "云端任务无法执行。请核对位置后点击「本机授权」。")
	case !d.ready:
		return issue("需重新授权", "IIS 证书指纹已改变，请核对后重新授权。")
	}
	return assessment{"已开启", "已授权，签发或续签时自动部署。", d.id, positive}
}

// reviewRule 不用云端开关替代本机可执行性。多目标规则优先定位异常目标，并保留所有具体原因。
func reviewRule(snap *agent.Snapshot, r openapi.Rule) assessment {
	if snap.Directory != "" {
		return fileRuleStatus(snap, r)
	}
	if !snap.Online || !snap.RulesLoaded {
		return assessment{"未同步", "等待任务通道连接并读取云端规则。", "", faint}
	}
	if !associated(r) {
		return assessment{unlinked, "尚未为此设备配置自动部署。", "", faint}
	}
	cert := certFor(snap, r.CertKey)
	if cert.Key == "" {
		return assessment{"证书不可用", "证书已不在可用列表中，可解除原有关联。", "", amber}
	}
	if len(r.Targets) == 0 {
		return assessment{"待添加目标", "已关联此设备，尚未配置部署位置，续签时不会执行。", "", amber}
	}
	if snap.DeviceDisabled {
		return assessment{"设备已停用", "请在网页端「客户端设置」启用此设备。", r.Targets[0].LocalRef(), amber}
	}
	if !r.Auto {
		return assessment{"已暂停", "已暂停整张证书的自动部署，仍可在本机手动部署。", r.Targets[0].LocalRef(), amber}
	}
	byID := map[string]destination{}
	for _, d := range destinations(snap, cert, r.CertKey) {
		byID[d.id] = d
	}
	var first assessment
	var problems []string
	different := false
	enabled := 0
	for _, t := range r.Targets {
		if !t.Enabled {
			continue
		}
		enabled++
		d, found := byID[t.LocalRef()]
		if !found {
			return assessment{"目标异常", "云端返回未知的目标，请刷新或在控制台核对。", "", amber}
		}
		item := targetAssessment(d, true, snap)
		if owner := otherOwner(snap, r.CertKey, d.id); owner != "" {
			item = ownershipIssue(d.id, owner)
		}
		if item.label == "已开启" {
			continue
		}
		if len(problems) == 0 {
			first = item
		} else if item.label != first.label {
			different = true
		}
		problems = append(problems, d.name+" · "+item.label+"。"+item.hint)
	}
	if enabled == 0 {
		return assessment{"目标已停用", "所有目标均已停用，请在「管理目标」中启用。", r.Targets[0].LocalRef(), amber}
	}
	if len(problems) > 0 {
		if len(problems) < enabled {
			first.label = "部分可用"
		}
		if different && len(problems) == enabled {
			first.label = "多项异常"
		}
		first.hint = strings.Join(problems, "\n")
		return first
	}
	return assessment{"已开启", fmt.Sprintf("%d 个目标已就绪，签发或续签时自动部署。", enabled), r.Targets[0].LocalRef(), positive}
}

// ownershipIssue 指出占用同一 IIS 绑定的规则，避免多个来源轮流替换证书。
func ownershipIssue(ref, owner string) assessment {
	return assessment{"绑定已占用", "此绑定已由「" + owner + "」自动部署。请先暂停原规则或停用其目标。", ref, amber}
}
