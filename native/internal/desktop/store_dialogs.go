package desktop

import (
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
)

// importDialog 选择本机文件后先读取预览，取消、Esc 和切换格式都会丢弃输入口令。
func (a *app) importDialog(panel ui.Element) {
	f := a.imports
	dismiss := func() { a.importOpen.Set(false) }
	ui.OnCleanup(f.clear)
	ui.Watch(f.mode.Get, func(_, prev string) {
		if prev != "" {
			f.clear()
		}
	})
	dialogFrame(panel, "导入本机证书", "关闭导入窗口", monitorIcon, false, dismiss, func() {
		f.modeSelect("文件类型", []string{convert.ImportPFX, convert.ImportPair, convert.ImportPublic})
		ui.Dynamic(func() {
			mode := f.mode.Get()
			f.inputs(mode)
			note := "证书和匹配的私钥将导入计算机个人证书库，不会更改 IIS 绑定。"
			if mode == convert.ImportPublic {
				note = "只导入第一张网站证书，不含私钥，不能单独用于 IIS 的 HTTPS 绑定。"
			}
			if a.state.Peek().Directory != "" {
				note = "将证书链和未加密 PEM 私钥写入当前用户的专用目录，文件权限为 0600。"
				if mode == convert.ImportPublic {
					note = "只在当前用户的专用目录中保存第一张网站证书，不含私钥。"
				}
			}
			ui.Text(note).Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
		})
		f.fileResult()
	}, func() {
		ui.Show(f.running, func() { busyIndicator(); ui.Text("正在核对证书…").Style(muted, stretch) })
		ui.Button("取消").Style(control).OnClick(dismiss)
		ui.PrimaryButton("预览导入").Style(control).Disabled(func() bool { return f.running.Get() || a.busy.Get() || a.state.Get().ReadOnly }).OnClick(func() { a.beginImport(f) })
	})
}

// reviewImport 只展示公开信息。取消、遮罩与关闭窗口释放暂存材料，提交后由后台的一次性操作接管。
func (a *app) reviewImport(plan *agent.ImportPlan, panel ui.Element) {
	submitted := false
	ui.OnCleanup(func() {
		if !submitted {
			plan.Discard()
		}
	})
	dismiss := func() { a.importPreview.Set(nil) }
	cert := plan.Info
	title, action := "确认导入本机证书", "确认导入"
	scope := "仅导入公开证书，不含私钥，不能单独用于 HTTPS。"
	material := "仅公开证书"
	if cert.HasKey {
		scope = "将安装网站证书、匹配的私钥及所需的中间证书。"
		material = "证书和私钥"
	}
	if plan.Upgrade {
		title, action = "为已有证书补充私钥", "确认补充私钥"
		scope = "本机已有完全相同的公开证书，将为它补充匹配的私钥。"
	}
	source := "本地文件"
	if plan.CertKey != "" {
		source = "ANSSL 云端 · " + plan.CertKey
	}
	if plan.EnrollmentID != "" {
		title, action = "安装 CSR 签发结果", "确认安装"
		scope = "已核对机器公钥、申请域名和受信任链。安装中间证书后，将网站证书关联到原机器密钥。"
		material, source = "证书和原机器密钥关联", "本机 CSR · "+plan.EnrollmentID
		if plan.Upgrade {
			scope = "个人库已有这张公开证书，将为它关联申请时生成的机器密钥。"
		}
		if plan.RecordOnly {
			title, action = "复查已安装的签发结果", "确认复查"
			scope = "已找到相同证书和关联的私钥。本次复查私钥及中间链，验证通过后补记安装结果。"
		}
	}
	dialogFrame(panel, title, "取消导入预览", certIcon, false, dismiss, func() {
		path, impact := "LocalMachine\\My（个人）", "本次不更改 IIS 绑定和云端规则。"
		if snap := a.state.Peek(); snap.Directory != "" {
			path = fileLocation(snap, cert)
			impact = "不修改系统信任、部署链接或服务配置。"
			if cert.HasKey {
				impact = "私钥按未加密 PEM 文件保存，仅当前用户可读写。不切换部署链接。"
			}
		}
		ui.Text(scope+impact).Style(s.Width(s.Fill), s.LineHeight(1.5))
		fieldGroup(dialogField{"证书名称", cert.Name}, dialogField{"来源", source}, dialogField{"导入内容", material}, dialogField{"存储位置", path})
		ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
			metadata("颁发机构", cert.Issuer, false)
			metadata("有效期", cert.NotBefore.Format(time.DateOnly)+" 至 "+cert.NotAfter.Format(time.DateOnly), false)
			metadata("证书指纹", cert.ID.Hash, true)
		})
		if !cert.HasKey && (time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter)) {
			ui.Text("这张公开证书不在有效期内，仅建议用于核对历史信息。").Style(muted, s.TextColor(amber), s.Width(s.Fill))
		}
		ui.Text("预览 5 分钟内有效。").Style(caption)
	}, func() {
		ui.Button("取消").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton(action).Style(control).Disabled(func() bool { return a.busy.Get() || a.state.Get().ReadOnly }).OnClick(func() {
			if submitted || a.importPreview.Peek() != plan || a.busy.Peek() || a.state.Peek().ReadOnly || a.submit == nil {
				return
			}
			submitted = true
			dismiss()
			a.submit(agent.Request{Action: "import", Import: plan})
		})
	})
}

// reviewRemoval 删除要求用户核对 Windows 指纹，禁止仅凭域名移除同名的其他版本。
func (a *app) reviewRemoval(item *localRow, panel ui.Element) {
	cert := item.cert
	dismiss := func() { a.removing.Set(nil) }
	suffix := cert.ID.Hash[max(0, len(cert.ID.Hash)-6):]
	input := ui.NewSignal("")
	confirmed := func() bool { return len(suffix) == 6 && strings.EqualFold(strings.TrimSpace(input.Get()), suffix) }
	dialogFrame(panel, "删除本机证书", "关闭删除确认", alertIcon, true, dismiss, func() {
		ui.Text("只删除下列本机证书条目。其他服务仍可能使用它，请先确认已有备份。").Style(s.Width(s.Fill), s.LineHeight(1.55))
		fieldGroup(dialogField{"证书名称", cert.Name}, dialogField{"存储位置", fileLocation(a.state.Peek(), cert)}, dialogField{"到期日期", cert.NotAfter.Format(time.DateOnly)}, dialogField{"证书指纹", cert.ID.Hash})
		warning := "删除不会解除云端关联、撤销授权或清理密钥容器。后续部署可能重新导入该证书。"
		if a.state.Peek().Directory != "" {
			warning = "将永久删除该版本的证书文件及其私钥（若有）。不会移除其他版本或修改云端证书。"
		}
		ui.Text(warning).Style(muted, s.Width(s.Fill), s.LineHeight(1.5))
		ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.Text("请输入指纹末 6 位 " + suffix + " 确认删除").Style(bold)
			ui.TextInput(input).Placeholder("输入末 6 位，不区分大小写").Label("指纹末 6 位").Style(field, s.Width(s.Fill))
		})
	}, func() {
		ui.Button("取消").Style(control).OnClick(dismiss).AutoFocus()
		ui.PrimaryButton("确认删除").Style(control, s.Background(s.Hex("#BE3547")), s.Hover(s.Background(s.Hex("#A42C3D"))), s.Pressed(s.Background(s.Hex("#8B2432")))).Disabled(func() bool {
			return !confirmed() || a.busy.Get() || agent.RemovalProblem(a.state.Get(), cert) != ""
		}).OnClick(func() {
			if a.removing.Peek() != item || a.busy.Peek() || !strings.EqualFold(strings.TrimSpace(input.Peek()), suffix) || len(suffix) != 6 || a.submit == nil {
				return
			}
			dismiss()
			if problem := agent.RemovalProblem(a.state.Peek(), cert); problem != "" {
				a.message.Set(problem)
				return
			}
			a.submit(agent.Request{Action: "remove", Remove: &cert})
		})
	})
}
