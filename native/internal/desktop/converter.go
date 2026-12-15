package desktop

import (
	"path/filepath"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/convert"
)

// fileRow 使用只读文件名和选择按钮，悬停可核对来自不同目录的同名文件。
func (f *fileTools) fileRow(label, hint string, fieldValue *ui.Signal[string], exts ...string) {
	ui.Row().Style(row).Children(func() {
		ui.Text(label).Style(muted, s.Width(94), s.NoShrink(true))
		ui.Row().Style(stretch, frame, s.Radius(7), s.Height(36), s.Align(s.Center), s.Padding(0, 10), s.Gap(8)).Children(func() {
			ui.Icon(certIcon).Style(s.Width(16), s.Height(16), s.NoShrink(true), s.TextColor(faint))
			ui.Text(func() string {
				if path := fieldValue.Get(); path != "" {
					return filepath.Base(path)
				}
				return hint
			}).Style(stretch, single, s.FontSize(13), s.TextColor(func() s.Color {
				if fieldValue.Get() == "" {
					return faint
				}
				return ink
			})).TruncateMiddle().Tooltip(fieldValue)
		})
		ui.Button("浏览…").Label("选择" + label).Style(control).Disabled(f.running).OnClick(func() { f.selectFile(fieldValue, "选择"+label, exts) })
	})
}

// fileResult 保留失败原因和输出位置，不在系统日志中记录路径。
func (f *fileTools) fileResult() {
	ui.Show(func() bool { return f.result.Get() != "" || f.problem.Get() != "" }, func() {
		ui.Dynamic(func() {
			if err := f.problem.Get(); err != "" {
				ui.Text(err).Style(muted, s.TextColor(danger), s.Width(s.Fill), s.LineHeight(1.5))
				return
			}
			path := f.result.Get()
			ui.Row().Style(row, s.Padding(8, 12), s.Background(tint), s.Radius(7), s.TextColor(accent)).Children(func() {
				glyph(checkIcon, 17)
				ui.Text("已保存到 "+path).Style(stretch, single, s.FontSize(13)).TruncateMiddle().Tooltip(path)
				copyValue("文件路径", path)
			})
		})
	})
}

// converter 用户在本机文件和已登录的云端证书之间选择来源，查看列表时不下载证书内容。
func (a *app) converter() {
	f := a.files
	initial := 0
	if convert.FromCloud(f.mode.Peek()) {
		initial = 1
	}
	source := ui.NewSignal(initial)
	ui.Watch(source.Get, func(selected, _ int) {
		if (selected == 1) == convert.FromCloud(f.mode.Peek()) {
			return
		}
		f.clear()
		if selected == 1 {
			f.mode.Set(convert.CloudPFX)
		} else {
			f.mode.Set(convert.ToPFX)
		}
	})
	ui.Watch(f.mode.Get, func(mode, prev string) {
		if prev == "" {
			return
		}
		cert := f.cloud.Peek()
		f.clear()
		if convert.FromCloud(mode) && convert.FromCloud(prev) {
			f.cloud.Set(cert)
		}
	})
	ui.Column().Style(fillBody, frame).Children(func() {
		ui.Row().Style(row, ruleLine, s.Padding(14, 20), s.Background(soft), s.Radius(9, 9, 0, 0)).Children(func() {
			ui.Segmented(source, "本地文件", "ANSSL 云端").Label("证书来源").Disabled(f.running)
			ui.Box().Style(s.Grow(1))
			ui.Text(func() string {
				if source.Get() == 1 {
					return "按需下载，在本机转换"
				}
				return "本地处理，文件不上传"
			}).Style(caption, s.NoWrap(true))
		})
		ui.ScrollView().KeepScrollbars(true).Style(fillBody).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(20, 22), s.Gap(16)).Children(func() {
				ui.Dynamic(func() {
					if source.Get() == 1 {
						a.cloudInput()
						f.modeSelect("输出格式", []string{convert.CloudPFX, convert.CloudPEM, convert.CloudDER})
					} else {
						f.modeSelect("转换方式", []string{convert.ToPFX, convert.FromPFX, convert.ToDER, convert.ToPEM})
					}
				})
				ui.Dynamic(func() {
					mode := f.mode.Get()
					f.inputs(mode)
					notes := map[string]string{
						convert.ToPFX:    "另存为加密 PFX 时请设置密码。直接导入会安装证书和私钥，无需设置文件密码。",
						convert.CloudPFX: "另存为加密 PFX 时会包含私钥。直接导入会安装证书和私钥，无需保存文件或设置密码。",
						convert.FromPFX:  "另存为公开 PEM 证书链。直接导入仅安装第一张公开证书，不含私钥。",
						convert.CloudPEM: "另存为公开 PEM 证书链。直接导入仅安装网站证书，不含私钥。",
						convert.CloudDER: "仅处理网站证书，不含私钥或中间证书。",
						convert.ToPEM:    "导出单张公开证书，或直接导入个人证书库，不含私钥。",
						convert.ToDER:    "仅支持单张公开证书。多张证书组成的链请保留 PEM 格式。",
					}
					note := notes[mode]
					if a.state.Peek().Directory != "" {
						note = strings.ReplaceAll(note, "个人证书库", "用户证书目录")
						if convert.WithKey(mode) {
							note = "另存加密 PFX 需要密码。直接导入会保存证书链和未加密的 PEM 私钥，仅当前用户可读写。"
						}
					}
					ui.Text(note).Style(muted, s.Width(s.Fill), s.PaddingLeft(104), s.LineHeight(1.5))
				})
				f.fileResult()
				ui.Show(func() bool { return f.result.Get() != "" && !a.state.Get().ReadOnly && f.problem.Get() == "" }, func() {
					ui.Row().Style(row, s.Justify(s.End)).Children(func() {
						ui.Button("导入此文件").Style(control).Disabled(func() bool { return f.running.Get() || a.busy.Get() }).OnClick(func() { a.openImporter(true) })
					})
				})
			})
		})
		ui.Row().Style(row, s.NoShrink(true), s.BorderWidth(1, 0, 0, 0), s.BorderColor(line), s.Padding(14, 20)).Children(func() {
			ui.Text(func() string {
				if f.running.Get() {
					return "正在处理证书…"
				}
				return "输出格式  ·  " + strings.ToUpper(strings.TrimPrefix(convert.Extension(f.mode.Get()), "."))
			}).Style(muted, stretch, single)
			ui.Button("清空").Style(control).Disabled(f.running).OnClick(f.clear)
			blocked := func() bool {
				return f.running.Get() || a.busy.Get() || convert.FromCloud(f.mode.Get()) && (f.cloud.Get() == nil || a.state.Get().CertError != "")
			}
			ui.Show(func() bool { return a.state.Get().ReadOnly }, a.adminButton, func() {
				tip := "直接导入计算机个人证书库，不保存文件或更改 IIS"
				if a.state.Peek().Directory != "" {
					tip = "直接导入当前用户专用目录，不生成中间文件"
				}
				ui.Button("转换并导入").Style(control).Disabled(blocked).Tooltip(tip).OnClick(func() { a.beginImport(f) })
			})
			ui.PrimaryButton("转换并另存为").Style(control).Disabled(blocked).OnClick(func() {
				if selected := f.cloud.Peek(); selected != nil {
					if err := cloudSelectionError(a.state.Peek(), *selected); err != nil {
						f.problem.Set(err.Error())
						return
					}
				}
				f.submit()
			})
		})
	})
}

// modeSelect 两个入口采用相同的字段宽度和选择交互。
func (f *fileTools) modeSelect(label string, choices []string) {
	ui.Row().Style(row).Children(func() {
		ui.Text(label).Style(muted, s.Width(94), s.NoShrink(true))
		ui.Select(f.mode, choices).Label(label).Style(field, stretch).Disabled(f.running)
	})
}

// inputs 只展示当前操作需要的路径及口令，源文件密码与新建 PFX 密码明确分开。
func (f *fileTools) inputs(mode string) {
	switch mode {
	case convert.ToPFX, convert.ImportPair:
		f.fileRow("证书文件", "网站证书或完整 PEM 证书链", f.source, "pem", "crt", "cer")
		f.fileRow("私钥文件", "与证书匹配的未加密 PEM 私钥", f.key, "pem", "key")
	case convert.FromPFX, convert.ImportPFX:
		f.fileRow("证书文件", "PFX 或 P12 文件", f.source, "pfx", "p12")
	case convert.ToPEM:
		f.fileRow("证书文件", "DER 编码的单张证书", f.source, "cer", "der", "crt")
	case convert.ToDER:
		f.fileRow("证书文件", "PEM 编码的单张证书", f.source, "pem", "crt", "cer")
	case convert.ImportPublic:
		f.fileRow("证书文件", "PEM、CER、CRT 或 DER 文件", f.source, "pem", "cer", "crt", "der")
	}
	output := mode == convert.ToPFX || mode == convert.CloudPFX
	if output || mode == convert.FromPFX || mode == convert.ImportPFX {
		ui.Row().Style(row).Children(func() {
			label, hint := "文件密码", "原文件无密码时可留空"
			if output {
				label, hint = "另存密码", "至少 8 个字符"
			}
			ui.Text(label).Style(muted, s.Width(94), s.NoShrink(true))
			ui.TextInput(f.password).Password(true).Placeholder(hint).Label("PFX 密码").Style(field, stretch).Disabled(f.running)
			if output {
				ui.TextInput(f.repeat).Password(true).Placeholder("再次输入密码").Label("确认密码").Style(field, stretch).Disabled(f.running)
			}
		})
	}
}
