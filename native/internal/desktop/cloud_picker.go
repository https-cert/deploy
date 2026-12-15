package desktop

import (
	"fmt"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
)

// cloudInput 未登录和列表失效时给出明确入口，不在切换来源时下载私钥。
func (a *app) cloudInput() {
	f := a.files
	ui.Row().Style(row).Children(func() {
		ui.Text("云端证书").Style(muted, s.Width(94), s.NoShrink(true))
		ui.Dynamic(func() {
			snap := a.state.Get()
			cert := f.cloud.Get()
			switch {
			case snap.ID == "":
				ui.Text("登录后可选择 ANSSL 证书").Style(muted, stretch)
				ui.Button("前往连接设置").Style(control).OnClick(func() { a.navigate(settingsPage) })
			case snap.CertError != "" || len(snap.Certs) == 0:
				text := "暂无可用的云端证书"
				if snap.CertError != "" {
					text = "证书列表读取失败"
				}
				ui.Text(text).Style(muted, stretch)
				ui.Button("刷新列表").Style(control).Disabled(a.busy).OnClick(func() { a.submit(agent.Request{Action: "refresh"}) })
			default:
				ui.Column().Style(stretch, s.Gap(4)).Children(func() {
					if cert == nil {
						ui.Text(fmt.Sprintf("可选择 %d 张云端证书", len(snap.Certs))).Style(muted)
						return
					}
					ui.Text(cert.Domain).Style(single, bold).TruncateMiddle().TooltipTruncated()
					if problem := cloudSelectionError(snap, *cert); problem != nil {
						ui.Text(problem.Error()).Style(caption, s.TextColor(amber))
					} else {
						ui.Text(cert.Algorithm+"  ·  "+dateOnly(cert.NotAfter)+" 到期  ·  "+cert.Key).Style(single, caption).TooltipTruncated()
					}
				})
				title := "选择云端证书"
				if cert != nil {
					title = "重新选择"
				}
				ui.Button(title).Style(control).Disabled(func() bool { return f.running.Get() || a.busy.Get() }).OnClick(func() { a.pickingCloud.Set(true) })
			}
		})
	})
}

// cloudPicker 只检索当前账号已同步的元数据，完整证书材料仅在点击保存或导入时请求。
func (a *app) cloudPicker(panel ui.Element) {
	dismiss := func() { a.pickingCloud.Set(false) }
	query := ui.NewSignal("")
	index := indexCertificates(a.state.Peek())
	results := ui.NewMemoFunc(func() []certRow {
		return filterCertificates(index, query.Get(), allCerts, defaultOrder, true, time.Now())
	}, nil)
	size := ui.Current().Size()
	dialogFrame(panel, "选择云端证书", "关闭云端选择", certIcon, false, dismiss, func() {
		ui.Row().Style(row).Children(func() {
			searchField(query, "检索云端证书", "搜索域名、算法或证书 ID")
		})
		ui.Column().Style(frame, s.Width(s.Fill), s.Height(func() float32 { return min(368, max(160, size.Get().Height-302)) })).Children(func() {
			list := ui.List(results, func(item certRow) string { return item.cert.Key }, func(item certRow, _ ui.ListRow) {
				cert := item.cert
				ui.Button("").Label("选择 "+cert.Domain+" "+cert.Key).Style(flat, s.Width(s.Fill), s.Height(59), s.Justify(s.Start), s.Padding(0, 14), s.Gap(10), ruleLine, s.TextColor(ink)).OnClick(func() {
					if !convert.FromCloud(a.files.mode.Peek()) {
						return
					}
					a.files.selectCloud(cert)
					dismiss()
				}).Children(func() {
					ui.Column().Style(stretch, s.Gap(5)).Children(func() {
						ui.Text(cert.Domain).Style(single, bold).TruncateMiddle().TooltipTruncated()
						ui.Text(cert.Algorithm+"  ·  "+dateOnly(cert.NotAfter)+" 到期  ·  "+cert.Key).Style(caption, single).TooltipTruncated()
					})
					ui.Text("选择").Style(s.TextColor(accent))
				})
			}).RowHeight(60).Style(fillBody)
			list.Children(func() { ui.Text("没有匹配的证书，请更换关键词").Style(muted, s.Padding(16)) })
			ui.Watch(query.Get, func(_, _ string) { list.ScrollTo(0, s.Start) })
		})
	}, func() {
		ui.Text(func() string { return fmt.Sprintf("共 %d 张证书", len(results.Get())) }).Style(caption, stretch)
		ui.Button("取消").Style(control).OnClick(dismiss)
	})
}
