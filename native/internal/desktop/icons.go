package desktop

import "github.com/egoist/mygo/ui"

// outline 将同一套 24 像素网格上的线条解析一次，随系统缩放及前景色重绘。
func outline(paths string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">` + paths + `</svg>`))
}

// 品牌盾牌与各栏目图标均使用矢量路径，不依赖目标 Windows 上的图标字体。
var (
	convertIcon  = outline(`<path d="M4 7h16l-4-4m4 14H4l4 4"/><path d="M20 7l-4 4M4 17l4-4"/>`)
	collapseIcon = outline(`<rect x="2.5" y="3.5" width="19" height="17" rx="2.5"/><path d="M9 4v16m7.5-11-3 3 3 3"/>`)
	expandIcon   = outline(`<rect x="2.5" y="3.5" width="19" height="17" rx="2.5"/><path d="M9 4v16m4.5-11 3 3-3 3"/>`)
	shieldIcon   = outline(`<path d="M12 2 21 5.5V11Q20.8 18 12 22 3.2 18 3 11V5.5Z"/><path d="m8 11.5 2.7 2.7L16.5 8.5"/>`)
	certIcon     = outline(`<path d="M10 19H5Q3 19 3 17V6Q3 4 5 4H19Q21 4 21 6V12M7 8H17M7 12H10"/><circle cx="16.5" cy="15" r="3.5"/><path d="M14 17.5V22l2.5-1.5L19 22v-4.5"/>`)
	serverIcon   = outline(`<rect x="2.5" y="3.5" width="19" height="7" rx="2"/><rect x="2.5" y="13.5" width="19" height="7" rx="2"/><path d="M6 7H7M6 17H7M16 7H18M16 17H18"/>`)
	syncIcon     = outline(`<path d="M3 10a9.2 9.2 0 0 1 15.5-4.4L21 8M21 3v5h-5M21 14a9.2 9.2 0 0 1-15.5 4.4L3 16M3 21v-5h5"/>`)
	autoIcon     = outline(`<path d="M3 10A9 9 0 0 1 19 6L21 8M21 3v5h-5M21 14A9 9 0 0 1 5 18l-2-2M3 21v-5h5M13 7l-4 6h6l-4 5"/>`)
	historyIcon  = outline(`<path d="M3 11a9 9 0 1 1 2 7M3 5v6h5M12 7v5l3.5 2"/>`)
	settingsIcon = outline(`<path d="M4 6h9m5 0h2M4 12h2m5 0h9M4 18h8m5 0h3"/><circle cx="15.5" cy="6" r="2.4"/><circle cx="8.5" cy="12" r="2.4"/><circle cx="14.5" cy="18" r="2.4"/>`)
	nextIcon     = outline(`<path d="m9 5 7 7-7 7"/>`)
	backIcon     = outline(`<path d="M20 12H4m7-7-7 7 7 7"/>`)
	copyIcon     = outline(`<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M4 16q-1 0-1-2V5q0-2 2-2h9q2 0 2 1"/>`)
	closeIcon    = outline(`<path d="m6 6 12 12M6 18 18 6"/>`)
	externalIcon = outline(`<path d="M13 3h8v8m0-8-11 11M9 5H5Q3 5 3 7v12q0 2 2 2h12q2 0 2-2v-4"/>`)
	alertIcon    = outline(`<circle cx="12" cy="12" r="9.5"/><path d="M12 7v6M12 16v.4"/>`)
	checkIcon    = outline(`<circle cx="12" cy="12" r="9.5"/><path d="m7.5 12 3 3 6-6"/>`)
	globeIcon    = outline(`<circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4.2" ry="9.5"/><path d="M3 12h18"/>`)
	monitorIcon  = outline(`<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8m-4-4v4"/>`)
	keyIcon      = outline(`<circle cx="8" cy="15" r="5"/><path d="M11.5 11.5 21 2m-3 3 3 3m-6 0 2 2"/>`)
)
