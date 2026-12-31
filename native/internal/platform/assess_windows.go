package platform

import (
	"context"
	_ "embed"
	"errors"
	"path/filepath"
	"strings"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

//go:embed assess.ps1
var assessScript string

// checkLocalDirectory 仅允许明确的现有固定磁盘目录。逐级检查重解析点，避免读取共享盘和目录联接。
func checkLocalDirectory(path string) error {
	invalid := errors.New("请指定固定磁盘上已有的独立目录，避开重解析点和共享路径")
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || len(path) <= 3 || !filepath.IsAbs(path) || filepath.Clean(path) != path || !filepath.IsLocal(path[3:]) || strings.ContainsAny(path[3:], ":*?") {
		return invalid
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return invalid
	}
	for current := path; len(current) > 3; current = filepath.Dir(current) {
		ptr, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return invalid
		}
		attr, err := windows.GetFileAttributes(ptr)
		if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return invalid
		}
	}
	return nil
}

// AssessTarget 不执行任何用户提供的程序，不导出密钥，不修改服务或目录。
func (m Machine) AssessTarget(ctx context.Context, r deploy.AssessmentRequest) (deploy.TargetAssessment, error) {
	var report deploy.TargetAssessment
	r, err := r.Normalize()
	if err != nil {
		return report, err
	}
	if strings.HasPrefix(r.Target, "iis-") {
		var site struct {
			Started bool             // Started 为选定 IIS 站点状态。
			HTTP    []deploy.Binding // HTTP 仅包含该站点的明文来源。
		}
		if err = invokeScript(ctx, script, "http", map[string]any{"action": "http", "siteId": r.SiteID}, &site); err != nil {
			return report, errors.New("无法只读核对所选 IIS 站点")
		}
		items, err := m.List(ctx)
		if err != nil {
			return report, err
		}
		report = r.AssessIIS(items, site.HTTP, site.Started)
		if r.Target == "iis-first" {
			end, err := httpConfigSession()
			if err != nil {
				return report, errors.New("无法初始化 HTTP.sys 配置查询")
			}
			free, err := availableRegistration(ctx, deploy.Endpoint{IP: r.IP, Host: r.Host, Port: r.Port})
			end()
			if err != nil {
				return report, errors.New("无法确认相同端口上的 HTTP.sys 注册")
			}
			if !free {
				report.Blocked = append(report.Blocked, "HTTP.sys 中存在相同或覆盖目标的注册")
			}
		}
		if r.Target == "iis-redirect" && len(report.Blocked) == 0 {
			b := deploy.Binding{Host: r.Host, IP: r.IP, Port: r.Port}
			for _, item := range deploy.Inventory(items) {
				if item.SiteID == r.SiteID && item.Host == r.Host && item.IP == r.IP && item.Port == r.Port && (item.Flags&1 != 0) == r.SNI {
					b = item
					break
				}
			}
			if b.Hash == "" || deploy.Confirm(ctx, m, b, nil) != nil {
				report.Blocked = append(report.Blocked, "目标 HTTPS 的实际握手或绑定回读失败")
			}
		}
	} else {
		report = r.AssessApplication()
		if r.FileTarget() {
			if err = checkLocalDirectory(r.Directory); err != nil {
				return report, err
			}
			sid, err := windows.StringToSid(r.ReaderSID)
			if err != nil || sid.String() != r.ReaderSID {
				return report, errors.New("目标服务身份 SID 无效")
			}
			if !strings.HasPrefix(r.ReaderSID, "S-1-5-80-") && !strings.HasPrefix(r.ReaderSID, "S-1-5-21-") {
				report.Blocked = append(report.Blocked, "应指定专用服务 SID 或受限用户")
			}
		}
		var env struct {
			Running    bool // Running 为指定服务的实际运行状态。
			Identity   bool // Identity 表示明确的读取身份对应所选服务。
			Restricted bool // Restricted 表示只有管理员、系统及指定读取者具有访问权。
			Reader     bool // Reader 表示有针对目录内文件的只读权限。
		}
		if err = invokeScript(ctx, assessScript, "assess", r, &env); err != nil {
			return report, errors.New("服务不存在或无法读取服务状态与目录权限")
		}
		if r.Service != "" && !env.Running {
			report.Blocked = append(report.Blocked, "目标服务未运行")
		}
		if r.FileTarget() && (!env.Restricted || !env.Reader || r.Service != "" && !env.Identity) {
			report.Blocked = append(report.Blocked, "目录权限、所有者或专用读取身份有待确认")
		}
	}
	if r.Certificate.Hash != "" {
		inv := m.Inspect(ctx)
		if inv.Problem != "" {
			return report, errors.New("无法确认本机证书库状态")
		}
		var selected deploy.LocalCertificate
		for _, c := range inv.Items {
			if c.ID.Equal(r.Certificate) {
				selected = c
				break
			}
		}
		if !selected.Website || !selected.HasKey || m.CheckInstalled(ctx, deploy.Binding{Host: r.Host}, selected) != nil {
			report.Blocked = append(report.Blocked, "机器证书缺失，或密钥、用途、信任、SAN 未通过检查")
		}
	}
	return report, nil
}
