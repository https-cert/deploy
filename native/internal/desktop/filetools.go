package desktop

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// fileTools 把本机文件任务与远程执行器隔离，离线状态也可使用。
type fileTools struct {
	cloud      *ui.Signal[*openapi.Certificate]                  // cloud 只缓存选中的公开元数据。
	digest     [32]byte                                          // digest 是最近成功输出的文件摘要。
	expected   [32]byte                                          // expected 从转换结果继续导入时约束文件内容。
	inspect    func(convert.Job, func(*agent.ImportPlan, error)) // inspect 在提交前只读校验证书。
	mode       *ui.Signal[string]                                // mode 是当前转换方向。
	source     *ui.Signal[string]                                // source 是用户选择的输入证书路径。
	key        *ui.Signal[string]                                // key 仅存 PEM 密钥文件路径，不读取输入框内容作为代码。
	password   *ui.Signal[string]                                // password 仅在 PFX 转换期间短暂保存。
	repeat     *ui.Signal[string]                                // repeat 避免创建 PFX 时输入错误的密码。
	running    *ui.Signal[bool]                                  // running 防止重复选择文件或连续提交。
	problem    *ui.Signal[string]                                // problem 为本机操作可见的失败提示。
	result     *ui.Signal[string]                                // result 只包含新建文件的路径。
	pick       func(string, []string) (string, error)            // pick 打开原生文件选择器。
	save       func(string) (string, error)                      // save 选择新建输出路径。
	run        func(convert.Job, func([32]byte, error))          // run 在窗口工作线程上执行文件读写。
	generation int                                               // generation 防止切换页面后旧任务的结果覆盖新表单。
}

// newFileTools 使用独立的输入状态，密码不会进入密钥设置和桌面配置。
func newFileTools() *fileTools {
	return &fileTools{cloud: ui.NewSignal[*openapi.Certificate](nil), mode: ui.NewSignal(convert.ToPFX), source: ui.NewSignal(""), key: ui.NewSignal(""), password: ui.NewSignal(""), repeat: ui.NewSignal(""), running: ui.NewSignal(false), problem: ui.NewSignal(""), result: ui.NewSignal("")}
}

// clear 在切换模式、离开页面、关闭弹窗或隐藏窗口时清理本轮输入和回执。
func (f *fileTools) clear() {
	f.generation++
	f.cloud.Set(nil)
	f.digest = [32]byte{}
	f.expected = [32]byte{}
	f.source.Set("")
	f.key.Set("")
	f.password.Set("")
	f.repeat.Set("")
	f.problem.Set("")
	f.result.Set("")
}

// bindFiles 将原生文件对话框绑定到当前窗口，文件内容只在后台任务中读取。
func (d *desktop) bindFiles(ctx context.Context) {
	window := ui.Current()
	f := d.model.files
	f.pick = func(label string, exts []string) (string, error) {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: d.window, Title: label, Filters: []mygo.FileFilter{{Name: label, Extensions: exts}}})
		if err != nil || len(paths) == 0 {
			return "", err
		}
		return paths[0], nil
	}
	f.save = func(ext string) (string, error) {
		return mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: d.window, Title: "另存为新文件", DefaultPath: "certificate" + ext, Filters: []mygo.FileFilter{{Name: "证书文件", Extensions: []string{strings.TrimPrefix(ext, ".")}}}})
	}
	f.run = func(job convert.Job, done func([32]byte, error)) {
		d.jobs.Go(func() {
			work, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			sum, err := d.worker.SaveFile(work, job)
			if ctx.Err() == nil {
				window.Post(func() {
					if ctx.Err() == nil {
						done(sum, err)
					}
				})
			}
		})
	}
	f.inspect = func(job convert.Job, done func(*agent.ImportPlan, error)) {
		d.jobs.Go(func() {
			work, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			plan, err := d.worker.PrepareImport(work, job)
			if ctx.Err() != nil {
				plan.Discard()
				return
			}
			window.Post(func() {
				if ctx.Err() != nil {
					plan.Discard()
					return
				}
				done(plan, err)
			})
		})
	}
	d.model.imports.pick = f.pick
	d.model.imports.inspect = f.inspect
}

// selectFile 文件对话框取消时保留原输入，换文件会清除上一次结果。
func (f *fileTools) selectFile(field *ui.Signal[string], label string, exts []string) {
	if f.running.Peek() || f.pick == nil {
		return
	}
	g := f.generation
	path, err := f.pick(label, exts)
	if g != f.generation {
		return
	}
	if err != nil {
		f.problem.Set("无法打开文件选择器")
		return
	}
	if path == "" {
		return
	}
	field.Set(path)
	f.expected = [32]byte{}
	f.digest = [32]byte{}
	f.problem.Set("")
	f.result.Set("")
}

// selectCloud 更换证书时丢弃旧密码和文件回执，已选的云端格式可以保留。
func (f *fileTools) selectCloud(cert openapi.Certificate) {
	f.clear()
	if !convert.FromCloud(f.mode.Peek()) {
		f.mode.Set(convert.CloudPFX)
	}
	f.cloud.Set(&cert)
}

// prepare 为另存为和直接导入分别核对输入，直接导入不会写 PFX 文件，无需设置输出密码。
func (f *fileTools) prepare(direct bool) (convert.Job, error) {
	job := convert.Job{Mode: f.mode.Peek(), Expected: f.expected}
	if convert.FromCloud(job.Mode) {
		cert := f.cloud.Peek()
		if cert == nil || cert.Key == "" {
			return job, errors.New("请选择云端证书")
		}
		job.Cloud = *cert
	} else {
		job.Source = f.source.Peek()
		if job.Source == "" {
			return job, errors.New("请选择证书文件")
		}
	}
	if job.Mode == convert.ToPFX || job.Mode == convert.ImportPair {
		job.Key = f.key.Peek()
		if job.Key == "" {
			return job, errors.New("请选择匹配的 PEM 私钥文件")
		}
	}
	switch job.Mode {
	case convert.ToPFX, convert.CloudPFX:
		if direct {
			return job, nil
		}
		job.Password = f.password.Peek()
		if utf8.RuneCountInString(job.Password) < 8 || strings.TrimSpace(job.Password) == "" {
			return job, errors.New("请设置至少 8 个字符的 PFX 密码")
		}
		if job.Password != f.repeat.Peek() {
			return job, errors.New("两次输入的密码不一致")
		}
	case convert.FromPFX, convert.ImportPFX:
		job.Password = f.password.Peek()
	}
	return job, nil
}

// submit 提交的是当前任务副本，不依赖用户之后的输入。
func (f *fileTools) submit() {
	f.result.Set("")
	job, err := f.prepare(false)
	if err != nil {
		f.problem.Set(err.Error())
		return
	}
	f.start(job)
}

// start 仅在用户选定新路径后启动，交给工作线程后立即清空口令框。
func (f *fileTools) start(job convert.Job) {
	if f.running.Peek() || f.save == nil || f.run == nil {
		return
	}
	ext := convert.Extension(job.Mode)
	g := f.generation
	path, err := f.save(ext)
	if g != f.generation {
		return
	}
	if err != nil {
		f.problem.Set("无法选择保存位置")
		return
	}
	if path == "" {
		return
	}
	if filepath.Ext(path) == "" {
		path += ext
	}
	job.Output = path
	f.running.Set(true)
	f.password.Set("")
	f.repeat.Set("")
	f.problem.Set("")
	f.result.Set("")
	f.run(job, func(sum [32]byte, err error) {
		f.running.Set(false)
		if g != f.generation {
			return
		}
		if err != nil {
			f.problem.Set(err.Error())
			return
		}
		f.digest = sum
		f.result.Set(path)
	})
}

// beginImport 在导入窗口或转换页完成预检，关闭窗口、切换输入或旧任务迟到时销毁准备好的内容。
func (a *app) beginImport(f *fileTools) {
	if f.running.Peek() || a.busy.Peek() || f.inspect == nil || a.state.Peek().ReadOnly {
		return
	}
	f.problem.Set("")
	job, err := f.prepare(true)
	if err != nil {
		f.problem.Set(err.Error())
		return
	}
	if convert.FromCloud(job.Mode) {
		if err = cloudSelectionError(a.state.Peek(), job.Cloud); err != nil {
			f.problem.Set(err.Error())
			return
		}
	}
	gen := f.generation
	f.running.Set(true)
	f.password.Set("")
	f.repeat.Set("")
	f.inspect(job, func(plan *agent.ImportPlan, err error) {
		f.running.Set(false)
		if gen != f.generation || f == a.imports && !a.importOpen.Peek() || f == a.files && (a.page.Peek() != convertPage || a.modalOpen()) {
			plan.Discard()
			return
		}
		if err != nil {
			f.problem.Set(err.Error())
			return
		}
		if plan == nil {
			f.problem.Set("未能获取导入预览，请重试")
			return
		}
		a.importOpen.Set(false)
		a.importPreview.Set(plan)
	})
}

// cloudSelectionError 只接受当前账号本次成功同步的条目，不能用过期列表发起下载。
func cloudSelectionError(s *agent.Snapshot, c openapi.Certificate) error {
	current := certFor(s, c.Key)
	if s.ID == "" || s.CertError != "" || current.Key == "" || c.Domain != current.Domain || c.NotAfter != current.NotAfter || c.NotBefore != current.NotBefore || c.Algorithm != current.Algorithm {
		return errors.New("所选证书已变化，请刷新云端列表并重新选择")
	}
	return nil
}

// openImporter 直接导入已保存的结果时传递内容摘要，口令必须重新输入，不缓存原密码。
func (a *app) openImporter(saved bool) {
	if a.modalOpen() || a.busy.Peek() || a.state.Peek().ReadOnly || a.imports.running.Peek() {
		return
	}
	f := a.imports
	f.clear()
	f.mode.Set(convert.ImportPFX)
	if saved {
		prev := a.files
		if prev.result.Peek() == "" || prev.digest == ([32]byte{}) {
			return
		}
		if convert.Extension(prev.mode.Peek()) != ".pfx" {
			f.mode.Set(convert.ImportPublic)
		}
		f.expected = prev.digest
		f.source.Set(prev.result.Peek())
	}
	a.importOpen.Set(true)
}
