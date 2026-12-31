package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
)

// storeMachine 只供桌面交互调用，自动部署协议不暴露文件、导入预览或移除能力。
type storeMachine interface {
	inspector // inspector 读取当前机器的真实证书副本。
	// Add 写入个人证书库，仅在用户明确确认时为现有公开证书补充匹配的私钥。
	Add(context.Context, *deploy.Bundle, bool) error
	// Remove 比对完整 DER 后仅删除指定证书条目，不清理私钥容器。
	Remove(context.Context, deploy.LocalCertificate) error
}

// ImportPlan 公开字段用于确认界面，私有材料最长保留五分钟，不进入快照或本机配置。
type ImportPlan struct {
	EnrollmentID string                  // EnrollmentID 仅用于展示已匹配的本机 CSR。
	RecordOnly   bool                    // RecordOnly 表示系统已有对应私钥与证书，本次只复查并补记。
	Info         deploy.LocalCertificate // Info 是待导入的公开证书信息。
	Upgrade      bool                    // Upgrade 表示现有副本只有公开证书，用户须确认补充私钥。
	CertKey      string                  // CertKey 只在直接从云端导入时关联当前设备的证书。
	mu           sync.Mutex              // mu 使确认、取消和过期处理互斥。
	timer        *time.Timer             // timer 防止长时间打开弹窗导致密钥滞留。
	payload      *importPayload          // payload 在确认或取消时销毁，外部无法取出其中的密钥。
}

// importPayload 固定确认前已验证的完整内容，避免二次读文件或二次下载造成变更。
type importPayload struct {
	enrollment     *deploy.Enrollment // enrollment 固定签发申请，拒绝重新使用已处理的 CSR。
	recordOnly     bool               // recordOnly 固定已安装状态，补记不得重写系统。
	bundle         *deploy.Bundle     // bundle 是已验证的叶证书、私钥和中间证书。
	upgrade        bool               // upgrade 绑定用户核对时的证书库状态。
	certKey        string             // certKey 是下载时的公开证书标识。
	accountVersion uint64             // accountVersion 约束云端材料的账号生命周期。
	expires        time.Time          // expires 在确认时也检查，定时器延迟不能延长有效期。
}

// take 只允许消费一次预览，无论写入成功与否均不得重放。
func (p *ImportPlan) take() *importPayload {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	data := p.payload
	p.payload = nil
	return data
}

// Discard 在用户取消、隐藏窗口或预览过期时释放未提交的材料。
func (p *ImportPlan) Discard() { p.take() }

// cloudInput 在后台工作协程内获取当前凭据。文件模式根本不创建网络客户端。
func (a *Agent) cloudInput(j convert.Job) (convert.CloudReader, uint64, error) {
	if !convert.FromCloud(j.Mode) {
		return nil, 0, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.config.ID == "" || a.config.Key == "" {
		return nil, 0, errors.New("请先连接 ANSSL 并刷新云端证书")
	}
	return openapi.New(a.config.Key), a.accountVersion, nil
}

// SaveFile 仅由用户主动选择保存路径触发，转换和本机导入是独立的操作。
func (a *Agent) SaveFile(ctx context.Context, j convert.Job) ([32]byte, error) {
	api, _, err := a.cloudInput(j)
	if err != nil {
		return [32]byte{}, err
	}
	return convert.Save(ctx, j, api)
}

// PrepareImport 对本机文件或指定的云端证书进行一次性校验，未确认前绝不写入系统存储。
func (a *Agent) PrepareImport(ctx context.Context, j convert.Job) (*ImportPlan, error) {
	if !a.elevated {
		return nil, errAdmin
	}
	if j.EnrollmentID != "" {
		return a.prepareIssued(ctx, j)
	}
	api, version, err := a.cloudInput(j)
	if err != nil {
		return nil, err
	}
	bundle, err := convert.Prepare(ctx, j, api, nil)
	if err != nil {
		return nil, err
	}
	return a.stage(ctx, bundle, j.Cloud.Key, version)
}

// storeName 由平台后端决定导入范围，不能由文件或云端提供目标目录。
func (a *Agent) storeName() string {
	if _, ok := a.Machine.(fileMachine); ok {
		return deploy.FileStore
	}
	return "My"
}

// stage 读取现有副本并确定本次会新增证书还是补全私钥，不能用公开证书覆盖已有私钥。
func (a *Agent) stage(ctx context.Context, b *deploy.Bundle, key string, version uint64) (*ImportPlan, error) {
	return a.stageImport(ctx, b, key, version, nil)
}

// stageImport 本机申请和普通导入使用同一份限时预览，执行前再次检查原副本。
func (a *Agent) stageImport(ctx context.Context, b *deploy.Bundle, key string, version uint64, enrollment *deploy.Enrollment) (*ImportPlan, error) {
	m, ok := a.Machine.(storeMachine)
	if !ok || b == nil || b.Leaf == nil {
		return nil, errors.New("无法准备本机证书导入")
	}
	info, err := deploy.ParseLocal(a.storeName(), b.Leaf.Raw, b.Key != nil || enrollment != nil)
	if err != nil || !info.Website || info.ID.Hash != b.Hash {
		return nil, errors.New("无法确认要导入的网站证书")
	}
	upgrade, recordOnly, err := previewState(m.Inspect(ctx), info, enrollment != nil)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	info.DER = bytes.Clone(info.DER)
	const lifetime = 5 * time.Minute
	plan := &ImportPlan{Info: info, Upgrade: upgrade, CertKey: key, payload: &importPayload{bundle: b, upgrade: upgrade, certKey: key, accountVersion: version, expires: time.Now().Add(lifetime)}}
	if enrollment != nil {
		plan.EnrollmentID, plan.RecordOnly = enrollment.ID, recordOnly
		plan.payload.enrollment, plan.payload.recordOnly = enrollment, recordOnly
	}
	plan.timer = time.AfterFunc(lifetime, plan.Discard)
	return plan, nil
}

// previewState 在预览和提交时复用同一份判断。只有原 CSR 已安装的唯一副本可以走补记路径。
func previewState(inv deploy.LocalInventory, info deploy.LocalCertificate, issued bool) (upgrade, recordOnly bool, err error) {
	if inv.Problem != "" {
		return false, false, errors.New("证书库未能完整读取，无法确认是否已有此证书。" + inv.Problem)
	}
	for _, item := range inv.Items {
		if !item.ID.Equal(info.ID) {
			continue
		}
		if upgrade || recordOnly || !bytes.Equal(item.DER, info.DER) || issued && !item.Website {
			return false, false, errors.New("证书库中存在指纹冲突，请先在系统证书库核对")
		}
		if !info.HasKey || item.HasKey && !issued {
			return false, false, errors.New("本机已存在这张证书，无需重复导入")
		}
		upgrade, recordOnly = !item.HasKey, item.HasKey
	}
	return upgrade, recordOnly, nil
}

// RemovalProblem 与界面复用同一套阻止原因，提交时再用刚读取的快照核对一次。
func RemovalProblem(s *Snapshot, cert deploy.LocalCertificate) string {
	switch {
	case s.ReadOnly:
		return "请以管理员身份重启后管理本机证书"
	case s.Directory != "" && (cert.ID.Store != deploy.FileStore || !cert.Website || len(cert.DER) == 0):
		return "仅支持移除 ANSSL 管理的网站证书"
	case s.Directory == "" && (!cert.Website || len(cert.DER) == 0 || cert.ID.Store != "My" && cert.ID.Store != "WebHosting"):
		return "仅允许移除个人或 WebHosting 库中的网站证书"
	case s.Local == nil || s.Local.Problem != "":
		return "本机证书库未能完整读取，请刷新后再试"
	case s.SiteError != "" || s.Local.IIS && !s.Local.Administration:
		return "无法核对 IIS 绑定，请检查 IIS 管理组件和权限"
	case s.ProtectionError != "":
		return s.ProtectionError
	case s.ReferenceProblem != "":
		return s.ReferenceProblem
	}
	for _, item := range s.Protected {
		if item.ID.Equal(cert.ID) {
			return item.Reason
		}
	}
	found := false
	for _, item := range s.Local.Items {
		if item.ID.Equal(cert.ID) {
			if item.Active {
				return "部署目录仍在使用此版本，请先切换或移除部署链接"
			}
			if found || !item.Website || item.HasKey != cert.HasKey || !bytes.Equal(item.DER, cert.DER) {
				return "证书信息发生变化，请刷新后再试"
			}
			found = true
		}
	}
	if !found {
		return "证书已不在原证书库，请刷新后核对"
	}
	for _, b := range s.Sites {
		if strings.EqualFold(b.Store, cert.ID.Store) && (strings.EqualFold(b.BoundHash, cert.ID.Hash) || strings.EqualFold(b.Hash, cert.ID.Hash)) {
			return "IIS 站点「" + b.Site + "」正在使用此证书，请先更换绑定"
		}
	}
	for _, item := range s.ExternalReferences {
		if item.ID.Equal(cert.ID) {
			return item.Reason
		}
	}
	return ""
}

// errStoreRecord 表示实际写入已经完成，只有本机历史记录没有保存成功。
var errStoreRecord = errors.New("证书已更新，但安装记录未能保存，请检查本机配置目录和凭据存储，无需重复操作。")

// changeStore 与远程和单次部署共用写锁，管理员确认后才允许修改指定本机副本。
func (a *Agent) changeStore(ctx context.Context, r Request) error {
	if !a.elevated {
		return errAdmin
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	m, ok := a.Machine.(storeMachine)
	if !ok {
		return errors.New("此系统不支持本机证书管理")
	}
	c, s := a.snapshot()
	if s.Directory == "" {
		tx, err := a.beginJournal(ctx)
		if err != nil {
			return err
		}
		defer tx.close()
		c, s = a.snapshot()
		s.Protected, s.Pending = tx.view(c)
		s.ProtectionError = ""
		if r.Action == "retain" || r.Action == "release" || r.Action == "batchRetain" {
			return tx.retain(ctx, m, r)
		}
		if r.Action == "batchAdopt" {
			return a.adopt(ctx, m, c, r.Installed)
		}
	}
	var id deploy.Identity
	var event string
	switch r.Action {
	case "import":
		p := r.Import
		data := p.take()
		if data == nil || !time.Now().Before(data.expires) {
			return errors.New("导入预览已失效，请重新选择证书")
		}
		if data.certKey != "" && (data.accountVersion != a.accountVersion || c.Key == "") {
			return errors.New("当前账号已变更，请重新选择云端证书")
		}
		b := data.bundle
		info, err := deploy.ParseLocal(a.storeName(), b.Leaf.Raw, b.Key != nil || data.enrollment != nil)
		if err != nil || !info.ID.Equal(p.Info.ID) || data.upgrade != p.Upgrade || data.certKey != p.CertKey || p.Info.HasKey != info.HasKey || !bytes.Equal(p.Info.DER, info.DER) || p.RecordOnly != data.recordOnly || (data.enrollment == nil) != (p.EnrollmentID == "") {
			return errors.New("导入的证书与预览不一致")
		}
		upgrade, recordOnly, err := previewState(m.Inspect(ctx), info, data.enrollment != nil)
		if err != nil {
			return err
		}
		if upgrade != data.upgrade || recordOnly != data.recordOnly {
			return errors.New("本机证书库已变化，请重新核对导入内容")
		}
		if info.HasKey && (time.Now().Before(b.Leaf.NotBefore) || !time.Now().Before(b.Leaf.NotAfter)) {
			return errors.New("证书已不在有效期内，请重新选择")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if data.enrollment != nil {
			return a.installIssued(ctx, c, p.EnrollmentID, data)
		}
		if err = m.Add(ctx, b, upgrade); err != nil {
			return err
		}
		id = info.ID
		c.remember(id, data.certKey, time.Now())
		event = "导入公开证书"
		if info.HasKey {
			event = "导入证书和私钥"
		}
	case "remove", "batchRemove":
		if r.Remove == nil {
			return errors.New("未选择本机证书")
		}
		if err := a.inspectInventory(ctx, &s); err != nil {
			return errors.New("无法核对 IIS 使用情况，未删除证书")
		}
		if r.Action == "batchRemove" {
			if problem := BatchRemovalProblem(&s, *r.Remove, time.Now()); problem != "" {
				return errors.New(problem)
			}
		} else if problem := RemovalProblem(&s, *r.Remove); problem != "" {
			return errors.New(problem)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.Remove(ctx, *r.Remove); err != nil {
			return err
		}
		id = r.Remove.ID
		c.Installed = slices.DeleteFunc(c.Installed, func(rec Receipt) bool { return rec.ID.Equal(id) })
		event = "移除本机证书"
	default:
		return errors.New("未知的本机证书操作")
	}
	if err := a.commit(c, fmt.Sprintf("本机证书 · %s · %s · %s", event, id.Store, id.Hash)); err != nil {
		return errStoreRecord
	}
	return nil
}

// retain 在整机锁内复核版本。解除个人保留不会影响跨账号的保留项或待恢复证书。
func (tx *journalTxn) retain(ctx context.Context, m storeMachine, r Request) error {
	c := r.Installed
	if c == nil || !c.Website || len(c.ID.Hash) != 40 || c.ID.Store != "My" && c.ID.Store != "WebHosting" || r.Action != "release" && (!c.HasKey || len(c.DER) == 0) {
		return errors.New("请重新选择要保留的本机证书")
	}
	owner := tx.a.Journal.Owner
	holds := slices.Clone(tx.retained)
	index := slices.IndexFunc(holds, func(hold CertificateHold) bool {
		return hold.Owner == owner && hold.ID.Equal(c.ID)
	})
	if r.Action == "release" {
		if index < 0 {
			return errors.New("当前账号未保留此版本，请刷新")
		}
		holds = slices.Delete(holds, index, index+1)
	} else {
		if index >= 0 {
			return nil
		}
		inv := m.Inspect(ctx)
		if inv.Problem != "" || !slices.ContainsFunc(inv.Items, func(item deploy.LocalCertificate) bool {
			return item.ID.Equal(c.ID) && item.HasKey && item.Website && bytes.Equal(c.DER, item.DER)
		}) {
			return errors.New("此副本或私钥关联已变化，请刷新后再试")
		}
		holds = append(holds, CertificateHold{Owner: owner, ID: c.ID})
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.a.Journal.Write(JournalData{Operations: tx.rows, Retained: holds}); err != nil {
		return errors.Join(errJournal, err)
	}
	tx.retained = holds
	return nil
}
