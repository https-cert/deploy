package agent

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"
	"uuid"

	"github.com/https-cert/deploy/native/internal/convert"
	"github.com/https-cert/deploy/native/internal/deploy"
)

// enrollmentMachine 只有 Windows 管理员窗口能调用，云端执行协议不接受容器名或签名请求。
type enrollmentMachine interface {
	// SignEnrollment 在指定新容器生成请求，恢复中断操作时只允许打开原先预留的容器。
	SignEnrollment(context.Context, deploy.Enrollment, bool) ([]byte, error)
	// CheckEnrollment 核对保存的申请和仍可使用的不可导出机器密钥。
	CheckEnrollment(context.Context, deploy.Enrollment) error
	// InstallIssued 把用户确认的证书与原密钥关联，复查模式只核实现有副本。
	InstallIssued(context.Context, deploy.Enrollment, *deploy.Bundle, bool, bool) error
}

// exportCSR 在创建密钥之前保存随机编号和域名，写出前保存已签名请求，任一步骤中断均可按编号恢复。
func (a *Agent) exportCSR(ctx context.Context, r Request) error {
	m, ok := a.Machine.(enrollmentMachine)
	if !ok || !a.elevated || a.storeName() != "My" {
		return errAdmin
	}
	if !convert.ValidCSRPath(r.CSRPath) {
		return errors.New("请选择本机的 .csr 新文件")
	}
	if !a.write.TryLock() {
		return errBusy
	}
	defer a.write.Unlock()
	tx, err := a.beginJournal(ctx)
	if err != nil {
		return err
	}
	defer tx.close()
	if err := ctx.Err(); err != nil {
		return err
	}
	c, _ := a.snapshot()
	fresh := r.OperationID == ""
	index := 0
	if fresh {
		names, err := deploy.RequestNames(r.CSRNames)
		if err != nil {
			return err
		}
		e := deploy.Enrollment{ID: uuid.New().String(), Names: names, At: time.Now()}
		c.Enrollments = append([]deploy.Enrollment{e}, c.Enrollments...)
		if err := a.commit(c, ""); err != nil {
			return err
		}
		c, _ = a.snapshot()
	} else {
		index = slices.IndexFunc(c.Enrollments, func(e deploy.Enrollment) bool { return e.ID == r.OperationID })
		if index < 0 || r.CSRNames != "" {
			return errors.New("原申请已结束，请刷新本机证书")
		}
	}
	e := c.Enrollments[index]
	if len(e.CSR) == 0 {
		e.CSR, err = m.SignEnrollment(ctx, e, fresh)
		if err != nil {
			return err
		}
		if _, err = e.Request(); err != nil {
			return err
		}
		c.Enrollments[index] = e
		if err = a.commit(c, "本机证书 · 已生成 CSR · "+e.ID); err != nil {
			return err
		}
	}
	if err = m.CheckEnrollment(ctx, e); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = convert.SaveCSR(r.CSRPath, e); err != nil {
		return errors.Join(err, errors.New("申请已保存，可在本机证书中重新导出"))
	}
	return nil
}

// prepareIssued 只使用当前管理员保存的公开 CSR，签发文件不携带任何本机密钥定位信息。
func (a *Agent) prepareIssued(ctx context.Context, j convert.Job) (*ImportPlan, error) {
	m, ok := a.Machine.(enrollmentMachine)
	if !ok || a.storeName() != "My" || j.Mode != convert.ImportPublic || j.Cloud.Key != "" || j.Key != "" || j.Output != "" || j.PublicDER != nil {
		return nil, errors.New("请选择本机 CSR 和签发的公开证书链")
	}
	c, _ := a.snapshot()
	for _, e := range c.Enrollments {
		if e.ID != j.EnrollmentID {
			continue
		}
		bundle, err := convert.PrepareIssued(ctx, j.Source, e, nil)
		if err != nil {
			return nil, err
		}
		if err = m.CheckEnrollment(ctx, e); err != nil {
			return nil, err
		}
		return a.stageImport(ctx, bundle, "", 0, &e)
	}
	return nil, errors.New("证书请求已处理或当前账号不可用")
}

// installIssued 在整机锁内校验当前申请，保留失败现场，补记成功前不移除申请条目。
func (a *Agent) installIssued(ctx context.Context, c Config, id string, data *importPayload) error {
	m, ok := a.Machine.(enrollmentMachine)
	index := slices.IndexFunc(c.Enrollments, func(e deploy.Enrollment) bool { return e.ID == id })
	if !ok || index < 0 || data.enrollment.ID != id || !bytes.Equal(c.Enrollments[index].CSR, data.enrollment.CSR) {
		return errors.New("本机申请已变化，请刷新后重新核对")
	}
	if err := m.InstallIssued(ctx, c.Enrollments[index], data.bundle, data.upgrade, data.recordOnly); err != nil {
		return err
	}
	c.Enrollments = slices.Delete(c.Enrollments, index, index+1)
	cert := deploy.Identity{Store: "My", Hash: data.bundle.Hash}
	c.remember(cert, "", time.Now())
	if err := a.commit(c, "本机证书 · 已安装 CSR 签发结果 · "+cert.Hash); err != nil {
		return errStoreRecord
	}
	return nil
}
