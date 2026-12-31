package deploy

import (
	"context"
	"crypto/sha1" // 仅复核 Windows 用来定位证书的现有系统指纹。
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/openapi"
)

const (
	RollbackTimeout = 35 * time.Second // RollbackTimeout 与云端回包预算独立，外部取消后仍可使用。
	switchReserve   = 30 * time.Second // switchReserve 给提交、握手和新快照留出时间。
	PhasePrepared   = "prepared"       // PhasePrepared 表示尚未尝试写入正式绑定。
	PhaseSwitch     = "switching"      // PhaseSwitch 表示正式切换可能已经生效。
	PhaseRollback   = "rollback"       // PhaseRollback 表示已计划切回已确认的旧证书。
)

var (
	ErrIISUnconfirmed = errors.New("无法确认绑定最终状态，已保留新旧证书")
	ErrIISConflict    = errors.New("绑定已被更改或删除，请人工核对")
	ErrRestored       = errors.New("已恢复原绑定并核实 TLS")
	ErrStopped        = errors.New("站点已停止或运行状态未知，等待重新核验")
	ErrCommitAttempt  = errors.New("IIS 已尝试提交但未能确认写入")
	ErrNoFingerprint  = errors.New("绑定的证书指纹为空，请核对 IIS 和 HTTP.sys")
	ErrKeyUnavailable = errors.New("绑定证书或私钥不可用，请检查计算机证书库")
)

// BindingObservation 保留不可写目标的原始现场，读取失败时由调用方保留恢复记录。
type BindingObservation struct {
	Binding Binding // Binding 包含原始绑定、状态和当前指纹。
	Problem error   // Problem 区分不可写、临时停止和目标冲突。
}

// Observe 仅查询，不允许通过恢复接口放宽正常部署的准入条件。
func Observe(ctx context.Context, m Machine, ref string) BindingObservation {
	return observe(ctx, m, ref, nil)
}

// observe 只在本次 IIS 提交失败的回滚过程中，允许用预写快照补足空注册丢失的库名。
func observe(ctx context.Context, m Machine, ref string, original *Binding) BindingObservation {
	items, err := m.List(ctx)
	if err != nil {
		return BindingObservation{Problem: err}
	}
	if original != nil {
		for i := range items {
			b := &items[i]
			// 库名参与稳定引用计算。明确存在的库名、证书或其他监听器绝不能被快照替换。
			if b.SiteID == original.SiteID && b.Info == original.Info && b.Flags == original.Flags &&
				b.Store == "" && b.KeyState == "empty" && b.Hash == "" && b.BoundHash == "" {
				b.Store = original.Store
			}
		}
	}
	var match *Binding
	for _, b := range Inventory(items) {
		if b.Ref != ref {
			continue
		}
		if match != nil {
			return BindingObservation{Problem: ErrIISConflict}
		}
		match = &b
	}
	if match == nil {
		return BindingObservation{Problem: ErrIISConflict}
	}
	b := *match
	switch {
	case b.Shared || b.Flags&2 != 0 || b.Host == "" || (b.BoundHash != "" && b.Hash != "" && b.BoundHash != b.Hash):
		err = ErrIISConflict
	case b.State != "Started":
		err = ErrStopped
	case b.Hash == "" && b.BoundHash == "":
		err = ErrNoFingerprint
	case b.Hash == "":
		err = ErrKeyUnavailable
	case b.Reason != "":
		err = errors.New(b.Reason)
	}
	return BindingObservation{Binding: b, Problem: err}
}

// Find 仅返回唯一且允许变更的绑定，恢复时应使用 Observe 读取异常状态。
func Find(ctx context.Context, m Machine, ref string) (Binding, error) {
	obs := Observe(ctx, m, ref)
	if obs.Problem != nil {
		return Binding{}, obs.Problem
	}
	return obs.Binding, nil
}

// SameBinding 比较实际监听器、证书库和 SSL 标志，明确忽略将被替换的证书指纹。
func SameBinding(before, now Binding) bool {
	return before.Service == now.Service && before.Policy == now.Policy && before.Ref != "" && before.Ref == now.Ref && before.SiteID == now.SiteID && before.Info == now.Info && before.Flags == now.Flags && before.Host == now.Host && before.IP == now.IP && before.Port == now.Port && strings.EqualFold(before.Store, now.Store)
}

// checkCurrent 在系统调用之间重新取快照，避免把外部写入误记为本次结果。
func checkCurrent(ctx context.Context, m Machine, want Binding) error {
	now, err := Find(ctx, m, want.Ref)
	if err != nil {
		return err
	}
	if !SameBinding(want, now) || !strings.EqualFold(want.Hash, now.Hash) {
		return ErrIISConflict
	}
	return nil
}

// chainMachine 只对显式指定中间链的 IIS 任务执行精确路径比较。
type chainMachine interface {
	// VerifyChain 比较握手送达的叶和中间证书。
	VerifyChain(context.Context, Binding, []byte, []string) error
	// EnsureIssuers 只补齐可信中间证书，不重新导入私钥。
	EnsureIssuers(context.Context, *Bundle) error
}

// Confirm 同时要求真实握手和随后取得的新快照匹配，失败时保留具体故障类型。
func Confirm(ctx context.Context, m Machine, want Binding, leaf []byte, issuers ...string) error {
	var verify error
	if len(issuers) > 0 {
		cm, ok := m.(chainMachine)
		if !ok {
			return errors.New("无法核对目标中间证书")
		}
		verify = cm.VerifyChain(ctx, want, leaf, issuers)
	} else {
		verify = m.Verify(ctx, want, leaf)
	}
	if err := checkCurrent(ctx, m, want); err != nil {
		return err
	}
	return verify
}

// Checkpoint 在首次写入、切换、回滚之前同步保存意图，失败时不执行该步骤。
type Checkpoint func(phase string, before Binding, next Identity) error

// Deploy 只消费已经验证过的材料，调用者在网络请求结束后持有机器锁和账号锁。
func Deploy(ctx context.Context, m Machine, target openapi.Target, bundle *Bundle, expectedHash string, stage Checkpoint) (Identity, error) {
	return apply(ctx, m, target.LocalRef(), bundle, expectedHash, stage, nil)
}

// installedMachine 复核已有副本的公开证书、私钥关联和系统信任，不需要导出或重新导入密钥。
type installedMachine interface {
	// CheckInstalled 必须读取当前机器证书库并校验目标主机名与证书用途。
	CheckInstalled(context.Context, Binding, LocalCertificate) error
}

// DeployInstalled 将管理员明确选择的本机副本用于现有绑定，历史回退同样要求验链和回读。
func DeployInstalled(ctx context.Context, m Machine, target openapi.Target, cert LocalCertificate, expectedHash string, stage Checkpoint) (Identity, error) {
	if target.Kind != "iis" {
		return Identity{}, errors.New("请选择已有的 IIS 绑定")
	}
	return deployCopy(ctx, m, target.LocalRef(), cert, expectedHash, stage)
}

// DeployEndpoint 只接受管理员在预览时核对过的本机服务，云端 selector 没有此调用路径。
func DeployEndpoint(ctx context.Context, m Machine, approved Binding, cert LocalCertificate, stage Checkpoint) (Identity, error) {
	if !approved.Service.Matches(approved) || approved.Ref == "" || approved.Hash == "" {
		return Identity{}, ErrIISConflict
	}
	return deployCopy(ctx, m, approved.Ref, cert, approved.Hash, stage)
}

// deployCopy 核对证书库中的公开材料和用途，写入前还要重新确认目标服务及私钥。
func deployCopy(ctx context.Context, m Machine, ref string, cert LocalCertificate, expectedHash string, stage Checkpoint) (Identity, error) {
	if !cert.Website || !cert.HasKey || !strings.EqualFold(cert.ID.Store, "My") && !strings.EqualFold(cert.ID.Store, "WebHosting") {
		return Identity{}, errors.New("请在个人或 WebHosting 证书库中选择带私钥的网站证书")
	}
	leaf, err := x509.ParseCertificate(cert.DER)
	if err != nil || !websiteLeaf(leaf) || !strings.EqualFold(fmt.Sprintf("%X", sha1.Sum(cert.DER)), cert.ID.Hash) {
		return Identity{}, errors.New("本机证书与预览不一致，请刷新")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return Identity{}, errors.New("本机证书已过期或尚未生效，请更换版本")
	}
	return apply(ctx, m, ref, &Bundle{Leaf: leaf, Hash: strings.ToUpper(cert.ID.Hash)}, expectedHash, stage, &cert)
}

// bindingKeyChecker 允许 Windows 在导入前核实回滚副本的机器私钥，证书属性本身无法证明可读取。
type bindingKeyChecker interface {
	// CheckBindingKey 只检查机器密钥关联，不要求旧证书尚在有效期内。
	CheckBindingKey(context.Context, Identity) error
}

// trialMachine 可在持有整机锁时试用机器私钥和临时端口。平台须自行核对试绑启用条件。
type trialMachine interface {
	// Trial 失败时必须保留原绑定，不能使用正式站点代替预检。
	Trial(context.Context, Identity, []byte) error
}

// apply 让下载材料与已有副本共用同一份绑定复核、持久化时序、握手及回滚逻辑。
func apply(ctx context.Context, m Machine, ref string, bundle *Bundle, expectedHash string, stage Checkpoint, installed *LocalCertificate) (Identity, error) {
	if ref == "" || bundle == nil || bundle.Leaf == nil || stage == nil {
		return Identity{}, errors.New("部署参数不完整")
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	b := Binding{Store: "My"}
	if ref != "store" {
		var err error
		if b, err = Find(ctx, m, ref); err != nil {
			return Identity{}, err
		}
		if expectedHash == "" || !strings.EqualFold(b.Hash, expectedHash) {
			return Identity{}, ErrIISConflict
		}
		if bundle.Leaf.VerifyHostname(b.Host) != nil {
			return Identity{}, errors.New("证书未覆盖绑定的主机名")
		}
		// 站点的显式 IP 可能已从网卡移除。写入前复用握手的本机地址校验，避免切换后才发现无法核实。
		if b.Service.Kind == "" {
			if _, _, err := localListener(b, nil); err != nil {
				return Identity{}, err
			}
			if machine, ok := m.(bindingKeyChecker); ok {
				if err := machine.CheckBindingKey(ctx, Identity{Store: b.Store, Hash: b.Hash}); err != nil {
					return Identity{}, fmt.Errorf("无法核实原 IIS 证书的机器私钥: %w", err)
				}
			}
		}
	}
	next := Identity{Store: b.Store, Hash: bundle.Hash}
	if installed != nil {
		checker, ok := m.(installedMachine)
		if !ok || !next.Equal(installed.ID) || strings.EqualFold(b.Hash, bundle.Hash) {
			return Identity{}, errors.New("请确认副本与原绑定在同一证书库，且为不同的证书版本")
		}
		if err := checker.CheckInstalled(ctx, b, *installed); err != nil {
			return Identity{}, err
		}
	}
	if err := stage(PhasePrepared, b, next); err != nil {
		return Identity{}, err
	}
	if b.Hash == bundle.Hash {
		if len(bundle.Chain) > 0 {
			cm, ok := m.(chainMachine)
			if !ok {
				return Identity{}, errors.New("无法核对中间证书存储")
			}
			if err := cm.EnsureIssuers(ctx, bundle); err != nil {
				return Identity{}, err
			}
		}
		return next, Confirm(ctx, m, b, bundle.Leaf.Raw, bundle.Issuers...)
	}
	if installed == nil {
		if err := m.Import(ctx, b.Store, bundle); err != nil {
			return Identity{}, err
		}
	}
	if ref == "store" {
		return next, nil
	}
	if tester, ok := m.(trialMachine); ok {
		work, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := tester.Trial(work, next, bundle.Leaf.Raw)
		if err == nil {
			err = work.Err()
		}
		cancel()
		if err != nil {
			return Identity{}, fmt.Errorf("绑定切换前检查失败: %w", err)
		}
	}
	if err := checkCurrent(ctx, m, b); err != nil {
		return Identity{}, err
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < switchReserve {
		return Identity{}, fmt.Errorf("剩余时间不足，尚未切换绑定: %w", context.DeadlineExceeded)
	}
	if err := stage(PhaseSwitch, b, next); err != nil {
		return Identity{}, err
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	err := m.Switch(ctx, b, bundle.Hash)
	if err == nil {
		want := b
		want.Hash, want.BoundHash = bundle.Hash, bundle.Hash
		err = Confirm(ctx, m, want, bundle.Leaf.Raw, bundle.Issuers...)
	}
	if err == nil {
		return next, nil
	}
	if errors.Is(err, ErrIISConflict) || errors.Is(err, ErrChainPath) {
		return Identity{}, err
	}
	return Identity{}, rollback(ctx, m, b, next, err, stage)
}

// rollback 仅处理本次写入的值。空指纹必须有同一次提交已经开始的明确证据，重启后绝不走此函数。
func rollback(parent context.Context, m Machine, b Binding, next Identity, cause error, stage Checkpoint) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), RollbackTimeout)
	defer cancel()
	var original *Binding
	if b.Service.Kind == "" && errors.Is(cause, ErrCommitAttempt) {
		original = &b
	}
	obs := observe(ctx, m, b.Ref, original)
	current := obs.Binding
	// 注册和指纹同时丢失时，站点更名也需要人工核对，避免把复用 ID 的新站点当作原站点。
	empty := original != nil && errors.Is(obs.Problem, ErrNoFingerprint) && current.KeyState == "empty" && current.Site == b.Site
	if obs.Problem != nil && !empty {
		return errors.Join(cause, ErrIISUnconfirmed, obs.Problem)
	}
	if !SameBinding(b, current) {
		return errors.Join(cause, ErrIISConflict)
	}
	if current.Hash != b.Hash {
		if current.Hash != next.Hash && !empty {
			return errors.Join(cause, ErrIISConflict)
		}
		if err := stage(PhaseRollback, b, next); err != nil {
			return errors.Join(cause, ErrIISUnconfirmed, err)
		}
		// 即使写入返回错误也必须回读，调用超时不能说明实际提交失败。
		writeErr := m.Switch(ctx, current, b.Hash)
		if err := checkCurrent(ctx, m, b); err != nil {
			return errors.Join(cause, ErrIISUnconfirmed, writeErr, err)
		}
	}
	if err := Confirm(ctx, m, b, nil); err != nil {
		return errors.Join(cause, ErrIISUnconfirmed, fmt.Errorf("原绑定的 TLS 尚未核实: %w", err))
	}
	return errors.Join(cause, ErrRestored)
}
