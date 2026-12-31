// Package management 提供与桌面共用部署执行器的无界面 JSON 命令。
package management

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/https-cert/deploy/native/internal/agent"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	"github.com/https-cert/deploy/native/internal/platform"
)

// 退出码用于 Windows 计划任务或远程管理程序，避免依赖中文文案解析状态。
const (
	success     = 0
	badInput    = 2
	permission  = 3
	unhealthy   = 4
	failed      = 5
	partial     = 6
	unsupported = 7
)

// response 显式限制输出范围。配置、原始错误、请求体和证书 DER 均不进入命令响应。
type response struct {
	Code    int    `json:"code"`            // Code 与进程退出码一致。
	Version string `json:"version"`         // Version 来自当前桌面发行配置。
	Error   string `json:"error,omitempty"` // Error 为可供管理员处理的脱敏原因。
	Data    any    `json:"data,omitempty"`  // Data 仅携带该命令可读取的结果。
}

// health 同时表示服务、通道与设备开关。空的运行状态表示采样缺失或过期。
type health struct {
	Enabled bool                `json:"enabled"`           // Enabled 为当前 Windows 账号的服务登记。
	Running bool                `json:"running"`           // Running 为服务管理器中的真实进程状态。
	Version string              `json:"serviceVersion"`    // Version 是后台程序的登记版本。
	Problem string              `json:"problem,omitempty"` // Problem 是固定的服务维护提示。
	Runtime agent.RuntimeStatus `json:"runtime"`           // Runtime 来自最近一次实际接单进程的采样。
}

// input 只允许从有界的标准输入接收参数。未知字段和重复字段必须失败。
type input struct {
	AccessKey string                   `json:"accessKey"` // AccessKey 仅给 connect 使用。
	Path      string                   `json:"path"`      // Path 为诊断包的完整新路径。
	Target    string                   `json:"target"`    // Target 是 store 或清单中的 IIS 稳定标识。
	Current   string                   `json:"current"`   // Current 固定管理员预览的旧指纹。
	CertKey   string                   `json:"certKey"`   // CertKey 只用于本次手动下载和部署。
	Operation string                   `json:"operation"` // Operation 为选定的恢复记录或回退操作。
	Items     []deploy.Identity        `json:"items"`     // Items 按证书库和完整指纹选择，不允许按域名匹配。
	Window    *agent.MaintenanceWindow `json:"window"`    // Window 为本机接受新云端任务的时间段。
}

// commands 将对外命令名映射到可通过本机执行器调用的固定操作。
var commands = map[string]string{
	"renewal-check":    "renewal-check",
	"assess":           "assess",
	"endpoint-preview": "endpoint-preview", "endpoint-authorize": "endpoint-authorize", "endpoint-apply": "endpoint-apply",
	"endpoint-revoke": "endpoint-revoke", "endpoint-list": "endpoint-list",
	"audit": "audit", "close": "closeDeployment",
	"status": "status", "health": "status", "inventory": "local", "diagnose": "diagnose", "export": "export",
	"service-enable": "enableStartup", "service-disable": "disableStartup", "service-repair": "repairStartup",
	"migrate": "migrate", "connect": "connect", "grant": "allow", "revoke": "deny", "window": "maintenance",
	"deploy": "deploy", "deploy-local": "deployInstalled", "pending": "local", "review": "reviewDeployment",
	"batch-check": "batchCheck", "batch-retain": "batchRetain", "batch-adopt": "batchAdopt", "batch-remove": "batchRemove",
}

// Run 在窗口初始化前解析命令。只有需要参数的命令读取标准输入。
func Run(ctx context.Context, version string, args []string, in io.Reader, out io.Writer) int {
	return dispatch(ctx, version, args, in, out, platform.OpenManagement)
}

// dispatch 可在内存中验证接管行为与响应，任何路径都只输出一份 JSON。
func dispatch(ctx context.Context, version string, args []string, in io.Reader, out io.Writer, open func(string, bool) (*agent.Agent, error)) int {
	reply := response{Version: version}
	// emit 即使上游操作已完成，也会将输出管道断开的情况作为错误退出。
	emit := func(code int, reason string) int {
		reply.Code, reply.Error = code, reason
		if err := json.MarshalWrite(out, reply); err != nil {
			return failed
		}
		if _, err := io.WriteString(out, "\n"); err != nil {
			return failed
		}
		return code
	}
	if len(args) == 1 && args[0] == "help" {
		reply.Data = slices.Sorted(maps.Keys(commands))
		return emit(success, "")
	}
	if len(args) != 1 || commands[args[0]] == "" {
		return emit(badInput, "请选择一个有效的管理命令，参数通过标准输入的 JSON 提供")
	}
	name := args[0]
	if name == "renewal-check" {
		var input deploy.RenewalRequest
		if decodeInput(in, &input) != nil {
			return emit(badInput, "续签评估参数无效")
		}
		plan, err := input.Assess(time.Now().UTC())
		if err != nil {
			return emit(badInput, err.Error())
		}
		reply.Data = plan
		if len(plan.Blocked) > 0 {
			return emit(unhealthy, "独立续签条件未满足")
		}
		return emit(success, "")
	}
	var assessment deploy.AssessmentRequest
	if name == "assess" {
		if decodeInput(in, &assessment) != nil {
			return emit(badInput, "评估参数无效")
		}
		var err error
		if assessment, err = assessment.Normalize(); err != nil {
			return emit(badInput, err.Error())
		}
	}
	var endpoint agent.EndpointRequest
	if strings.HasPrefix(name, "endpoint-") {
		if name != "endpoint-list" && (decodeInput(in, &endpoint) != nil || !validEndpointInput(name, endpoint)) {
			return emit(badInput, "本机服务参数无效")
		}
		endpoint.Action = name
	}
	req, selection, path, err := parseCommand(name, in)
	if err != nil {
		return emit(badInput, err.Error())
	}
	observer := name == "assess" || name == "endpoint-preview" || name == "audit" || name == "status" || name == "health" || name == "inventory" || name == "diagnose" || name == "export"
	a, err := open(version, observer)
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		return emit(unsupported, "此管理命令仅支持 Windows")
	case errors.Is(err, os.ErrPermission):
		return emit(permission, "请以管理员身份运行此命令")
	case err != nil:
		return emit(failed, "无法打开本机配置或服务，请检查当前账号、版本和正在运行的窗口")
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if name == "assess" {
		if a.Handle(ctx, agent.Request{Action: "status"}).ReadOnly {
			return emit(permission, "请以管理员身份核对本机配置")
		}
		reader, ok := a.Machine.(interface {
			// AssessTarget 调用系统只读检查，不能申请或执行新授权。
			AssessTarget(context.Context, deploy.AssessmentRequest) (deploy.TargetAssessment, error)
		})
		if !ok {
			return emit(unsupported, "当前系统缺少本机评估接口")
		}
		report, err := reader.AssessTarget(ctx, assessment)
		if err != nil {
			return emit(failed, err.Error())
		}
		reply.Data = report
		if len(report.Blocked) > 0 {
			return emit(unhealthy, "目标存在阻断项")
		}
		return emit(success, "")
	}
	if endpoint.Action != "" {
		if a.Handle(ctx, agent.Request{Action: "status"}).ReadOnly {
			return emit(permission, "请以管理员身份核对服务")
		}
		plans, err := a.ManageEndpoint(ctx, endpoint)
		reply.Data = plans
		if err != nil {
			return emit(failed, err.Error())
		}
		return emit(success, "")
	}
	if name == "diagnose" || name == "export" {
		report := a.Diagnose(ctx)
		if name == "diagnose" {
			reply.Data = report.Text()
		} else if report.Save(path) != nil {
			return emit(failed, "诊断包保存失败，请检查目录权限并使用新文件名")
		}
		return emit(success, "")
	}
	if len(selection) > 0 {
		s := a.Handle(ctx, agent.Request{Action: "local"})
		if s.Error != "" || s.Local == nil || s.Local.Problem != "" || s.ProtectionError != "" {
			return emit(failed, "无法完整核对机器证书库或恢复记录")
		}
		selected, err := selectCopies(s.Local.Items, selection)
		if err != nil {
			return emit(badInput, err.Error())
		}
		if name == "deploy-local" {
			req.Installed = &selected[0]
		} else {
			req.Batch = selected
		}
	}
	s := a.Handle(ctx, req)
	if s.Error != "" {
		return emit(failed, s.Error)
	}
	if s.StoreWarning != "" {
		return emit(partial, s.StoreWarning)
	}
	switch name {
	case "status", "health":
		reply.Data = health{Enabled: s.StartupEnabled, Running: s.ServiceRunning, Version: s.StartupVersion, Problem: s.StartupProblem, Runtime: s.Runtime}
		if name == "health" {
			switch {
			case !s.StartupEnabled || !s.ServiceRunning || s.StartupProblem != "":
				return emit(unhealthy, "开机服务未就绪")
			case !s.Runtime.Fresh(time.Now()) || !s.Runtime.Connected:
				return emit(unhealthy, "接单方通信状态未知或通道离线")
			case s.Runtime.DeviceDisabled:
				return emit(unhealthy, "云端已停用该设备")
			case !s.Runtime.DeviceKnown:
				return emit(unhealthy, "尚未确认云端设备开关")
			}
		}
	case "audit":
		reply.Data = s.Audit
		if s.Audit.Problem != "" {
			return emit(partial, "站点清单不完整")
		}
		if s.Audit.WarningCount > 0 {
			return emit(unhealthy, "本机站点存在待处理项")
		}
	case "inventory":
		if s.Local == nil {
			return emit(failed, "无法获取本机清单")
		}
		certs := slices.Clone(s.Local.Items)
		for i := range certs {
			certs[i].DER = nil
		}
		reply.Data = map[string]any{"certificates": certs, "bindings": s.Sites, "referenceProblem": s.ReferenceProblem, "admin": !s.ReadOnly}
		if s.Local.Problem != "" || s.ReferenceProblem != "" || !s.ReadOnly && s.Local.IIS && !s.Local.Administration {
			return emit(partial, "证书库或外部引用未完整读取")
		}
	case "pending":
		if s.ProtectionError != "" {
			return emit(failed, s.ProtectionError)
		}
		reply.Data = s.Pending
	case "batch-check", "batch-retain", "batch-adopt", "batch-remove":
		reply.Data = s.Batch
		if len(s.Batch) != len(selection) || slices.ContainsFunc(s.Batch, func(r agent.CertificateOutcome) bool { return !r.Done }) {
			return emit(partial, "请核对逐项结果")
		}
	case "service-enable", "service-disable", "service-repair":
		reply.Data = map[string]any{"enabled": s.StartupEnabled, "running": s.ServiceRunning, "serviceVersion": s.StartupVersion}
		if s.StartupProblem != "" {
			return emit(unhealthy, s.StartupProblem)
		}
	case "connect", "migrate":
		reply.Data = map[string]any{"clientId": s.ID}
	}
	return emit(success, "")
}

// validEndpointInput 每个操作只接受对应字段，禁止把新的选择器夹在已有授权中。
func validEndpointInput(name string, request agent.EndpointRequest) bool {
	switch name {
	case "endpoint-apply", "endpoint-revoke":
		return request.Authorization != "" && request.Service == (deploy.Endpoint{}) && request.Next == (deploy.Identity{}) && request.Confirmation == ""
	case "endpoint-preview", "endpoint-authorize":
		_, err := request.Service.Normalize()
		hash, parseErr := hex.DecodeString(request.Next.Hash)
		return err == nil && parseErr == nil && len(hash) == 20 && (request.Next.Store == "My" || request.Next.Store == "WebHosting") && request.Authorization == "" && (name == "endpoint-authorize") == (request.Confirmation != "")
	}
	return false
}

// decodeInput 限制读取量，拒绝未知成员和重复字段。解析错误仅由调用方返回通用提示。
func decodeInput(reader io.Reader, out any) error {
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit {
		return errors.New("无法读取标准输入")
	}
	return json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), out, json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true))
}

// parseCommand 对未识别的参数不回显原文，防止误把凭据、证书或文件内容写入流水线日志。
func parseCommand(name string, reader io.Reader) (agent.Request, []deploy.Identity, string, error) {
	req := agent.Request{Action: commands[name]}
	if name == "assess" || strings.HasPrefix(name, "endpoint-") {
		return req, nil, "", nil
	}
	switch name {
	case "status", "health", "inventory", "audit", "pending", "diagnose", "service-enable", "service-disable", "service-repair", "migrate":
		return req, nil, "", nil
	}
	var in input
	if decodeInput(reader, &in) != nil {
		return req, nil, "", errors.New("标准输入必须为有效的 JSON 参数")
	}
	if in.AccessKey != "" && name != "connect" {
		return req, nil, "", errors.New("只有 connect 接收访问凭据")
	}
	switch name {
	case "connect":
		if strings.TrimSpace(in.AccessKey) == "" {
			return req, nil, "", errors.New("缺少访问凭据")
		}
		req.Key = in.AccessKey
	case "export":
		if !filepath.IsAbs(in.Path) || !strings.EqualFold(filepath.Ext(in.Path), ".zip") {
			return req, nil, "", errors.New("请指定诊断包的绝对 ZIP 路径")
		}
		return req, nil, in.Path, nil
	case "grant", "revoke", "deploy", "deploy-local":
		req.Target = openapi.Target{Kind: "iis", Ref: in.Target}
		if in.Target == "store" {
			req.Target = openapi.Target{Kind: "store"}
		}
		if req.Target.LocalRef() == "" || name != "revoke" && in.Target != "store" && !validFingerprint(in.Current) {
			return req, nil, "", errors.New("需要有效目标以及预览时的 IIS 指纹")
		}
		req.Hash = strings.ToUpper(in.Current)
		if name == "deploy" {
			if !openapi.ValidKey(in.CertKey) {
				return req, nil, "", errors.New("请选择云端证书")
			}
			req.CertKey = in.CertKey
		}
		if name == "deploy-local" {
			if in.Target == "store" || len(in.Items) != 1 {
				return req, nil, "", errors.New("请选择一个绑定及一个本机证书版本")
			}
			req.OperationID = in.Operation
			return req, in.Items, "", nil
		}
	case "review", "close":
		if name == "close" {
			if !validFingerprint(in.Current) {
				return req, nil, "", errors.New("需要待核验操作的目标证书指纹")
			}
			req.Hash = strings.ToUpper(in.Current)
		}
		if in.Operation == "" {
			return req, nil, "", errors.New("请选择待核验的操作")
		}
		req.OperationID = in.Operation
	case "window":
		if in.Window == nil || !in.Window.Valid() {
			return req, nil, "", errors.New("维护时段参数无效")
		}
		req.Window = *in.Window
	case "batch-check", "batch-retain", "batch-adopt", "batch-remove":
		if len(in.Items) == 0 || len(in.Items) > 512 {
			return req, nil, "", errors.New("请逐项指定 1 至 512 个证书副本")
		}
		return req, in.Items, "", nil
	}
	return req, nil, "", nil
}

// validFingerprint 限定系统证书属性所用的 20 字节 SHA-1 指纹。
func validFingerprint(value string) bool {
	_, err := hex.DecodeString(value)
	return len(value) == 40 && err == nil
}

// selectCopies 在任何写入前先完成整批定位，重复或已消失的条目需要重新预览。
func selectCopies(inventory []deploy.LocalCertificate, ids []deploy.Identity) ([]deploy.LocalCertificate, error) {
	seen := map[deploy.Identity]bool{}
	var selected []deploy.LocalCertificate
	for _, id := range ids {
		if !validFingerprint(id.Hash) || !strings.EqualFold(id.Store, "My") && !strings.EqualFold(id.Store, "WebHosting") {
			return nil, errors.New("需要有效的证书库与完整指纹")
		}
		i := slices.IndexFunc(inventory, func(c deploy.LocalCertificate) bool { return c.ID.Equal(id) })
		if i < 0 || seen[inventory[i].ID] {
			return nil, errors.New("清单中缺少所选证书或存在重复项")
		}
		seen[inventory[i].ID] = true
		selected = append(selected, inventory[i])
	}
	return selected, nil
}
