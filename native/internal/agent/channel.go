package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/https-cert/deploy/native/internal/deploy"
	"github.com/https-cert/deploy/native/internal/openapi"
	pb "github.com/https-cert/deploy/pb/deployPB"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	iis      = pb.DeploymentType_DEPLOYMENT_TYPE_ANSSL_CLI_IIS_WEBSITE_CERT
	store    = pb.DeploymentType_DEPLOYMENT_TYPE_ANSSL_CLI_WINDOWS_STORE_CERT
	local    = pb.Provider_PROVIDER_ANSSL_CLI
	endpoint = "wss://anssl.cn/deploy/v2/ws"
)

// setStatus 发布服务端已确认的连接状态。
func (a *Agent) setStatus(online bool, status string) {
	a.mu.Lock()
	a.online = online
	if online {
		a.contact = time.Now()
	}
	a.status = status
	a.mu.Unlock()
}

// Run 在断线后指数退避，彻底退出或更换 Access Key 时立即取消旧连接。
func (a *Agent) Run(ctx context.Context) {
	if a.Observer {
		return
	}
	if _, ok := a.Machine.(fileMachine); ok {
		// 文件平台使用本机规则与 OpenAPI，不能向服务端注册为 Windows 设备。
		a.runFileChecks(ctx)
		return
	}
	if a.elevated {
		a.retryRecords(ctx)
		maintenance, stop := context.WithCancel(ctx)
		var background sync.WaitGroup
		background.Go(func() { a.monitorRecords(maintenance) })
		background.Go(func() { a.monitorSites(maintenance) })
		if a.PublishStatus != nil {
			background.Go(func() { a.monitorRuntime(maintenance) })
		}
		defer func() { stop(); background.Wait() }()
	}
	a.runChannel(ctx, endpoint)
}

// runChannel 在交接期间保持唯一连接和读循环，避免已经写入 IIS 的任务因取消而回滚。
func (a *Agent) runChannel(ctx context.Context, base string) {
	delay := time.Second
	for ctx.Err() == nil {
		select {
		case <-a.Handoff:
			return
		default:
		}
		c, _ := a.snapshot()
		if c.Key == "" {
			a.setStatus(false, "尚未配置 Access Key")
			select {
			case <-ctx.Done():
				return
			case <-a.Handoff:
				return
			case <-a.reload:
				continue
			}
		}
		start := time.Now()
		a.setStatus(false, "正在连接 ANSSL")
		session, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); _ = a.session(session, c, base) }()
		reconnect := false
		select {
		case <-ctx.Done():
		case <-a.Handoff:
			// 与接单操作持同一把锁，确保 Wait 开始后不会再向空计数器 Add。
			a.mu.Lock()
			a.draining = true
			a.mu.Unlock()
			a.inflight.Wait()
			stop()
			<-done
			return
		case <-a.reload:
			reconnect = true
		case <-done:
		}
		stop()
		<-done
		if reconnect {
			delay = time.Second
			continue
		}
		if time.Since(start) > time.Minute {
			delay = time.Second
		}
		a.setStatus(false, fmt.Sprintf("连接已断开，%s 后重试", delay))
		select {
		case <-ctx.Done():
			return
		case <-a.Handoff:
			return
		case <-a.reload:
		case <-time.After(delay):
			delay = min(60*time.Second, delay*2)
		}
	}
}

// acceptRequest 在启动协程之前登记请求。接管信号已到但控制协程尚未调度时也不再接单。
func (a *Agent) acceptRequest() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-a.Handoff:
		return false
	default:
	}
	if a.draining {
		return false
	}
	a.inflight.Add(1)
	return true
}

// registration 只声明 Windows 已实现的两项能力，不在心跳中上传网站清单。
func (a *Agent) registration() *pb.DeploymentRegisterV2 {
	host, _ := os.Hostname()
	features := []string{"windows-desktop", "openapi-cert-v1"}
	if a.elevated {
		features = append(features, openapi.ReceiptFeature)
	}
	return &pb.DeploymentRegisterV2{ProtocolVersion: 2, ClientVersion: a.Version, Features: features, Os: "windows", Arch: runtime.GOARCH, Hostname: host, Capabilities: []*pb.DeploymentCapability{a.capability(iis), a.capability(store)}}
}

// capability 为资源发现响应和注册使用相同的目标模式。
func (a *Agent) capability(kind pb.DeploymentType) *pb.DeploymentCapability {
	mode := pb.DeploymentTargetMode_DEPLOYMENT_TARGET_MODE_NONE
	if kind == iis {
		mode = pb.DeploymentTargetMode_DEPLOYMENT_TARGET_MODE_REQUIRED
	}
	status := pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_READY
	if !a.elevated {
		status = pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_PERMISSION_DENIED
	}
	return &pb.DeploymentCapability{Provider: local, DeploymentType: kind, TargetMode: mode, SupportsTest: a.elevated, SupportsManualExecute: a.elevated, ResourceStatus: status}
}

// session 使用握手头鉴权，连接建立后的消息不再重复发送密钥。
func (a *Agent) session(parent context.Context, c Config, base string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	handshake, end := context.WithTimeout(ctx, 20*time.Second)
	conn, res, err := websocket.Dial(handshake, base+"?clientId="+url.QueryEscape(c.ID), &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.Key}}, HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}})
	end()
	a.mu.Lock()
	if a.config.ID == c.ID && a.config.Key == c.Key && a.config.AccountScope == c.AccountScope {
		a.channelCheck = classifyConnection(res, err, time.Now())
	}
	a.mu.Unlock()
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	send := func(msg *pb.DeploymentRequest) error {
		msg.ClientId = c.ID
		payload, e := protojson.Marshal(msg)
		if e != nil {
			return e
		}
		write, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		return conn.Write(write, websocket.MessageText, payload)
	}
	if err = send(&pb.DeploymentRequest{Data: &pb.DeploymentRequest_Register{Register: a.registration()}}); err != nil {
		return err
	}
	read := func(t context.Context) (*pb.DeploymentResponse, error) {
		_, data, e := conn.Read(t)
		if e != nil {
			return nil, e
		}
		msg := new(pb.DeploymentResponse)
		if e = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, msg); e != nil || msg.GetClientId() != c.ID {
			return nil, errors.New("部署响应无效")
		}
		return msg, nil
	}
	ack, stop := context.WithTimeout(ctx, 20*time.Second)
	first, err := read(ack)
	stop()
	if err != nil || first.GetRegister().GetProtocolVersion() != 2 {
		return errors.New("部署注册未确认")
	}
	a.setStatus(true, "已连接 ANSSL")
	defer a.setStatus(false, "连接已关闭")
	// 读循环持续处理协议 ping/pong。限制在途管理操作，避免堆积长时间 PowerShell 调用。
	jobs := make(chan struct{}, 4)
	var active sync.WaitGroup
	defer func() { cancel(); active.Wait() }()
	// 旧服务原样回显 features，必须收到仅服务端发送的确认才使用新回报。
	reports := a.elevated && slices.Contains(first.GetRegister().GetFeatures(), "windows-receipts-ack-v1")
	if reports {
		active.Go(func() { a.monitorReceipts(ctx, c, openapi.New(c.Key)) })
	}
	active.Go(func() {
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				// TCP 写入成功不足以证明对端仍能读取任务，心跳前先核对 pong。
				ping, stop := context.WithTimeout(ctx, 10*time.Second)
				pingErr := conn.Ping(ping)
				stop()
				if pingErr != nil {
					cancel()
					return
				}
				a.communication()
				if send(&pb.DeploymentRequest{Data: &pb.DeploymentRequest_Heartbeat{Heartbeat: &pb.DeploymentHeartbeat{Registration: a.registration()}}}) != nil {
					cancel()
					return
				}
			}
		}
	})
	for {
		msg, err := read(ctx)
		if err != nil {
			return err
		}
		a.communication()
		if msg.RequestId == "" {
			continue
		}
		select {
		case jobs <- struct{}{}:
			if !a.acceptRequest() {
				<-jobs
				if reply := executionReply(msg, errBusy); reply != nil {
					if err := send(reply); err != nil {
						return err
					}
				}
				continue
			}
			active.Go(func() {
				defer a.inflight.Done()
				defer func() { <-jobs }()
				work, stop := context.WithTimeout(ctx, 70*time.Second)
				defer stop()
				reply := a.respond(work, c, msg)
				if reports && reply != nil {
					a.receiptReply(c, msg.GetExecuteRequest(), reply)
				}
				if reply != nil && send(reply) != nil {
					cancel()
				}
			})
		case <-ctx.Done():
			return ctx.Err()
		default:
			// 不在读循环排队等待 PowerShell，避免挤占新请求的执行预算和心跳。
			if reply := executionReply(msg, errBusy); reply != nil {
				if err := send(reply); err != nil {
					return err
				}
			}
		}
	}
}

// discover 按需读取 IIS 并标记未授权、手工改动和不可用资源。
func (a *Agent) discover(ctx context.Context, s *pb.DeploymentSelector, resources bool) *pb.DeploymentCapability {
	cap := a.capability(s.GetDeploymentType())
	if !a.elevated {
		return cap
	}
	c, _ := a.snapshot()
	if s.GetProvider() != local || s.GetDeploymentType() != iis && s.GetDeploymentType() != store {
		cap.ResourceStatus = pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_UNAVAILABLE
		return cap
	}
	if s.GetDeploymentType() == store {
		if _, ok := c.Allowed["store"]; !ok {
			cap.ResourceStatus = pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_PERMISSION_DENIED
		}
		return cap
	}
	if !resources {
		return cap
	}
	items, err := a.Machine.List(ctx)
	if err != nil {
		cap.ResourceStatus = pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_UNAVAILABLE
		return cap
	}
	for _, b := range deploy.Inventory(items) {
		if s.TargetRef != "" && s.TargetRef != b.Ref {
			continue
		}
		status := pb.DeploymentResourceAvailability_DEPLOYMENT_RESOURCE_AVAILABILITY_READY
		if b.Reason == "" && c.Allowed[b.Ref] != b.Hash {
			b.Reason = "请在 Windows 客户端授权此绑定"
		}
		if b.Reason != "" {
			status = pb.DeploymentResourceAvailability_DEPLOYMENT_RESOURCE_AVAILABILITY_DISABLED
		}
		cap.Resources = append(cap.Resources, &pb.DeploymentResource{TargetRef: b.Ref, Label: fmt.Sprintf("%s · %s:%d", b.Site, b.Host, b.Port), Domain: b.Host, Domains: []string{b.Host}, Protocol: "https", Port: uint32(b.Port), Group: b.Site, Status: b.Reason, Availability: status})
	}
	if len(cap.Resources) == 0 {
		cap.ResourceStatus = pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_EMPTY
	}
	return cap
}

// perform 拒绝任意 URL、内联私钥和缺少版本快照的任务。
func (a *Agent) perform(ctx context.Context, c Config, s *pb.DeploymentSelector, r *pb.DeploymentExecuteRequest) error {
	if !a.elevated {
		return errAdmin
	}
	if s.GetProvider() != local || s.GetDeploymentType() != iis && s.GetDeploymentType() != store {
		return errors.New("不支持该能力")
	}
	t := openapi.Target{Kind: "iis", Ref: s.TargetRef}
	if s.DeploymentType == store {
		t.Kind = "store"
	}
	hash, ok := c.Allowed[t.LocalRef()]
	if !ok || t.LocalRef() == "" {
		return errUnauthorized
	}
	if r == nil {
		reader, ok := a.Machine.(inspector)
		if !ok {
			return errors.New("当前机器无法读取计算机证书库")
		}
		info := reader.Inspect(ctx)
		if info.Problem != "" {
			return fmt.Errorf("证书库未能完整读取，%s", info.Problem)
		}
		if t.Kind == "iis" {
			if !info.Administration {
				return errors.New("缺少 IIS 管理组件，请先安装 IIS 管理工具")
			}
			b, err := deploy.Find(ctx, a.Machine, t.Ref)
			if err != nil {
				return err
			}
			if hash != b.Hash {
				return errors.New("IIS 证书已变化，请重新授权")
			}
			return deploy.Confirm(ctx, a.Machine, b, nil)
		}
		return ctx.Err()
	}
	digest, err := hex.DecodeString(r.CertificateFingerprint)
	taskID, parseErr := strconv.ParseInt(r.TaskId, 10, 64)
	if err != nil || len(digest) != 32 || !openapi.ValidKey(r.CertKey) || parseErr != nil || taskID <= 0 || r.Url != "" || r.Key != "" || r.Cert != "" {
		return errors.New("部署任务必须使用 OpenAPI 证书版本引用")
	}
	return a.execute(ctx, c, t, openapi.Certificate{Key: r.CertKey}, r.CertificateFingerprint, "", strconv.FormatInt(taskID, 10))
}

// respond 用信封 requestId 匹配服务端请求，绝不回显包含证书材料的请求。
func (a *Agent) respond(ctx context.Context, session Config, msg *pb.DeploymentResponse) *pb.DeploymentRequest {
	c, _ := a.snapshot()
	if session.Key != c.Key || session.ID != c.ID || session.AccountScope != c.AccountScope {
		return nil
	}
	if req := msg.GetDiscoverRequest(); req != nil {
		reply := &pb.DeploymentRequest{RequestId: msg.RequestId}
		reply.Data = &pb.DeploymentRequest_DiscoverResponse{DiscoverResponse: &pb.DeploymentDiscoverResponse{Capability: a.discover(ctx, req.Selector, req.IncludeResources)}}
		return reply
	}
	if req := msg.GetExecuteRequest(); req != nil {
		return executionReply(msg, a.perform(ctx, c, req.Selector, req))
	}
	if req := msg.GetTestRequest(); req != nil {
		return executionReply(msg, a.perform(ctx, c, req.Selector, nil))
	}
	return nil
}

// executionReply 在交接时给新任务返回可重试的忙碌状态，禁止继续查询或修改本机。
func executionReply(msg *pb.DeploymentResponse, err error) *pb.DeploymentRequest {
	reply := &pb.DeploymentRequest{RequestId: msg.RequestId}
	if req := msg.GetDiscoverRequest(); req != nil {
		capability := &pb.DeploymentCapability{Provider: req.Selector.GetProvider(), DeploymentType: req.Selector.GetDeploymentType(), ResourceStatus: pb.DeploymentResourceStatus_DEPLOYMENT_RESOURCE_STATUS_UNAVAILABLE}
		reply.Data = &pb.DeploymentRequest_DiscoverResponse{DiscoverResponse: &pb.DeploymentDiscoverResponse{Capability: capability}}
		return reply
	}
	req := msg.GetExecuteRequest()
	if req == nil && msg.GetTestRequest() == nil {
		return nil
	}
	result := &pb.DeploymentExecutionResult{Status: pb.DeploymentExecutionResult_STATUS_SUCCESS, Message: "操作成功"}
	if req == nil && err == nil {
		result.Message = "计算机证书库可读，未执行写入测试"
		if msg.GetTestRequest().GetSelector().GetDeploymentType() == iis {
			result.Message = "证书库、IIS 绑定与当前 HTTPS 已核验，未执行写入测试"
		}
	}
	if errors.Is(err, errDeploymentRecord) {
		result.Message = err.Error()
	} else if err != nil {
		result.Status = pb.DeploymentExecutionResult_STATUS_FAILED
		result.Message = err.Error()
		result.FailureKind = pb.FailureKind_FAILURE_KIND_LOCAL_PUBLISH
		retry := errors.Is(err, errBusy) || errors.Is(err, errPendingIIS) || errors.Is(err, deploy.ErrIISUnconfirmed) || errors.Is(err, deploy.ErrStopped) || errors.Is(err, context.DeadlineExceeded)
		var apiErr *openapi.Error
		if errors.As(err, &apiErr) {
			retry = apiErr.Code == 429 || apiErr.Code >= 500 && apiErr.Code < 600
		}
		switch {
		case errors.Is(err, errManual), errors.Is(err, deploy.ErrIISConflict), errors.Is(err, errUnauthorized), errors.Is(err, errTaskConflict), errors.Is(err, errAdmin):
			result.FailureKind = pb.FailureKind_FAILURE_KIND_TARGET_UNAVAILABLE
			retry = false
		case errors.Is(err, deploy.ErrRestored):
			retry = false
		case errors.Is(err, errBusy), errors.Is(err, errOutsideWindow):
			retry = true
			result.FailureKind = pb.FailureKind_FAILURE_KIND_BUSY
		case errors.Is(err, context.DeadlineExceeded):
			result.FailureKind = pb.FailureKind_FAILURE_KIND_TIMEOUT
		case errors.Is(err, context.Canceled):
			result.FailureKind = pb.FailureKind_FAILURE_KIND_CANCELED
		}
		result.Retryable = &retry
	}
	if req != nil {
		reply.Data = &pb.DeploymentRequest_ExecuteResponse{ExecuteResponse: &pb.DeploymentExecuteResponse{RequestId: msg.RequestId, Selector: req.Selector, Result: result}}
	} else {
		reply.Data = &pb.DeploymentRequest_TestResponse{TestResponse: &pb.DeploymentTestResponse{RequestId: msg.RequestId, Selector: msg.GetTestRequest().GetSelector(), Result: result}}
	}
	return reply
}
