package agent

import (
	"archive/zip"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDiagnosticArchive 给每种自由文本植入标记，验证实际归档只含预览所用的白名单字段。
func TestDiagnosticArchive(t *testing.T) {
	const marker = "sensitive-private.example.test"
	now := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	s := Snapshot{
		ID: marker, Status: marker, StartupEnabled: true, ServiceRunning: true, StartupVersion: marker,
		Runtime:         RuntimeStatus{Owner: marker, Pending: 1, LastResult: marker},
		Events:          []string{"Authorization: Bearer " + marker, "PRIVATE KEY", "PFX"},
		Results:         []DeploymentResult{{State: Unconfirmed, At: now, Code: marker, Ref: marker, Message: marker, TaskID: marker, CertKey: marker}, {State: marker}},
		ProtectionError: marker,
	}
	desktop := Environment{At: now, Build: 20348, Store: true, PowerShell: true, IIS: true, Admin: true,
		Connection: ConnectionCheck{At: now, Code: networkTrust}}
	service := Environment{At: now, PowerShell: true, Proxy: true, Connection: ConnectionCheck{At: now, Code: networkOK, ClockKnown: true, Skewed: true}}
	report := buildReport(s, "0.1.0", desktop, service)
	for _, want := range []string{"Windows 20348", "后台服务上次采样", "使用代理", "时间", "偏差超过", "TLS 证书不受信任", "pending", "请安装管理工具"} {
		if !strings.Contains(report.Text(), want) {
			t.Fatalf("缺少诊断项 %q", want)
		}
	}
	path := filepath.Join(t.TempDir(), "sample.zip")
	if err := report.Save(path); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = report.Save(path); err == nil {
		t.Fatal("覆盖了已有归档")
	}
	second, err := os.ReadFile(path)
	if err != nil || string(first) != string(second) {
		t.Fatal("拒绝覆盖时修改了原文件")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if len(z.File) != 1 || z.File[0].Name != "ANSSL-diagnostics.txt" {
		t.Fatal("归档含有未预览的条目")
	}
	f, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil || string(data) != report.Text() {
		t.Fatal("导出与预览不同", err)
	}
	for _, disallowed := range []string{marker, "Authorization", "PRIVATE KEY", "PFX", "Bearer"} {
		if strings.Contains(string(data), disallowed) {
			t.Fatal("诊断报告泄露预置标记")
		}
	}
}

// TestCheckClassification 只检查已构造的响应，避免诊断测试访问真实 ANSSL 或依赖系统时间。
func TestCheckClassification(t *testing.T) {
	now := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	res := &http.Response{StatusCode: 101, Header: http.Header{"Date": {now.Add(-time.Hour).Format(http.TimeFormat)}}}
	if check := classifyConnection(res, nil, now); check.Code != networkOK || !check.ClockKnown || !check.Skewed {
		t.Fatal("未检测到系统时间偏差", check)
	}
	for _, tc := range []struct {
		cause error // cause 是本次网络故障。
		want  int   // want 是不包含主机名的分类。
	}{
		{&tls.CertificateVerificationError{}, networkTrust},
		{&net.DNSError{}, networkDNS},
		{os.ErrDeadlineExceeded, networkTimeout},
		{errors.New("connection failed"), networkFailed},
	} {
		if got := classifyConnection(nil, tc.cause, now); got.Code != tc.want || got.ClockKnown {
			t.Fatal("故障类型或时钟状态不正确", got)
		}
	}
}

// TestRuntimeOwnership 验证服务运行与接单、网络、过期状态各自独立。
func TestRuntimeOwnership(t *testing.T) {
	now := time.Now()
	a, _ := testAgent()
	a.Startup = &Startup{ServiceState: ServiceState{Enabled: true, Running: true, Runtime: RuntimeStatus{Owner: "Windows 服务", Sampled: now, Connected: false}}}
	a.elevated = false
	if r := a.runtimeLocked(now); r.Connected || r.Owner != "Windows 服务" {
		t.Fatal("服务运行被误判为联网")
	}
	for _, at := range []time.Time{now.Add(46 * time.Second), now.Add(-time.Second)} {
		if a.runtimeLocked(at).Owner != "" {
			t.Fatal("接受了过期或未来的接单方状态")
		}
	}
	a.elevated, a.online, a.contact = true, true, now
	if r := a.runtimeLocked(now); r.Owner != "管理员窗口" || !r.Connected {
		t.Fatal("管理员接管后仍展示旧服务")
	}
	a.Background = true
	if r := a.runtimeLocked(now.Add(time.Minute)); r.Owner != "Windows 服务" || r.Connected {
		t.Fatal("没有心跳的通道仍在线")
	}
	a.draining = true
	if a.runtimeLocked(now).Owner != "" {
		t.Fatal("交接过程仍声称正在接单")
	}
}
