package openapi

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestAPI 验证鉴权、分页、详情、下载格式及带版本的完整规则提交。
func TestAPI(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" || strings.Contains(r.URL.String(), "test-key") {
			t.Error("凭据未使用 Bearer 请求头")
		}
		switch r.URL.Path {
		case "/cert":
			if r.URL.Query().Get("status") != "normal" {
				t.Error("证书列表未筛选")
			}
			fmt.Fprintf(w, `{"code":0,"data":{"certs":[{"certKey":"cert_%s"}],"total":2}}`, r.URL.Query().Get("page"))
		case "/cert/cert_1":
			fmt.Fprint(w, `{"code":0,"data":{"certKey":"cert_1","status":"normal","domains":["example.org"]}}`)
		case "/cert/cert_1/download":
			if r.URL.Query().Get("format") != "json" {
				t.Error("下载未请求 JSON")
			}
			fmt.Fprint(w, `{"code":0,"data":{"fullChain":"sample-chain","privateKey":"sample-private"}}`)
		case "/deploy/bindings":
			if r.Method == "GET" {
				if r.URL.Query().Get("clientId") != "desktop" {
					t.Error("设备号缺失")
				}
				fmt.Fprint(w, `{"code":0,"data":{"bindings":[{"revision":"id-v1","clientId":"desktop","certKey":"cert_1","targets":[{"type":"store","enabled":true}]}]}}`)
				return
			}
			var rule Rule
			if err := json.UnmarshalRead(r.Body, &rule); err != nil || rule.RequestKey == "" || rule.Revision != "id-v1" || rule.Targets == nil || len(rule.Targets) != 0 {
				t.Error("保存未携带完整目标、版本和幂等键")
			}
			fmt.Fprint(w, `{"code":0,"data":{"revision":""}}`)
		default:
			t.Errorf("意外路径 %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := New(" test-key ")
	c.base = srv.URL
	c.http.Transport = srv.Client().Transport
	certs, err := c.Certificates(t.Context())
	if err != nil || len(certs) != 2 || certs[1].Key != "cert_2" {
		t.Fatalf("分页失败 %v %v", certs, err)
	}
	if _, err = c.Detail(t.Context(), "cert_1"); err != nil {
		t.Fatal(err)
	}
	if data, e := c.Download(t.Context(), "cert_1"); e != nil || data.FullChain != "sample-chain" || data.PrivateKey != "sample-private" {
		t.Fatal("下载格式错误")
	}
	set, err := c.Rules(t.Context(), "desktop")
	rules := set.Bindings
	if err != nil || len(rules) != 1 || len(rules[0].Targets) != 1 {
		t.Fatal("未读取规则")
	}
	rules[0].Targets = []Target{}
	if err = c.SaveRule(t.Context(), rules[0]); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", ".", "..", "../other", "?bad", "a\nb"} {
		if _, err = c.Download(t.Context(), key); err == nil {
			t.Fatal("接受了非法标识")
		}
	}
}

// TestRejectResponse 确认不跟随重定向、不接受残缺响应、不在错误消息里泄露服务端正文。
func TestRejectResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/sent", http.StatusFound)
		case "/sent":
			t.Error("不允许转发请求")
		case "/limit":
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(429)
		case "/missing":
			fmt.Fprint(w, `{"code":0}`)
		case "/null":
			fmt.Fprint(w, `{"code":0,"data":null}`)
		case "/bad":
			fmt.Fprint(w, `{"code":10004,"message":"private"}`)
		case "/large":
			fmt.Fprint(w, strings.Repeat("x", 4<<20+1))
		}
	}))
	defer srv.Close()
	c := New("private")
	c.base = srv.URL
	for _, path := range []string{"/redirect", "/limit", "/missing", "/null", "/bad", "/large"} {
		err := c.call(t.Context(), path, nil, &struct{}{})
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("意外响应 %s %v", path, err)
		}
		var apiErr *Error
		if path == "/limit" && (!errors.As(err, &apiErr) || apiErr.Code != 429 || apiErr.RetryAfter != 42*time.Second) {
			t.Fatal("未保留限流间隔")
		}
	}
}

// TestMetadataAndVerification 确保密钥验证只请求最小页面，异常分页不替换已有的有效清单。
func TestMetadataAndVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cert" || r.URL.Query().Get("status") != "normal" {
			t.Error("验证应使用只读列表")
		}
		if r.URL.Query().Get("size") == "1" {
			if r.URL.Query().Get("page") != "1" {
				t.Error("验证重复请求分页")
			}
			fmt.Fprint(w, `{"code":0,"data":{"total":0,"certs":[]}}`)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"total":2,"certs":[{"certKey":"duplicate"}]}}`)
	}))
	defer srv.Close()
	c := New("sample-only")
	c.base = srv.URL
	c.http = srv.Client()
	if err := c.CheckAccess(t.Context()); err != nil {
		t.Fatal(err)
	}
	if items, err := c.Certificates(t.Context()); err == nil || len(items) != 0 {
		t.Fatal("重复页没有拦截")
	}
}

// TestRuleContract 区分待配置的空关联与缺少必填字段的响应，并识别旧服务保留空关联的情况。
func TestRuleContract(t *testing.T) {
	const binding = `{"clientId":"desktop","revision":"v1","certKey":"cert_1","targets":[]}`
	const valid = `{"clientEnabled":false,"bindings":[` + binding + `]}`
	tests := []struct {
		name  string // name 标注需要区分的服务响应。
		body  string // body 只包含公开测试数据。
		valid bool   // valid 表示返回结果可用于编辑。
	}{
		{"空关联", valid, true},
		{"缺少规则", `{}`, false},
		{"缺少目标", strings.Replace(valid, `,"targets":[]`, "", 1), false},
		{"空值目标", strings.Replace(valid, `"targets":[]`, `"targets":null`, 1), false},
		{"重复证书", strings.Replace(valid, binding, binding+","+binding, 1), false},
		{"重复位置", strings.Replace(valid, "[]", `[{"type":"store"},{"type":"store"}]`, 1), false},
		{"未知目标", strings.Replace(valid, "[]", `[{"type":"other"}]`, 1), false},
		{"跨设备", strings.Replace(valid, "desktop", "other", 1), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"code":0,"data":%s}`, tt.body)
			}))
			defer s.Close()
			c := New("test")
			c.base = s.URL
			got, err := c.Rules(t.Context(), "desktop")
			if (err == nil) != tt.valid {
				t.Fatalf("关联校验不符合预期 %v", err)
			}
			if tt.valid && (got.Enabled == nil || *got.Enabled || len(got.Bindings) != 1 || got.Bindings[0].Targets == nil) {
				t.Fatal("丢失设备总开关或零目标关联")
			}
		})
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var posted Rule
		if err := json.UnmarshalRead(r.Body, &posted); err != nil || posted.Revision == "" || posted.Targets == nil {
			t.Error("提交了不完整的解除请求")
		}
		fmt.Fprint(w, `{"code":0,"data":{"revision":"v2"}}`)
	}))
	defer s.Close()
	c := New("test")
	c.base = s.URL
	r := Rule{ClientID: "desktop", CertKey: "cert_1", Revision: "v1"}
	if err := c.SaveRule(t.Context(), r); err == nil {
		t.Fatal("缺少目标集合仍提交")
	}
	r.Targets = []Target{}
	if err := c.SaveRule(t.Context(), r); err == nil || !strings.Contains(err.Error(), "网页") {
		t.Fatal("旧服务保留空关联时误报成功")
	}
	r.Revision = ""
	if err := c.SaveRule(t.Context(), r); err == nil {
		t.Fatal("缺少版本仍尝试解除关联")
	}
}

// TestDeviceReport 在回环 TLS 上核对 HTTP 方法、公开字段和应答关联。
func TestDeviceReport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" || r.URL.RawQuery != "" {
			t.Error("设备回报未遵循固定鉴权方式")
		}
		switch r.URL.Path {
		case "/deploy/clients/desktop":
			if r.Method != "GET" {
				t.Error("设备状态方法错误")
			}
			fmt.Fprint(w, `{"code":0,"data":{"clientId":"desktop","enabled":true,"receiptProtocol":"windows-receipts-v1"}}`)
		case "/deploy/clients/desktop/receipts":
			var body map[string]string
			if r.Method != "POST" || json.UnmarshalRead(r.Body, &body) != nil || len(body) != 5 || body["chainSHA256"] != strings.Repeat("b", 64) || body["certKey"] != "demo" || body["targetRef"] != "store" {
				t.Error("回执字段错误")
			}
			fmt.Fprint(w, `{"code":0,"data":{"decision":"accepted","taskId":"18","state":"applied"}}`)
		default:
			t.Error("请求了未知设备")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := New("test-key")
	c.base = srv.URL
	c.http.Transport = srv.Client().Transport
	d, err := c.Device(t.Context(), "desktop")
	if err != nil || d.Enabled == nil || !*d.Enabled || d.Protocol != ReceiptFeature {
		t.Fatal(err, d)
	}
	r := TaskReport{TaskID: "18", Ref: "store", Key: "demo", Digest: strings.Repeat("b", 64), State: "applied"}
	if decision, err := c.Report(t.Context(), "desktop", r); err != nil || decision != "accepted" {
		t.Fatal(decision, err)
	}
	r.TaskID = "19"
	if _, err := c.Report(t.Context(), "desktop", r); err == nil {
		t.Fatal("接受了其他任务的应答")
	}
	r.TaskID = "18"
	r.State = "pending"
	if _, err := c.Report(t.Context(), "desktop", r); err == nil {
		t.Fatal("接受了不同状态的应答")
	}
}
