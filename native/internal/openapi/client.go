// Package openapi 封装 ANSSL 证书和云端部署规则，下载材料只在内存中流转。
package openapi

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"
)

// Client 的服务地址由程序固定，避免凭据随配置或重定向发送到其他站点。
type Client struct {
	key  string       // key 是仅供本次登录使用的 Bearer 凭据。
	base string       // base 是受信任的 OpenAPI 根路径。
	http *http.Client // http 限制请求时间并禁用重定向。
}

// PublicVersion 与服务端共用 DER 顺序，旧版服务省略时各摘要为空。
type PublicVersion struct {
	Leaf      string `json:"leafSHA256"`  // Leaf 是叶证书公开 DER 的摘要。
	Chain     string `json:"chainSHA256"` // Chain 是云端部署任务要求的完整链版本。
	Presented string `json:"tlsSHA256"`   // Presented 包含叶证书和中间链，省略可选自签根。
}

// Certificate 是用于选择证书的公开元数据，不含私钥。
type Certificate struct {
	Version   PublicVersion `json:"version,omitzero"` // Version 用于巡检与部署前核对用户确认的公开版本。
	CA        string        `json:"ca"`               // CA 是平台展示的签发机构。
	NotBefore string        `json:"notBefore"`        // NotBefore 是证书的生效时间。
	Key       string        `json:"certKey"`          // Key 是跨续签版本稳定的证书标识。
	Domain    string        `json:"domain"`           // Domain 是主域名。
	Domains   []string      `json:"domains"`          // Domains 是 SAN 列表。
	Status    string        `json:"status"`           // Status 为 normal 时才允许下载。
	Algorithm string        `json:"keyAlgorithm"`     // Algorithm 区分同域名证书。
	NotAfter  string        `json:"notAfter"`         // NotAfter 为 RFC3339 过期时间。
}

// Material 只传入部署引擎，不能写到界面快照或日志。
type Material struct {
	Domain     string `json:"domain"`     // Domain 供转换时核对下载结果确实对应所选证书。
	FullChain  string `json:"fullChain"`  // FullChain 按叶证书到中间证书排列。
	PrivateKey string `json:"privateKey"` // PrivateKey 是匹配的 PEM 密钥。
}

// Rule 是云端一个证书在当前机器上的完整部署规则。
type Rule struct {
	ClientID   string   `json:"clientId"`             // ClientID 为持久化的设备标识。
	CertKey    string   `json:"certKey"`              // CertKey 为平台证书标识。
	Auto       bool     `json:"autoDeployEnabled"`    // Auto 控制签发、续签触发。
	Targets    []Target `json:"targets"`              // Targets 为绑定的完整目标集合。
	Revision   string   `json:"revision"`             // Revision 防止用旧页面覆盖别人改过的规则。
	RequestKey string   `json:"requestKey,omitempty"` // RequestKey 是当前写操作幂等键。
}

// Target 指向一个精确绑定或本机证书库。
type Target struct {
	Kind    string `json:"type"`      // Kind 是 iis 或 store。
	Ref     string `json:"targetRef"` // Ref 为设备生成的不透明引用。
	Enabled bool   `json:"enabled"`   // Enabled 控制该目标是否可执行。
}

// Error 仅包含可展示的错误，不保留响应体和请求头。
type Error struct {
	Code       int           // Code 是 HTTP 状态或业务错误码。
	RetryAfter time.Duration // RetryAfter 指示最早可以重试的间隔。
}

// Error 通过稳定错误码提供修复提示。
func (e *Error) Error() string {
	switch e.Code {
	case 401:
		return "Access Key 无效或已过期"
	case 503:
		return "连接 ANSSL 失败，请检查网络和系统时间"
	case 429:
		return fmt.Sprintf("调用受限，请在 %s 后重试", e.RetryAfter)
	case 10001:
		return "请求参数或部署目标无效"
	case 10002:
		return "证书不存在或不可用"
	case 10004:
		return "操作冲突，请刷新后检查客户端、证书和云端规则"
	}
	return fmt.Sprintf("ANSSL 请求失败（%d）", e.Code)
}

// New 创建只访问生产 HTTPS 服务的客户端。
func New(key string) *Client {
	return &Client{key: strings.TrimSpace(key), base: "https://anssl.cn/openapi/v1", http: &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// call 校验 HTTP 与业务结果，限制下载大小，不将服务端响应文本拼入错误。
func (c *Client) call(ctx context.Context, path string, body, out any) error {
	if c.key == "" {
		return errors.New("请先填写 Access Key")
	}
	var input io.Reader
	method := http.MethodGet
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		input = bytes.NewReader(data)
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, input)
	if err != nil {
		return errors.New("请求路径无效")
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &Error{Code: 503}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		n, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		if n < 1 {
			n = 60
		}
		return &Error{res.StatusCode, time.Duration(n) * time.Second}
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(data)
	if err != nil || len(data) > limit {
		return errors.New("响应读取失败或超过 4 MiB")
	}
	var result struct {
		Code *int           `json:"code"` // Code 必须显式返回 0。
		Data jsontext.Value `json:"data"` // Data 解码到调用方类型。
	}
	if json.Unmarshal(data, &result) != nil || result.Code == nil {
		return errors.New("ANSSL 响应格式异常")
	}
	if *result.Code != 0 {
		return &Error{Code: *result.Code}
	}
	defer clear(result.Data)
	if result.Data.Kind() != '{' || json.Unmarshal(result.Data, out) != nil {
		return errors.New("ANSSL 未返回业务数据")
	}
	return nil
}

// CheckAccess 仅验证列表读取能力，登录成功后的刷新才拉取完整分页。
func (c *Client) CheckAccess(ctx context.Context) error {
	var page struct {
		Total *int `json:"total"` // Total 允许空账号的零张证书，但必须有列表响应。
	}
	if err := c.call(ctx, "/cert?status=normal&size=1&page=1", nil, &page); err != nil {
		return err
	}
	if page.Total == nil || *page.Total < 0 {
		return errors.New("无法验证证书列表，请稍后重试")
	}
	return nil
}

// Certificates 逐页获取可部署证书，避免只显示第一页。
func (c *Client) Certificates(ctx context.Context) ([]Certificate, error) {
	var all []Certificate
	seen := make(map[string]bool)
	for page := 1; page <= 1000; page++ {
		var data struct {
			Certs []Certificate `json:"certs"` // Certs 是当前页。
			Total *int          `json:"total"` // Total 必须明确返回，避免异常响应清空界面。
		}
		if err := c.call(ctx, fmt.Sprintf("/cert?status=normal&size=100&page=%d&includeVersion=1", page), nil, &data); err != nil {
			return nil, err
		}
		if data.Total == nil || *data.Total < 0 || len(all)+len(data.Certs) > *data.Total {
			break
		}
		for _, item := range data.Certs {
			if !ValidKey(item.Key) || seen[item.Key] {
				return nil, errors.New("证书列表已变化或标识异常，请刷新")
			}
			seen[item.Key] = true
		}
		all = append(all, data.Certs...)
		if len(all) == *data.Total {
			return all, nil
		}
		if len(data.Certs) == 0 {
			break
		}
	}
	return nil, errors.New("证书分页结果不完整，请刷新")
}

// Detail 在用户发起本机部署时重新检查证书状态，避免依赖旧列表。
func (c *Client) Detail(ctx context.Context, key string) (Certificate, error) {
	var data Certificate
	if !ValidKey(key) {
		return data, errors.New("证书标识无效")
	}
	if err := c.call(ctx, "/cert/"+url.PathEscape(key)+"?includeVersion=1", nil, &data); err != nil {
		return data, err
	}
	if data.Status != "normal" || data.Key != key {
		return data, errors.New("证书当前不可部署，请刷新列表")
	}
	return data, nil
}

// ValidKey 只接受单段证书标识，禁止控制字符和路径分隔符。
func ValidKey(key string) bool {
	return key != "" && key != "." && key != ".." && len(key) <= 256 && !strings.ContainsAny(key, "/\\?#\r\n\t\x00") && strings.TrimSpace(key) == key
}

// Download 只允许单段的外部证书标识，避免误访问其他接口。
func (c *Client) Download(ctx context.Context, key string) (Material, error) {
	var data Material
	if !ValidKey(key) {
		return data, errors.New("证书标识无效")
	}
	err := c.call(ctx, "/cert/"+url.PathEscape(key)+"/download?format=json", nil, &data)
	return data, err
}

// RuleSet 保留设备总开关；较旧的服务不返回该字段时不误判为停用。
type RuleSet struct {
	Bindings []Rule `json:"bindings"`      // Bindings 仅包含本机规则和已建但未配置目标的关联。
	Enabled  *bool  `json:"clientEnabled"` // Enabled 为云端允许此设备接收任务的总开关。
}

// Rules 查询云端配置，保留每个目标的启用状态和版本。
func (c *Client) Rules(ctx context.Context, id string) (RuleSet, error) {
	var data RuleSet
	err := c.call(ctx, "/deploy/bindings?clientId="+url.QueryEscape(id), nil, &data)
	if err != nil {
		return RuleSet{}, err
	}
	if data.Bindings == nil {
		return RuleSet{}, errors.New("未收到完整的云端规则，请重试")
	}
	seen := make(map[string]bool, len(data.Bindings))
	for _, r := range data.Bindings {
		if r.ClientID != id || !ValidKey(r.CertKey) || r.Revision == "" || seen[r.CertKey] || r.Targets == nil {
			return RuleSet{}, errors.New("云端规则与当前设备不匹配或版本异常，请刷新")
		}
		refs := map[string]bool{}
		for _, t := range r.Targets {
			ref := t.LocalRef()
			if ref == "" || refs[ref] {
				return RuleSet{}, errors.New("云端返回未知或重复的部署目标，请在控制台核对")
			}
			refs[ref] = true
		}
		seen[r.CertKey] = true
	}
	return data, nil
}

// LocalRef 按类型解析本地授权索引，禁止把未知目标误识别为证书库。
func (t Target) LocalRef() string {
	if t.Kind == "store" && t.Ref == "" {
		return "store"
	}
	if t.Kind == "iis" && strings.HasPrefix(t.Ref, "iis-") && len(t.Ref) > 4 {
		return t.Ref
	}
	return ""
}

// SaveRule 显式空数组才允许解除关联，旧服务若保留父记录则指导用户去控制台处理。
func (c *Client) SaveRule(ctx context.Context, rule Rule) error {
	if rule.Targets == nil || len(rule.Targets) == 0 && rule.Revision == "" {
		return errors.New("解除关联需要完整的目标列表和原规则版本")
	}
	rule.RequestKey = uuid.New().String()
	var result struct {
		Revision *string `json:"revision"` // Revision 解除整条规则成功时应为空字符串。
	}
	if err := c.call(ctx, "/deploy/bindings", rule, &result); err != nil {
		return err
	}
	if result.Revision == nil || len(rule.Targets) > 0 && *result.Revision == "" {
		return errors.New("未能确认规则版本，请刷新后核对")
	}
	if len(rule.Targets) == 0 && *result.Revision != "" {
		return errors.New("云端已移除目标，但仍保留证书关联。请在网页端点击证书右侧的删除按钮解除关联")
	}
	return nil
}
