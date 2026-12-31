package openapi

import (
	"context"
	"errors"
	"net/url"
)

// ReceiptFeature 标识按原任务补报核验结果的能力，仅在服务端确认后使用。
const ReceiptFeature = "windows-receipts-v1"

// DeviceStatus 返回当前设备的云端总开关和经双方确认的能力。
type DeviceStatus struct {
	ID       string `json:"clientId"`        // ID 必须与发起查询的设备一致。
	Enabled  *bool  `json:"enabled"`         // Enabled 缺失表示状态未知。
	Protocol string `json:"receiptProtocol"` // Protocol 为空时继续走旧版请求响应。
}

// Device 只允许查询本机设备，不能将缺失的开关推断为启用。
func (c *Client) Device(ctx context.Context, id string) (DeviceStatus, error) {
	var data DeviceStatus
	if !ValidKey(id) {
		return data, errors.New("设备号无效")
	}
	if err := c.call(ctx, "/deploy/clients/"+url.PathEscape(id), nil, &data); err != nil {
		return DeviceStatus{}, err
	}
	if data.ID != id || data.Enabled == nil {
		return DeviceStatus{}, errors.New("设备状态不完整")
	}
	return data, nil
}

// TaskReport 只提交原始引用、公开摘要和固定状态，禁止发送站点快照或本机错误文本。
type TaskReport struct {
	TaskID string `json:"taskId"`      // TaskID 不能使用本次重连的请求 ID。
	Ref    string `json:"targetRef"`   // Ref 为授权时记录的稳定引用。
	Key    string `json:"certKey"`     // Key 是云端证书公开标识。
	Digest string `json:"chainSHA256"` // Digest 对应当初请求的完整 DER 链。
	State  string `json:"state"`       // State 为有限的本机结论。
}

// Report 只有匹配原任务和当前状态的应答才能确认送达。服务正处理首个应答时稍后再试。
func (c *Client) Report(ctx context.Context, id string, r TaskReport) (string, error) {
	var ack struct {
		TaskID   string `json:"taskId"`   // TaskID 防止响应错配。
		State    string `json:"state"`    // State 防止把待核验结果误用作终态确认。
		Decision string `json:"decision"` // Decision 为服务端本次接收结论。
	}
	if !ValidKey(id) {
		return "", errors.New("设备号无效")
	}
	if err := c.call(ctx, "/deploy/clients/"+url.PathEscape(id)+"/receipts", r, &ack); err != nil {
		return "", err
	}
	if r.TaskID != "" && ack.TaskID == r.TaskID && r.State != "" && ack.State == r.State {
		switch ack.Decision {
		case "accepted", "duplicate", "superseded", "expired", "rejected", "retry":
			return ack.Decision, nil
		}
	}
	return "", errors.New("云端未确认本次核验结果")
}
