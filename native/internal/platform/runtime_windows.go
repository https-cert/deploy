package platform

import (
	"encoding/json/v2"

	"github.com/https-cert/deploy/native/internal/agent"
	"golang.org/x/sys/windows/registry"
)

const statusPath = `SOFTWARE\ANSSL\DeploymentStatus`

// publishStatus 单独发布最少的只读运行信息，避免为普通窗口开放服务配置或整机恢复目录。
func (b *bootService) publishStatus(status agent.RuntimeStatus) {
	if b.name == "" {
		return
	}
	if status.Sampled.IsZero() {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, statusPath, registry.SET_VALUE); err == nil {
			defer k.Close()
			_ = k.DeleteValue(b.name)
		}
		return
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, statusPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	raw, err := json.Marshal(status)
	if err == nil {
		_ = k.SetBinaryValue(b.name, raw)
		if status.Owner == "Windows 服务" && !status.Environment.At.IsZero() {
			// 桌面接管后仍可对照服务身份上次的检查，报告会标明该样本的时间。
			if data, err := json.Marshal(status.Environment); err == nil {
				_ = k.SetBinaryValue(b.name+".environment", data)
			}
		}
	}
}

// clearStatus 仅在移除服务后删除该服务的采样，防止重新安装沿用上一份机器状态。
func (b *bootService) clearStatus() {
	if b.name == "" {
		return
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, statusPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.DeleteValue(b.name)
	_ = k.DeleteValue(b.name + ".environment")
}

// lastServiceCheck 独立于实时在线状态，只读已记录的组件、代理和网络分类。
func (b *bootService) lastServiceCheck() agent.Environment {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, statusPath, registry.QUERY_VALUE)
	if err != nil {
		return agent.Environment{}
	}
	defer k.Close()
	var sample agent.Environment
	raw, _, err := k.GetBinaryValue(b.name + ".environment")
	if err != nil || len(raw) > 2048 || json.Unmarshal(raw, &sample) != nil {
		return agent.Environment{}
	}
	return sample
}

// readStatus 只解析静态状态结构；数据缺失或不可读时普通窗口显示未知。
func (b *bootService) readStatus() agent.RuntimeStatus {
	var status agent.RuntimeStatus
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, statusPath, registry.QUERY_VALUE)
	if err != nil {
		return status
	}
	defer k.Close()
	raw, _, err := k.GetBinaryValue(b.name)
	if err != nil || len(raw) > 2048 || json.Unmarshal(raw, &status) != nil || (status.Owner != "Windows 服务" && status.Owner != "管理员窗口") {
		return agent.RuntimeStatus{}
	}
	return status
}
