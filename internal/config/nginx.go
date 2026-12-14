package config

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"unicode"
)

// NginxConfig 只接受本机配置指定的命令、实例和探测地址，部署请求不能覆盖这些值。
type NginxConfig struct {
	Binary           string `yaml:"binary"`           // Binary 是 Nginx 可执行文件绝对路径，默认从 PATH 查找。
	Config           string `yaml:"config"`           // Config 是实例启动时使用的 -c 主配置文件绝对路径。
	Prefix           string `yaml:"prefix"`           // Prefix 是实例启动时使用的 -p 前缀目录绝对路径。
	PIDFile          string `yaml:"pidFile"`          // PIDFile 是该实例的 PID 文件绝对路径，留空时自动解析。
	DeployOnly       bool   `yaml:"deployOnly"`       // DeployOnly 仅保存证书，跳过 Nginx 检查和重载。
	MinimalConfig    bool   `yaml:"minimalConfig"`    // MinimalConfig 显式迁移已有 SSL 片段，移除原先的 TLS 策略。
	VerifyAddress    string `yaml:"verifyAddress"`    // VerifyAddress 是直连实例的 IP:端口，空值表示不进行 TLS 探测。
	VerifyServerName string `yaml:"verifyServerName"` // VerifyServerName 是泛域名证书对应的具体 SNI 主机名。
}

// validateNginxConfig 防止相对路径随守护进程工作目录变化，探测仅直连显式指定的 IP 和端口。
func validateNginxConfig(cfg NginxConfig) error {
	for key, value := range map[string]string{"binary": cfg.Binary, "config": cfg.Config, "prefix": cfg.Prefix, "pidFile": cfg.PIDFile} {
		if value != "" && !filepath.IsAbs(value) {
			return fmt.Errorf("ssl.nginx.%s 必须是绝对路径", key)
		}
	}
	if cfg.VerifyAddress != "" {
		addr, err := netip.ParseAddrPort(cfg.VerifyAddress)
		if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
			return fmt.Errorf("ssl.nginx.verifyAddress 必须指定实例 IP 和端口，例如 127.0.0.1:443")
		}
	}
	if name := cfg.VerifyServerName; name != "" {
		if cfg.VerifyAddress == "" || strings.ContainsAny(name, "*/:\\") || strings.ContainsFunc(name, unicode.IsSpace) || net.ParseIP(name) != nil {
			return fmt.Errorf("ssl.nginx.verifyServerName 需填写具体域名并配置 verifyAddress")
		}
	}
	return nil
}
