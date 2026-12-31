package deploy

import (
	"strings"
	"testing"
)

// TestAssessIIS 覆盖首次创建、显式端口、无主机名、IP SAN、集中存储、跳转和同名 SNI 冲突。
func TestAssessIIS(t *testing.T) {
	r := AssessmentRequest{Target: "iis-first", SiteID: 8, Host: "Example.org.", IP: "127.0.0.1", Port: 9443, SNI: true, Certificate: Identity{Store: "My", Hash: strings.Repeat("C", 40)}}
	b := Binding{State: "Started", SiteID: 8, Host: "example.org", IP: r.IP, Port: r.Port, Flags: 1, Store: "My", Hash: strings.Repeat("D", 40), Info: "127.0.0.1:9443:example.org"}
	for _, name := range []string{"first", "missing-port", "duplicate", "sni", "ip", "wrong-address", "hostless", "ccs", "redirect", "wrong-source", "stopped"} {
		t.Run(name, func(t *testing.T) {
			request, binding := r, b
			items := []Binding{binding}
			var sources []Binding
			badInput, blocked := false, false
			switch name {
			case "first":
				items = nil
			case "missing-port":
				request.Port = 0
				badInput = true
			case "duplicate", "stopped":
				blocked = true
			case "sni":
				items[0].SiteID++
				blocked = true
			case "ip", "wrong-address", "hostless":
				request.SNI, items[0].Host, items[0].Flags = false, "", 0
				request.Target = "iis-hostless"
				if name != "hostless" {
					request.Target = "iis-ip"
					request.Host = request.IP
				}
				if name == "wrong-address" {
					request.Host = "127.0.0.2"
					badInput = true
				}
			case "ccs":
				request.Target = "iis-ccs"
				request.Certificate = Identity{}
				items[0].Flags = 3
			case "redirect", "wrong-source":
				request.Target = "iis-redirect"
				request.Certificate = Identity{}
				request.HTTPPort = 8080
				sources = []Binding{binding}
				sources[0].Port = 8080
				if name == "wrong-source" {
					sources[0].SiteID++
					blocked = true
				}
			}
			got, err := request.Normalize()
			if (err != nil) != badInput {
				t.Fatal("参数检查", err)
			}
			if badInput {
				return
			}
			out := got.AssessIIS(items, sources, name != "stopped")
			if !out.ReadOnly || out.Recovery == "" || out.Reload == "" || (len(out.Blocked) > 0) != blocked {
				t.Fatal(out)
			}
		})
	}
}

// TestAssessApplications 评估接口不能暴露写入路径或使用主机密钥作为可导出的文件材料。
func TestAssessApplications(t *testing.T) {
	for _, tc := range []struct {
		target  string // target 是请求目标。
		service string // service 是明确选择的服务。
	}{
		{"rdp", ""}, {"sql", "MSSQL$Standalone"}, {"exchange", "MSExchangeTransport"}, {"kestrel", "Kestrel.Test"},
		{"nginx", ""}, {"apache", "Apache2.4"}, {"tomcat", "Tomcat10"}, {"pem", ""}, {"pfx", ""},
	} {
		t.Run(tc.target, func(t *testing.T) {
			r := AssessmentRequest{Target: tc.target, Service: tc.service}
			if r.FileTarget() {
				r.Source, r.Directory, r.ReaderSID = "file", `C:\private\certs`, "S-1-5-80-1234"
			} else {
				r.Host, r.Certificate = "example.com", Identity{Store: "My", Hash: strings.Repeat("B", 40)}
			}
			v, err := r.Normalize()
			if err != nil {
				t.Fatal(err)
			}
			out := v.AssessApplication()
			if !out.ReadOnly || len(out.Review) == 0 || out.Reload == "" || out.Recovery == "" {
				t.Fatal(out)
			}
			if r.Target == "rdp" {
				if len(out.Blocked) == 0 {
					t.Fatal("缺少独立控制台")
				}
				v.IndependentConsole = true
				if len(v.AssessApplication().Blocked) != 0 {
					t.Fatal("错误阻止独立控制台评估")
				}
			}
			if r.FileTarget() {
				v.Source = "machine"
				if len(v.AssessApplication().Blocked) == 0 {
					t.Fatal("误选机器私钥")
				}
			}
			r.Service = "unknown/service"
			if _, err = r.Normalize(); err == nil {
				t.Fatal("非法服务名")
			}
		})
	}
}
