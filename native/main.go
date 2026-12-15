// Command native 启动 ANSSL 跨平台证书部署桌面应用。
package main

import (
	"log"

	"github.com/https-cert/deploy/native/internal/desktop"
)

// main 只处理启动失败，界面与系统操作分别由 desktop 和 platform 负责。
func main() {
	if err := desktop.Run(); err != nil {
		log.Fatal(err)
	}
}
