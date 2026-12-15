// Package resources 提供打包和运行时共用的 ANSSL 资源。
package resources

import _ "embed"

// Icon 使用官网 1024 像素原图，盾牌和字样有不透明白底，避免深色壁纸透入。
//
//go:embed icon.png
var Icon []byte
