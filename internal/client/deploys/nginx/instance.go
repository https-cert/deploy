package nginx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/https-cert/deploy/internal/config"
	"github.com/https-cert/deploy/pkg/logger"
)

var errStopped = errors.New("未找到运行中的 Nginx Master")

// instance 将 PID 探测、配置检查和发送信号绑定到同一个本机实例。
type instance struct {
	binary        string                                                // binary 是本次部署解析出的可执行文件。
	prefix        string                                                // prefix 是相对 PID 路径的基准。
	conf          string                                                // conf 是实际检查的主配置文件。
	pidFile       string                                                // pidFile 是发送信号前需要再次核对的 PID 文件。
	defaultPID    string                                                // defaultPID 是未声明 pid 指令时的编译默认值。
	defaultPrefix string                                                // defaultPrefix 是没有显式传入 -p 时的前缀。
	defaultConf   string                                                // defaultConf 是没有显式传入 -c 时的配置路径，可能相对于前缀。
	args          []string                                              // args 保留本地指定的 -c 和 -p，确保每次操作参数一致。
	inspect       func(context.Context, int, string) (processes, error) // inspect 按平台读取指定 Master 及其 Worker。
}

// resolvePath 以 Nginx 的前缀目录或主配置目录为基准解析相对路径。
func resolvePath(base, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(base, path)
}

// discover 使用无副作用的 -V 查询编译默认值；在确认 Master 前不能调用 -t 或 -T。
func discover(ctx context.Context, cfg config.NginxConfig) (*instance, error) {
	binary := cfg.Binary
	if binary == "" {
		binary = "nginx"
	}
	binary, err := exec.LookPath(binary)
	if err != nil {
		return nil, err
	}
	versionCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	version, err := exec.CommandContext(versionCtx, binary, "-V").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("读取 Nginx 编译参数失败: %w", err)
	}
	flags := make(map[string]string)
	for _, arg := range strings.Fields(string(version)) {
		if k, v, ok := strings.Cut(arg, "="); ok {
			flags[k] = strings.Trim(v, "'\"")
		}
	}
	i := &instance{binary: binary, prefix: flags["--prefix"], conf: flags["--conf-path"], defaultPID: flags["--pid-path"], inspect: inspectProcesses}
	if i.prefix == "" {
		i.prefix = "/usr/local/nginx"
		if runtime.GOOS == "windows" {
			i.prefix = filepath.Dir(binary)
		}
	}
	if i.conf == "" {
		i.conf = "conf/nginx.conf"
	}
	i.defaultPrefix, i.defaultConf = i.prefix, i.conf
	if cfg.Prefix != "" {
		i.prefix = cfg.Prefix
		i.args = append(i.args, "-p", cfg.Prefix)
	}
	if cfg.Config != "" {
		i.conf = cfg.Config
		i.args = append(i.args, "-c", cfg.Config)
	}
	i.conf = resolvePath(i.prefix, i.conf)
	if i.defaultPID == "" {
		i.defaultPID = "logs/nginx.pid"
	}
	i.defaultPID = resolvePath(i.prefix, i.defaultPID)
	i.pidFile = cfg.PIDFile
	if i.pidFile == "" {
		i.pidFile = i.defaultPID
		// 主配置中的 pid 优先于编译值。经 include 设置的非默认路径可显式指定 pidFile。
		if data, err := os.ReadFile(i.conf); err == nil {
			if pid := parseDirectives(string(data)).pid; pid != "" {
				i.pidFile = resolvePath(i.prefix, pid)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return i, nil
}

// current 过滤空文件、非法值和复用其他进程号的旧 PID，禁止盲目向该进程发送信号。
func (i *instance) current(ctx context.Context) (processes, error) {
	data, err := os.ReadFile(i.pidFile)
	if errors.Is(err, os.ErrNotExist) {
		return processes{}, errStopped
	}
	if err != nil {
		return processes{}, err
	}
	pid, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 32)
	if err != nil || pid <= 0 {
		return processes{}, errStopped
	}
	state, err := i.inspect(ctx, int(pid), i.binary)
	if err != nil {
		return processes{}, err
	}
	if !i.matches(state.title) {
		return processes{}, fmt.Errorf("PID 与 Nginx 实例的启动参数不符")
	}
	slices.Sort(state.workers)
	return state, nil
}

// matches 核对 Master 启动参数。显式指定配置或前缀时，不能重载另一套配置启动的实例。
func (i *instance) matches(title string) bool {
	const master = "nginx: master process "
	if !strings.HasPrefix(title, master) {
		return false
	}
	args := strings.Fields(strings.TrimPrefix(title, master))
	if len(args) == 0 || !strings.EqualFold(filepath.Base(args[0]), filepath.Base(i.binary)) {
		return false
	}
	conf, prefix := i.defaultConf, i.defaultPrefix
	for j := 1; j < len(args); j++ {
		arg := args[j]
		if !strings.HasPrefix(arg, "-c") && !strings.HasPrefix(arg, "-p") {
			continue
		}
		value := arg[2:]
		if value == "" {
			j++
			if j >= len(args) {
				return false
			}
			value = args[j]
		}
		if arg[1] == 'c' {
			conf = value
		} else {
			prefix = value
		}
	}
	return samePath(prefix, i.prefix) && samePath(resolvePath(prefix, conf), i.conf)
}

// run 分开保留 stderr，禁止把 -T 输出的站点配置、凭据等内容加入错误和日志。
func (i *instance) run(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, i.binary, append(i.args, args...)...)
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}

// directives 只保存证书引用和 PID，不记录完整站点配置。
type directives struct {
	pid   string   // pid 是主进程 PID 指令的值。
	certs []string // certs 是展开后的配置中声明的证书路径。
}

// parseDirectives 仅在引号及注释之外按指令分隔，兼容单行 server、多行引用和带空格路径。
// 语法正确性由 nginx -T 判断，这里只解析需要核对的单参数指令。
func parseDirectives(text string) directives {
	var out directives
	var word strings.Builder
	var fields []string
	var quote byte
	flush := func() {
		if word.Len() > 0 {
			fields = append(fields, word.String())
			word.Reset()
		}
	}
	for pos := 0; pos < len(text); pos++ {
		ch := text[pos]
		switch {
		case ch == '\\' && pos+1 < len(text):
			pos++
			word.WriteByte(text[pos])
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				word.WriteByte(ch)
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '#' && word.Len() == 0:
			for pos < len(text) && text[pos] != '\n' {
				pos++
			}
		case ch == '{' && pos > 0 && text[pos-1] == '$':
			// ${ssl_server_name} 中的花括号不是配置块边界。
			if end := strings.IndexByte(text[pos:], '}'); end >= 0 {
				word.WriteString(text[pos : pos+end+1])
				pos += end
			}
		case ch == ';' || ch == '{' || ch == '}':
			flush()
			if ch == ';' && len(fields) == 2 {
				switch fields[0] {
				case "pid":
					out.pid = fields[1]
				case "ssl_certificate":
					out.certs = append(out.certs, fields[1])
				}
			}
			fields = fields[:0]
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			flush()
		default:
			word.WriteByte(ch)
		}
	}
	return out
}

// check 运行一次 -T 完成语法检查和引用检查，兼容直接引用证书和变量路径。
func (i *instance) check(ctx context.Context, dir string) ([32]byte, bool, error) {
	data, err := i.run(ctx, "-T")
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("nginx 配置测试失败: %w", err)
	}
	d := parseDirectives(string(data))
	pid := i.defaultPID
	if d.pid != "" {
		pid = resolvePath(i.prefix, d.pid)
	}
	if !samePath(i.pidFile, pid) {
		return [32]byte{}, false, fmt.Errorf("Nginx 生效的 pid 路径与已检查的实例不一致，已停止重载")
	}
	for _, cert := range d.certs {
		path := resolvePath(filepath.Dir(i.conf), cert)
		if strings.Contains(cert, "$") || samePath(path, filepath.Join(dir, "cert.pem")) || samePath(path, filepath.Join(dir, "fullchain.pem")) {
			return sha256.Sum256(data), true, nil
		}
	}
	return sha256.Sum256(data), false, nil
}

// samePath 同时支持直接路径和 /var/run 指向 /run 等符号链接。
func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	left, err := os.Stat(a)
	if err != nil {
		return false
	}
	right, err := os.Stat(b)
	return err == nil && os.SameFile(left, right)
}

// IsNginxAvailable 仅检查默认 nginx 命令是否可用，不推断服务是否运行。
func IsNginxAvailable() bool {
	_, err := exec.LookPath("nginx")
	return err == nil
}

// TestNginxConfig 显式检查默认实例的配置。
func TestNginxConfig() error { return TestNginxConfigWithContext(context.Background()) }

// TestNginxConfigWithContext 仅在能够确认 Master 时执行检查，避免生成空 PID 文件。
func TestNginxConfigWithContext(ctx context.Context) error {
	i, err := discover(ctx, config.NginxConfig{})
	if err != nil {
		return err
	}
	if _, err = i.current(ctx); err != nil {
		return err
	}
	_, err = i.run(ctx, "-t")
	return err
}

// ReloadNginx 请求默认实例平滑重载，不承诺证书已生效。
func ReloadNginx() error { return ReloadNginxWithContext(context.Background()) }

// ReloadNginxWithContext 仅确认重载请求已发出；部署流程另外检查 Worker 和实际证书。
func ReloadNginxWithContext(ctx context.Context) error {
	i, err := discover(ctx, config.NginxConfig{})
	if err != nil {
		return err
	}
	before, err := i.current(ctx)
	if err != nil {
		return err
	}
	if _, _, err = i.check(ctx, ""); err != nil {
		return err
	}
	return i.signal(ctx, before)
}

// signal 在检查和发送之间再次核对 Master，避免检查期间实例已切换。
func (i *instance) signal(ctx context.Context, before processes) error {
	current, err := i.current(ctx)
	if err != nil {
		return err
	}
	if !current.sameMaster(before) {
		return fmt.Errorf("Nginx Master 已变化，取消重载")
	}
	if _, err = i.run(ctx, "-s", "reload"); err != nil {
		return fmt.Errorf("发送 Nginx 重载请求失败: %w", err)
	}
	logger.Info("已发送 Nginx 平滑重载请求，等待确认")
	return nil
}
