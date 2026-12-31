package platform

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

// windowsTrial 只在当前系统与证书库通过隔离验收并启用后用于换证。
type windowsTrial struct{}

// trialKey 使用锁定的 IPv4 回环端口，端口字段须转成网络字节序。
func trialKey(port int) sslKeyIP {
	buf := new(windows.RawSockaddrAny)
	addr := (*windows.RawSockaddrInet4)(unsafe.Pointer(buf))
	addr.Family, addr.Port = windows.AF_INET, bits.ReverseBytes16(uint16(port))
	addr.Addr = [4]byte{127, 0, 0, 1}
	return sslKeyIP{Address: buf}
}

// lookup 再次核对系统返回的地址，拒绝把通配地址或其他 IP 解释成自己的注册。
func (windowsTrial) lookup(port int) (trialEntry, error) {
	item, err := queryRegistration(httpSSL, &sslQuery[sslKeyIP]{Key: trialKey(port)})
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
		return trialEntry{}, nil
	}
	if err != nil {
		return trialEntry{}, err
	}
	address := (*windows.RawSockaddrInet4)(unsafe.Pointer(item.Key.Address))
	if address == nil || address.Family != windows.AF_INET || address.Addr != [4]byte{127, 0, 0, 1} || int(bits.ReverseBytes16(address.Port)) != port {
		return trialEntry{}, errors.New("HTTP.sys 试绑地址与预期不一致")
	}
	cert, err := item.Params.identity()
	if err != nil {
		return trialEntry{}, err
	}
	return trialEntry{Port: port, Owner: strings.Trim(item.Params.App.String(), "{}"), Certificate: cert}, nil
}

// create 使用只允许新增的系统接口，不调用覆盖配置的更新接口。
func (windowsTrial) create(e trialEntry) error {
	proc := httpAPI.NewProc("HttpSetServiceConfiguration")
	if err := proc.Find(); err != nil {
		return err
	}
	id, err := windows.GUIDFromString("{" + e.Owner + "}")
	if err != nil {
		return err
	}
	store, err := windows.UTF16PtrFromString(e.Certificate.Store)
	if err != nil {
		return err
	}
	hash, err := hex.DecodeString(e.Certificate.Hash)
	if err != nil || len(hash) != 20 {
		return errors.New("试绑指纹无效")
	}
	item := sslRegistration[sslKeyIP]{Key: trialKey(e.Port), Params: sslParams{App: id, Store: store, HashSize: uint32(len(hash)), Hash: &hash[0]}}
	status, _, _ := proc.Call(0, httpSSL, uintptr(unsafe.Pointer(&item)), unsafe.Sizeof(item), 0)
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

// remove 只向 Windows 传回已经再次核实的回环键。
func (w windowsTrial) remove(e trialEntry) error {
	proc := httpAPI.NewProc("HttpDeleteServiceConfiguration")
	if err := proc.Find(); err != nil {
		return err
	}
	current, err := w.lookup(e.Port)
	if err != nil {
		return err
	}
	if !e.owns(current) {
		return errors.New("试绑定归属已变化")
	}
	item := sslRegistration[sslKeyIP]{Key: trialKey(e.Port)}
	status, _, _ := proc.Call(0, httpSSL, uintptr(unsafe.Pointer(&item)), unsafe.Sizeof(item), 0)
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

// trialLoopback 仅使用系统分配且被测试进程占有的回环端口，退出时独立复核清理结果。
func trialLoopback(ctx context.Context, dir *os.Root, cert deploy.Identity) error {
	end, err := httpConfigSession()
	if err != nil {
		return err
	}
	defer end()
	if err = recoverTrial(dir, windowsTrial{}); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	port := listener.Addr().(*net.TCPAddr).Port
	if err = ensureTrialPort(work, port); err != nil {
		return err
	}
	return runTrial(work, dir, windowsTrial{}, port, cert)
}

// ensureTrialPort 试绑或验收前检查所有地址、SNI 主机和集中存储，避免复用仅登记而未监听的端口。
func ensureTrialPort(ctx context.Context, port int) error {
	free, err := availableRegistration(ctx, deploy.Endpoint{IP: "0.0.0.0", Port: port})
	if err != nil {
		return fmt.Errorf("无法确认 HTTP.sys 测试端口是否空闲: %w", err)
	}
	if !free {
		return errors.New("HTTP.sys 测试端口已有其他注册，请重试")
	}
	return nil
}

// recoveryDirectory 只能在持有整机操作锁时打开，拒绝复用可由普通用户控制的目录。
func recoveryDirectory() (*os.Root, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(base, "ANSSLRecovery")
	if err = checkPrivateDir(path); err != nil {
		return nil, err
	}
	return os.OpenRoot(path)
}

// recoverRegistration 优先清除本次机器上的中断意图，无待清理项时无需加载系统 HTTP API。
func recoverRegistration(dir *os.Root) error {
	raw, err := readCipher(dir, trialFile, 2048)
	if err != nil || raw == nil {
		return err
	}
	end, err := httpConfigSession()
	if err != nil {
		return err
	}
	defer end()
	return recoverTrial(dir, windowsTrial{})
}

// RecoverTrial 在接管时处理上次意外退出，独立于试绑开关和网络连接。
func (Machine) RecoverTrial() error {
	dir, err := recoveryDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	return recoverRegistration(dir)
}

// trialApproval 将实测结果限定到本机的系统构建、架构、实现版本与具体证书库。
func trialApproval(store string) string {
	return fmt.Sprintf("anssl-http-trial/v1/%d/%s/%s", windows.RtlGetVersion().BuildNumber, runtime.GOARCH, store)
}

// Trial 对尚未通过独立试绑验收的机器沿用原有机器密钥预检，已启用时任何异常均阻止切换。
func (Machine) Trial(ctx context.Context, id deploy.Identity, der []byte) error {
	if err := checkStoredKey(ctx, id, der); err != nil {
		return err
	}
	dir, err := recoveryDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = recoverRegistration(dir); err != nil {
		return err
	}
	data, err := readCipher(dir, "http-trial-"+id.Store+".enabled", 256)
	if err != nil || data == nil {
		return err
	}
	if string(data) != trialApproval(id.Store) {
		return errors.New("当前系统或试绑版本已变化，请在隔离环境重新验收")
	}
	return trialLoopback(ctx, dir, id)
}
