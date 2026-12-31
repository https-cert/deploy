package platform

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"unsafe"
	"uuid"

	"github.com/https-cert/deploy/native/internal/deploy"
	"golang.org/x/sys/windows"
)

const csrProvider = "Microsoft Software Key Storage Provider"

var (
	openProvider    = ncrypt.NewProc("NCryptOpenStorageProvider")
	createKey       = ncrypt.NewProc("NCryptCreatePersistedKey")
	openKey         = ncrypt.NewProc("NCryptOpenKey")
	finalizeKey     = ncrypt.NewProc("NCryptFinalizeKey")
	getKeyProperty  = ncrypt.NewProc("NCryptGetProperty")
	exportPublic    = ncrypt.NewProc("NCryptExportKey")
	signDigest      = ncrypt.NewProc("NCryptSignHash")
	setCertProperty = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertSetCertificateContextProperty")
)

// machineSigner 只在本机申请期间持有 CNG 句柄，导出的数据仅限公开 P-256 点。
type machineSigner struct {
	provider uintptr          // provider 是软件密钥存储提供程序句柄。
	key      uintptr          // key 指向预写编号对应的计算机密钥。
	name     *uint16          // name 由固定前缀和已校验的 UUID 组成。
	public   *ecdsa.PublicKey // public 是 CNG 导出的公钥。
}

// Public 仅返回机器公钥，交由标准库构造和验证 CSR。
func (k *machineSigner) Public() crypto.PublicKey { return k.public }

// Sign 限定为 PKCS#10 的 SHA-256 签名，将 Windows 固定长度的 R、S 转为标准 DER。
func (k *machineSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, errors.New("CSR 签名参数无效")
	}
	var raw [64]byte
	var written uint32
	status, _, _ := signDigest.Call(k.key, 0, uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)), uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), uintptr(unsafe.Pointer(&written)), windows.CRYPT_SILENT)
	if status != 0 || written != 64 {
		return nil, errors.New("Windows 未能使用机器密钥签名")
	}
	return asn1.Marshal(struct {
		R *big.Int // R 是 ECDSA 签名的第一个整数。
		S *big.Int // S 是 ECDSA 签名的第二个整数。
	}{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
}

// close 只释放本次打开的句柄，签发和续装所依赖的持久密钥继续由系统保管。
func (k *machineSigner) close() {
	if k.key != 0 {
		freeKey.Call(k.key)
		k.key = 0
	}
	if k.provider != 0 {
		freeKey.Call(k.provider)
		k.provider = 0
	}
}

// loadPublic 校验密钥不可导出，限定 ECCPUBLICBLOB 类型、坐标宽度和曲线，拒绝复用未知容器。
func (k *machineSigner) loadPublic() error {
	policy, _ := windows.UTF16PtrFromString("Export Policy")
	var flags, written uint32
	status, _, _ := getKeyProperty.Call(k.key, uintptr(unsafe.Pointer(policy)), uintptr(unsafe.Pointer(&flags)), 4, uintptr(unsafe.Pointer(&written)), windows.CRYPT_SILENT)
	if status != 0 || written != 4 || flags != 0 {
		return errors.New("无法确认本机密钥不可导出")
	}
	format, _ := windows.UTF16PtrFromString("ECCPUBLICBLOB")
	var blob [72]byte
	status, _, _ = exportPublic.Call(k.key, 0, uintptr(unsafe.Pointer(format)), 0, uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), uintptr(unsafe.Pointer(&written)), windows.CRYPT_SILENT)
	if status != 0 || written != 72 || string(blob[:4]) != "ECS1" || binary.LittleEndian.Uint32(blob[4:8]) != 32 {
		return errors.New("无法读取机器密钥的 ECDSA P-256 公钥")
	}
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, blob[8:]...))
	if err != nil {
		return errors.New("机器密钥的公钥格式无效")
	}
	k.public = public
	return nil
}

// enrollmentKey 仅能在预留的 ANSSL 容器中创建新密钥。已有 CSR 始终打开原密钥，不允许覆盖或替换。
func enrollmentKey(e deploy.Enrollment, fresh bool) (*machineSigner, error) {
	id, err := uuid.Parse(e.ID)
	if err != nil || id == uuid.Nil() || id.String() != e.ID || fresh && len(e.CSR) > 0 {
		return nil, errors.New("机器申请编号无效")
	}
	name, _ := windows.UTF16PtrFromString("ANSSL-CSR-" + id.String())
	k := &machineSigner{name: name}
	provider, _ := windows.UTF16PtrFromString(csrProvider)
	status, _, _ := openProvider.Call(uintptr(unsafe.Pointer(&k.provider)), uintptr(unsafe.Pointer(provider)), 0)
	if status != 0 {
		return nil, errors.New("无法打开 Windows 密钥提供程序")
	}
	if !fresh {
		status, _, _ = openKey.Call(k.provider, uintptr(unsafe.Pointer(&k.key)), uintptr(unsafe.Pointer(name)), 0, windows.CRYPT_MACHINE_KEYSET|windows.CRYPT_SILENT)
		// 仅在进程于预写后、密钥落盘前退出时补建原容器。已签名请求的密钥丢失须重新申请。
		if status != 0 && (len(e.CSR) > 0 || uint32(status) != uint32(windows.NTE_BAD_KEYSET)) {
			k.close()
			return nil, errors.New("原机器密钥无法打开，请核对当前计算机和权限")
		}
	}
	if fresh || status != 0 {
		alg, _ := windows.UTF16PtrFromString("ECDSA_P256")
		status, _, _ = createKey.Call(k.provider, uintptr(unsafe.Pointer(&k.key)), uintptr(unsafe.Pointer(alg)), uintptr(unsafe.Pointer(name)), 0, windows.CRYPT_MACHINE_KEYSET)
		if status == 0 {
			status, _, _ = finalizeKey.Call(k.key, windows.CRYPT_SILENT)
		}
		if status != 0 {
			k.close()
			return nil, errors.New("创建机器密钥失败，请检查管理员权限和密钥提供程序")
		}
	}
	if err := k.loadPublic(); err != nil {
		k.close()
		return nil, err
	}
	return k, nil
}

// SignEnrollment 只对已记录的规范化主机名称签发 CSR，禁止以此接口签署任意外部数据。
func (Machine) SignEnrollment(ctx context.Context, e deploy.Enrollment, fresh bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(e.CSR) > 0 {
		return nil, errors.New("该申请已经签名")
	}
	k, err := enrollmentKey(e, fresh)
	if err != nil {
		return nil, err
	}
	defer k.close()
	return deploy.CreateCSR(e.Names, k)
}

// checkedEnrollment 要求签名有效、DNS 列表和实际机器密钥同时匹配才返回可用句柄。
func checkedEnrollment(ctx context.Context, e deploy.Enrollment) (*machineSigner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := e.Request()
	if err != nil {
		return nil, err
	}
	k, err := enrollmentKey(e, false)
	if err != nil {
		return nil, err
	}
	if !k.public.Equal(req.PublicKey) {
		k.close()
		return nil, errors.New("机器密钥与原 CSR 不匹配")
	}
	return k, nil
}

// CheckEnrollment 复查公开申请和机器公钥，预览阶段不修改任何系统存储。
func (Machine) CheckEnrollment(ctx context.Context, e deploy.Enrollment) error {
	k, err := checkedEnrollment(ctx, e)
	if err != nil {
		return err
	}
	k.close()
	return ctx.Err()
}

// keyProviderInfo 对应 Windows CRYPT_KEY_PROV_INFO，CNG 提供程序使用零类型和零旧式密钥规格。
type keyProviderInfo struct {
	container  *uint16 // container 是保存在机器密钥存储中的名称。
	provider   *uint16 // provider 指向指定的 CNG 提供程序名。
	kind       uint32  // kind 对 CNG 必须为零。
	flags      uint32  // flags 指定本机密钥集。
	count      uint32  // count 对 CNG 没有参数。
	parameters uintptr // parameters 对 CNG 必须为空。
	spec       uint32  // spec 对应 NCryptOpenKey 的 dwLegacyKeySpec。
}

// linkCertificate 在临时公开上下文上设置提供程序属性，确认系统能打开该私钥后再写入个人库。
func (k *machineSigner) linkCertificate(ctx context.Context, store windows.Handle, der []byte, upgrade bool) error {
	cert, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		return errors.New("Windows 无法解析签发证书")
	}
	defer windows.CertFreeCertificateContext(cert)
	provider, _ := windows.UTF16PtrFromString(csrProvider)
	info := keyProviderInfo{container: k.name, provider: provider, flags: windows.CRYPT_MACHINE_KEYSET}
	const certKeyProvInfoPropID = 2
	ok, _, _ := setCertProperty.Call(uintptr(unsafe.Pointer(cert)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return errors.New("无法关联本机 CSR 使用的机器密钥")
	}
	if err = checkMachineKey(cert); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if upgrade {
		// 补充公开副本时仅设置它的关联属性，避免已删除的副本被新建或重置其他属性。
		current, err := exactContext(store, der, false)
		if err != nil {
			return err
		}
		defer windows.CertFreeCertificateContext(current)
		ok, _, _ = setCertProperty.Call(uintptr(unsafe.Pointer(current)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&info)))
		if ok == 0 {
			return errors.New("为原副本关联机器密钥失败，请刷新后核对")
		}
		return nil
	}
	if err = windows.CertAddCertificateContextToStore(store, cert, windows.CERT_STORE_ADD_NEW, nil); err != nil {
		return errors.New("签发证书写入失败，请核对是否已有同一副本")
	}
	return nil
}

// InstallIssued 用原申请复核可信路径，精确关联个人库中的叶证书，补记时仅检查已写入的真实副本。
func (m Machine) InstallIssued(ctx context.Context, e deploy.Enrollment, b *deploy.Bundle, upgrade, recordOnly bool) error {
	k, err := checkedEnrollment(ctx, e)
	if err != nil {
		return err
	}
	defer k.close()
	if b == nil || b.Leaf == nil || b.Key != nil || upgrade && recordOnly {
		return errors.New("签发结果预览无效")
	}
	verified, err := e.IssuedCertificate(append([]*x509.Certificate{b.Leaf}, b.Chain...), nil)
	if err != nil {
		return err
	}
	if b.Hash != verified.Hash {
		return errors.New("签发结果与预览不一致")
	}
	id := deploy.Identity{Store: "My", Hash: verified.Hash}
	if !recordOnly {
		store, err := openStore("My", 0)
		if err != nil {
			return errors.New("无法打开计算机个人证书库")
		}
		defer windows.CertCloseStore(store, 0)
		if err = m.EnsureIssuers(ctx, verified); err != nil {
			return err
		}
		if err = k.linkCertificate(ctx, store, verified.Leaf.Raw, upgrade); err != nil {
			return err
		}
	}
	return m.CheckStored(ctx, id, verified.Leaf.Raw, verified.Issuers)
}
