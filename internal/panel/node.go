package panel

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Node 是节点的全部设置，任何一项变化都需要重启代理。
type Node struct {
	Protocol   Protocol
	Listen     string // 为空时监听所有地址
	Port       int
	SpeedLimit int // 整个节点的限速，单位为 Mbps，0 为不限

	Transport Transport
	Security  Security

	VLess       VLessSettings
	Shadowsocks ShadowsocksSettings
	Hysteria    HysteriaSettings

	AuditRules []AuditRule
	WhiteList  []string // 不受拦截的规则
	// Routes 决定没有被拦截的连接从哪里访问，先匹配的生效，都不匹配时直连。没有使用代理时为空
	Routes []Route

	// Ignored 是面板中设置了、但节点不支持的功能，只用于提示
	Ignored []string
}

// AuditRule 是一条拦截规则，同一个 ID 可以有多条。
//
// 规则的写法为 domain:、full:、regexp:、geosite:、ip:、geoip:、port:、protocol:，没有前缀的是域名关键字。
type AuditRule struct {
	ID   int64
	Rule string
}

// Route 是一条路由规则，满足任意一个匹配条件即可。写法与 AuditRule 相同，另外 * 匹配全部地址。
type Route struct {
	Rules    []string
	Outbound *Outbound // 为 nil 时直连
}

// Outbound 是访问目标时经过的代理服务器。
type Outbound struct {
	Protocol Protocol
	Server   string
	Port     int
	Username string // 只用于 SOCKS5 和 HTTP
	Password string // VMess、VLESS 为 UUID
	Cipher   string
	Flow     string

	Transport Transport // 只使用 Type、Path 和 ServiceName
	Security  SecurityType
	SNI       string // 为空时使用 Server
	// Reality 的公钥与 Short ID
	PublicKey string
	ShortID   string
	// ObfsPassword 是 Hysteria 2 的混淆密码，为空时不混淆
	ObfsPassword string
}

type Protocol string

const (
	VMess       Protocol = "vmess"
	VLess       Protocol = "vless"
	Trojan      Protocol = "trojan"
	Shadowsocks Protocol = "shadowsocks"
	Hysteria    Protocol = "hysteria"
	Socks       Protocol = "socks"
	HTTP        Protocol = "http"
)

// ParseProtocol 检查 xray-core 是否支持该协议，接受面板使用的别名。
func ParseProtocol(s string) (Protocol, error) {
	switch s {
	case "v2ray":
		return VMess, nil
	case "hysteria2":
		return Hysteria, nil
	}
	switch p := Protocol(s); p {
	case VMess, VLess, Trojan, Shadowsocks, Hysteria, Socks, HTTP:
		return p, nil
	default:
		return "", fmt.Errorf("不支持的协议 %q，可用的有 vmess、vless、trojan、shadowsocks、hysteria、socks、http", s)
	}
}

type TransportType string

const (
	Raw         TransportType = "raw"
	WebSocket   TransportType = "ws"
	GRPC        TransportType = "grpc"
	HTTPUpgrade TransportType = "httpupgrade"
	XHTTP       TransportType = "xhttp"
	MKCP        TransportType = "mkcp"
)

// Transport 是传输方式，用于 VMess、VLESS 和 Trojan。
type Transport struct {
	Type        TransportType
	Path        string   // WebSocket、HTTPUpgrade、XHTTP
	HeaderPaths []string // Raw 的 HTTP 伪装头中的路径，为空时不伪装
	ServiceName string   // gRPC
	XHTTPMode   string
	XHTTPExtra  map[string]any // 键名与 xray-core 相同
	MKCP        MKCPSettings

	// AcceptProxyProtocol 用于所有使用 TCP 的协议，包括没有传输方式的 Shadowsocks
	AcceptProxyProtocol bool
	// ForceProxyProtocol 表示开启 AcceptProxyProtocol 后，拒绝没有该协议头的连接
	ForceProxyProtocol bool
	// TrustedXForwardedFor 不为空时，请求带有其中任一请求头才采用 X-Forwarded-For 中的 IP。
	// 为空时自动采用 X-Real-IP 或 X-Forwarded-For
	TrustedXForwardedFor []string
}

// MKCPSettings 中为 0 的项目使用 xray-core 的默认值。
type MKCPSettings struct {
	Header           string // 伪装类型，名称与 xray-core 相同，为空时不伪装
	Seed             string
	MTU              int
	TTI              int
	UplinkCapacity   int
	DownlinkCapacity int
}

type SecurityType string

const (
	NoSecurity SecurityType = "none"
	TLS        SecurityType = "tls"
	Reality    SecurityType = "reality"
)

type Security struct {
	Type SecurityType

	// 面板下发的 PEM 证书，本机没有设置证书文件时使用
	Certificate string
	PrivateKey  string
	// ECHKey 是一组 ECH 私钥，每个为 长度、X25519 私钥、长度、ECHConfig，长度占 2 字节
	ECHKey []byte

	Reality RealitySettings
}

// SetECHKey 解析类型为 ECH KEYS 的 PEM，为空时不启用 ECH。
func (s *Security) SetECHKey(text string) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return errors.New("ECH 密钥格式不正确")
	}
	s.ECHKey = block.Bytes
	return nil
}

type RealitySettings struct {
	Dest        string
	ServerNames []string
	PrivateKey  string
	ShortIDs    []string
}

type VLessSettings struct {
	Flow       string
	Decryption string // 为空时不加密
}

type ShadowsocksSettings struct {
	Cipher string
	Key    string // 节点密钥，只用于 Shadowsocks 2022
}

// KeySize 返回 Shadowsocks 2022 的密钥长度，其他加密方式为 0。
func (s ShadowsocksSettings) KeySize() int {
	switch s.Cipher {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm":
		return 32
	default:
		return 0
	}
}

// HysteriaSettings 是 Hysteria 2 的设置。
type HysteriaSettings struct {
	ObfsPassword string // Salamander 混淆的密码，为空时不混淆
	UpMbps       int
	DownMbps     int
}
