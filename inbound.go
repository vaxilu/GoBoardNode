package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vmess "github.com/xtls/xray-core/proxy/vmess/inbound"
	"google.golang.org/protobuf/proto"
)

type Protocol string

const (
	VMess       Protocol = "vmess"
	VLess       Protocol = "vless"
	Trojan      Protocol = "trojan"
	Shadowsocks Protocol = "shadowsocks"
	Hysteria    Protocol = "hysteria"
	Socks       Protocol = "socks"
)

// ParseProtocol 检查 xray-core 是否支持该协议。
func ParseProtocol(s string) (Protocol, error) {
	switch p := Protocol(s); p {
	case VMess, VLess, Trojan, Shadowsocks, Hysteria, Socks:
		return p, nil
	default:
		return "", fmt.Errorf("不支持的协议 %q，可用的有 vmess、vless、trojan、shadowsocks、hysteria、socks", s)
	}
}

// Config 是面板下发的协议配置，各协议只使用其中一部分字段。
type Config struct {
	Port int `json:"port"`

	StreamType    string `json:"stream_type"`
	TLSType       string `json:"tls_type"`
	Path          string `json:"path"`
	ServiceName   string `json:"service_name"`
	XHTTPSettings struct {
		Path  string         `json:"path"`
		Mode  string         `json:"mode"`
		Extra map[string]any `json:"extra"`
	} `json:"xhttp_settings"`
	ECHKey string `json:"ech_key"`

	Flow        string   `json:"flow"`
	Decryption  string   `json:"decryption"`
	ServerNames []string `json:"server_names"`
	PrivateKey  string   `json:"private_key"`
	ShortIDs    []string `json:"short_ids"`
	Dest        string   `json:"dest"`

	Cipher   string `json:"cipher"`
	Password string `json:"password"`

	Obfs         string `json:"obfs"`
	ObfsPassword string `json:"obfs_password"`
	UpMbps       int    `json:"up_mbps"`
	DownMbps     int    `json:"down_mbps"`
}

// Certificate 是节点使用的证书文件。
type Certificate struct{ CertFile, KeyFile string }

const inboundTag = "node"

var ssNetworks = []net.Network{net.Network_TCP, net.Network_UDP}

// inbound 生成入站配置。users 只用于 SOCKS5，其他协议在启动后逐个添加。
func (c *Config) inbound(p Protocol, cert Certificate, sniff bool, users []User) (*core.InboundHandlerConfig, error) {
	settings, err := c.streamSettings(p, cert)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	var stream conf.StreamConfig
	if err := json.Unmarshal(raw, &stream); err != nil {
		return nil, err
	}
	streamConfig, err := stream.Build()
	if err != nil {
		return nil, err
	}
	proxy, err := c.proxySettings(p, users)
	if err != nil {
		return nil, err
	}
	return &core.InboundHandlerConfig{
		Tag: inboundTag,
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			PortList:       &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(c.Port))}},
			StreamSettings: streamConfig,
			// 识别出的域名只用于匹配规则，仍然连接客户端指定的地址
			SniffingSettings: &proxyman.SniffingConfig{Enabled: sniff, RouteOnly: true, DestinationOverride: []string{"http", "tls", "quic"}},
		}),
		ProxySettings: serial.ToTypedMessage(proxy),
	}, nil
}

func (c *Config) proxySettings(p Protocol, users []User) (proto.Message, error) {
	switch p {
	case VMess:
		return &vmess.Config{}, nil
	case VLess:
		decryption := c.Decryption
		if decryption == "" {
			decryption = "none"
		}
		return (&conf.VLessInboundConfig{Decryption: decryption}).Build()
	case Trojan:
		return &trojan.ServerConfig{}, nil
	case Shadowsocks:
		if c.Obfs != "" && c.Obfs != "plain" {
			return nil, errors.New("xray-core 不支持 Shadowsocks 的 simple-obfs 混淆")
		}
		if c.is2022() {
			return &shadowsocks_2022.MultiUserServerConfig{Method: c.Cipher, Key: c.Password, Network: ssNetworks}, nil
		}
		if _, err := c.cipherType(); err != nil {
			return nil, err
		}
		return &shadowsocks.ServerConfig{Network: ssNetworks}, nil
	case Hysteria:
		return &hysteria.ServerConfig{}, nil
	case Socks:
		accounts := make(map[string]string, len(users))
		for _, u := range users {
			accounts[u.Username] = u.Password
		}
		return &socks.ServerConfig{AuthType: socks.AuthType_PASSWORD, Accounts: accounts, UdpEnabled: true}, nil
	default:
		panic("未知协议：" + string(p))
	}
}

// account 返回用户在该协议上的凭据。
func (c *Config) account(p Protocol, u User) (proto.Message, error) {
	switch p {
	case VMess:
		return (&conf.VMessAccount{ID: u.UUID}).Build(), nil
	case VLess:
		return &vless.Account{Id: u.UUID, Flow: c.Flow}, nil
	case Trojan:
		return &trojan.Account{Password: u.Password}, nil
	case Shadowsocks:
		if c.is2022() {
			return &shadowsocks_2022.Account{Key: u.Password}, nil
		}
		cipher, err := c.cipherType()
		return &shadowsocks.Account{Password: u.Password, CipherType: cipher}, err
	case Hysteria:
		return &account.Account{Auth: u.Password}, nil
	case Socks:
		return nil, errors.New("SOCKS5 的用户在入站配置中")
	default:
		panic("未知协议：" + string(p))
	}
}

// memoryUser 把用户转换为 xray-core 的形式，email 用来在 dispatcher 和流量统计中标识用户。
func (c *Config) memoryUser(p Protocol, u User, email string) (*protocol.MemoryUser, error) {
	acc, err := c.account(p, u)
	if err != nil {
		return nil, err
	}
	return (&protocol.User{Email: email, Account: serial.ToTypedMessage(acc)}).ToMemoryUser()
}

func (c *Config) is2022() bool { return strings.HasPrefix(c.Cipher, "2022-") }

func (c *Config) cipherType() (shadowsocks.CipherType, error) {
	switch c.Cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	default:
		return 0, fmt.Errorf("xray-core 不支持 Shadowsocks 加密方式 %s", c.Cipher)
	}
}

// streamSettings 生成 xray-core 的 streamSettings。
func (c *Config) streamSettings(p Protocol, cert Certificate) (map[string]any, error) {
	s := map[string]any{}
	tlsType := c.TLSType
	switch p {
	case Hysteria:
		tlsType = "tls"
		c.hysteriaStream(s)
	case Shadowsocks:
	case Trojan:
		// 面板中早期的 Trojan 节点没有 tls_type
		if tlsType == "" {
			tlsType = "tls"
		}
		if err := c.transport(s); err != nil {
			return nil, err
		}
	case VMess, VLess, Socks:
		if err := c.transport(s); err != nil {
			return nil, err
		}
	default:
		panic("未知协议：" + string(p))
	}
	switch tlsType {
	case "", "none":
	case "tls":
		if cert.CertFile == "" || cert.KeyFile == "" {
			return nil, errors.New("节点使用 TLS，需要设置 cert_file 与 key_file")
		}
		tls := map[string]any{"certificates": []any{map[string]any{"certificateFile": cert.CertFile, "keyFile": cert.KeyFile}}}
		if c.ECHKey != "" {
			block, _ := pem.Decode([]byte(c.ECHKey))
			if block == nil {
				return nil, errors.New("ECH 密钥格式不正确")
			}
			tls["echServerKeys"] = base64.StdEncoding.EncodeToString(block.Bytes)
		}
		s["security"], s["tlsSettings"] = "tls", tls
	case "reality":
		// xray-core 默认只接受较新的 Xray 客户端，而 mihomo、sing-box 自报的版本是 1.8.x
		s["security"], s["realitySettings"] = "reality", map[string]any{
			"minClientVer": "1.8.0",
			"target":       c.Dest, "serverNames": c.ServerNames, "privateKey": c.PrivateKey, "shortIds": c.ShortIDs,
		}
	default:
		return nil, fmt.Errorf("不支持的 TLS 类型 %s", tlsType)
	}
	return s, nil
}

func (c *Config) transport(s map[string]any) error {
	switch c.StreamType {
	case "", "tcp": // SOCKS5 没有传输方式
		s["network"] = "raw"
	case "http":
		s["network"] = "raw"
		s["rawSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": map[string]any{"path": []string{c.Path}}}}
	case "ws":
		s["network"], s["wsSettings"] = "ws", map[string]any{"path": c.Path}
	case "grpc":
		s["network"], s["grpcSettings"] = "grpc", map[string]any{"serviceName": c.ServiceName}
	case "xhttp":
		x := c.XHTTPSettings
		extra := maps.Clone(x.Extra)
		// 面板使用 xray-core 改名前的键名
		for from, to := range map[string]string{"sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey"} {
			if v, ok := extra[from]; ok {
				extra[to] = v
				delete(extra, from)
			}
		}
		settings := map[string]any{"path": x.Path, "mode": x.Mode}
		if extra != nil {
			settings["extra"] = extra
		}
		// 不检查 Host：子节点可以使用与父节点不同的 Host
		s["network"], s["xhttpSettings"] = "xhttp", settings
	case "h2":
		return errors.New("xray-core 已移除 HTTP/2 传输，请改用 XHTTP 或 gRPC")
	default:
		return fmt.Errorf("不支持的传输方式 %s", c.StreamType)
	}
	return nil
}

func (c *Config) hysteriaStream(s map[string]any) {
	mask := map[string]any{"quicParams": map[string]any{
		"brutalUp": fmt.Sprintf("%d mbps", c.UpMbps), "brutalDown": fmt.Sprintf("%d mbps", c.DownMbps),
	}}
	if c.Obfs == "salamander" {
		mask["udp"] = []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": c.ObfsPassword}}}
	}
	s["network"], s["hysteriaSettings"], s["finalmask"] = "hysteria", map[string]any{"version": 2}, mask
}
