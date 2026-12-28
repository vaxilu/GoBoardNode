package xray

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vmess "github.com/xtls/xray-core/proxy/vmess/inbound"
	"google.golang.org/protobuf/proto"

	"goboard-node/internal/panel"
)

// Certificate 是本机的证书文件，两项都设置时优先于面板下发的证书。
type Certificate struct{ CertFile, KeyFile string }

const inboundTag = "node"

var ssNetworks = []net.Network{net.Network_TCP, net.Network_UDP}

// inboundBuilder 把节点设置转换为 xray-core 的入站与用户。
type inboundBuilder struct {
	node panel.Node
	cert Certificate
}

// config 生成入站配置。users 只用于 SOCKS5 与 HTTP，其他协议在启动后逐个添加。
func (b *inboundBuilder) config(users []panel.User) (*core.InboundHandlerConfig, error) {
	settings, err := b.streamSettings()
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
	b.wrapTransport(streamConfig)
	proxy, err := b.proxySettings(users)
	if err != nil {
		return nil, err
	}
	receiver := &proxyman.ReceiverConfig{
		PortList:       &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(b.node.Port))}},
		StreamSettings: streamConfig,
		// 识别出的域名只用于匹配规则，仍然连接客户端指定的地址
		SniffingSettings: &proxyman.SniffingConfig{
			Enabled: len(b.node.AuditRules)+len(b.node.WhiteList)+len(b.node.Routes) > 0, RouteOnly: true, DestinationOverride: []string{"http", "tls", "quic"},
		},
	}
	if b.node.Listen != "" {
		address := net.ParseAddress(b.node.Listen)
		if !address.Family().IsIP() {
			return nil, fmt.Errorf("监听地址应为 IP：%s", b.node.Listen)
		}
		receiver.Listen = net.NewIPOrDomain(address)
	}
	return &core.InboundHandlerConfig{
		Tag: inboundTag, ReceiverSettings: serial.ToTypedMessage(receiver), ProxySettings: serial.ToTypedMessage(proxy),
	}, nil
}

func (b *inboundBuilder) proxySettings(users []panel.User) (proto.Message, error) {
	switch b.node.Protocol {
	case panel.VMess:
		return &vmess.Config{}, nil
	case panel.VLess:
		decryption := b.node.VLess.Decryption
		if decryption == "" {
			decryption = "none"
		}
		return (&conf.VLessInboundConfig{Decryption: decryption}).Build()
	case panel.Trojan:
		return &trojan.ServerConfig{}, nil
	case panel.Shadowsocks:
		ss := b.node.Shadowsocks
		if ss.KeySize() > 0 {
			return &shadowsocks_2022.MultiUserServerConfig{Method: ss.Cipher, Key: ss.Key, Network: ssNetworks}, nil
		}
		if _, err := b.cipherType(); err != nil {
			return nil, err
		}
		return &shadowsocks.ServerConfig{Network: ssNetworks}, nil
	case panel.Hysteria:
		return &hysteria.ServerConfig{}, nil
	case panel.Socks:
		return &socks.ServerConfig{AuthType: socks.AuthType_PASSWORD, Accounts: b.accounts(users), UdpEnabled: true}, nil
	case panel.HTTP:
		// 没有用户时 xray-core 不要求认证，这样的连接由 Dispatcher 拒绝
		return &http.ServerConfig{Accounts: b.accounts(users)}, nil
	default:
		panic("未知协议：" + string(b.node.Protocol))
	}
}

func (b *inboundBuilder) accounts(users []panel.User) map[string]string {
	accounts := make(map[string]string, len(users))
	for _, u := range users {
		accounts[u.Username] = u.Password
	}
	return accounts
}

// account 返回用户在该协议上的凭据。
func (b *inboundBuilder) account(u panel.User) (proto.Message, error) {
	switch b.node.Protocol {
	case panel.VMess:
		return (&conf.VMessAccount{ID: u.Password}).Build(), nil
	case panel.VLess:
		return &vless.Account{Id: u.Password, Flow: b.node.VLess.Flow}, nil
	case panel.Trojan:
		return &trojan.Account{Password: u.Password}, nil
	case panel.Shadowsocks:
		if b.node.Shadowsocks.KeySize() > 0 {
			return &shadowsocks_2022.Account{Key: u.Password}, nil
		}
		cipher, err := b.cipherType()
		return &shadowsocks.Account{Password: u.Password, CipherType: cipher}, err
	case panel.Hysteria:
		return &account.Account{Auth: u.Password}, nil
	case panel.Socks, panel.HTTP:
		return nil, errors.New("SOCKS5 与 HTTP 的用户在入站配置中")
	default:
		panic("未知协议：" + string(b.node.Protocol))
	}
}

// memoryUser 把用户转换为 xray-core 的形式，email 用来在 dispatcher 和流量统计中标识用户。
func (b *inboundBuilder) memoryUser(u panel.User, email string) (*protocol.MemoryUser, error) {
	acc, err := b.account(u)
	if err != nil {
		return nil, err
	}
	return (&protocol.User{Email: email, Account: serial.ToTypedMessage(acc)}).ToMemoryUser()
}

func (b *inboundBuilder) cipherType() (shadowsocks.CipherType, error) {
	switch b.node.Shadowsocks.Cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305, nil
	default:
		return 0, fmt.Errorf("xray-core 不支持多用户的 Shadowsocks 加密方式 %s", b.node.Shadowsocks.Cipher)
	}
}
