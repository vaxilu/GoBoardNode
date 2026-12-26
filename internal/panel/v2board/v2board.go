// Package v2board 对接 v2board（wyx2685 的修改版）中的 v2node 节点。
package v2board

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"goboard-node/internal/panel"
	"goboard-node/internal/panel/uniproxy"
)

type Panel struct {
	*uniproxy.Client
	protocol panel.Protocol
}

func New(rawURL, key string, nodeID int, serverType string) (*Panel, error) {
	protocol, err := panel.ParseProtocol(serverType)
	if err != nil {
		return nil, err
	}
	// 面板按 node_type 区分节点表，v2node 表中包含各种协议的节点
	client, err := uniproxy.New(rawURL, key, nodeID, "v2node")
	if err != nil {
		return nil, err
	}
	return &Panel{client, protocol}, nil
}

type config struct {
	uniproxy.Config
	Status  string `json:"status"` // 失败时为 fail，HTTP 状态码仍为 200
	Message string `json:"message"`

	Protocol             string              `json:"protocol"`
	ListenIP             string              `json:"listen_ip"`
	NetworkSettings      json.RawMessage     `json:"network_settings"`
	ObfsPassword         string              `json:"obfs_password"`
	TrustedXForwardedFor uniproxy.StringList `json:"trusted_x_forwarded_for"`

	Encryption         string `json:"encryption"`
	EncryptionSettings uniproxy.Object[struct {
		Mode          string `json:"mode"`
		Ticket        string `json:"ticket"`
		ServerPadding string `json:"server_padding"`
		PrivateKey    string `json:"private_key"`
	}] `json:"encryption_settings"`
	TLSSettings uniproxy.Object[tlsSettings] `json:"tls_settings"`
}

type tlsSettings struct {
	uniproxy.Reality
	CertMode    string `json:"cert_mode"`
	Certificate string `json:"tls_cert"`
	CertKey     string `json:"tls_key"`
	ECH         string `json:"ech"` // 只有 custom 需要节点的私钥
	ECHKey      string `json:"ech_key"`
}

func (p *Panel) Pull(ctx context.Context) (panel.State, error) {
	var c config
	if err := p.Get(ctx, "/api/v2/server/config", &c); err != nil {
		return panel.State{}, err
	}
	node, err := c.node(p.protocol)
	if err != nil {
		return panel.State{}, err
	}
	users, err := p.Users(ctx, node)
	if err != nil {
		return panel.State{}, err
	}
	return panel.State{PullInterval: int(c.BaseConfig.PullInterval), PushInterval: int(c.BaseConfig.PushInterval), Node: node, Users: users}, nil
}

func (c *config) node(p panel.Protocol) (panel.Node, error) {
	if c.Status == "fail" {
		return panel.Node{}, fmt.Errorf("面板拒绝了请求：%s，请检查 webapi_key 与 nodes", c.Message)
	}
	if protocol, err := panel.ParseProtocol(c.Protocol); err != nil {
		return panel.Node{}, err
	} else if protocol != p {
		return panel.Node{}, fmt.Errorf("nodes 中的协议为 %s，面板中该节点的协议为 %s", p, protocol)
	}
	c.Config.NetworkSettings, c.Config.ObfsPassword = c.NetworkSettings, c.ObfsPassword
	c.Version = 2
	if p == panel.Shadowsocks {
		var obfs uniproxy.Object[struct{ Path, Host string }]
		if len(c.NetworkSettings) > 0 && json.Unmarshal(c.NetworkSettings, &obfs) == nil && (obfs.Value.Path != "" || obfs.Value.Host != "") {
			return panel.Node{}, errors.New("xray-core 不支持 Shadowsocks 的 http 混淆")
		}
	}
	n, err := c.Node(p)
	if err != nil {
		return n, err
	}
	n.Listen, n.Transport.TrustedXForwardedFor = c.ListenIP, c.TrustedXForwardedFor
	if p == panel.VLess {
		n.VLess.Decryption = c.decryption()
	}
	tls := &c.TLSSettings.Value
	switch n.Security.Type {
	case panel.NoSecurity:
	case panel.TLS:
		if tls.CertMode == "remote" {
			n.Security.Certificate, n.Security.PrivateKey = tls.Certificate, tls.CertKey
		}
		if tls.ECH == "custom" {
			if n.Security.ECHKey, err = tls.echKey(); err != nil {
				return n, err
			}
		}
	case panel.Reality:
		n.Security.Reality = tls.Settings()
	}
	return n, nil
}

// decryption 拼接 xray-core 的 VLESS 加密参数，填充可以省略。
func (c *config) decryption() string {
	if c.Encryption == "" || c.Encryption == "none" {
		return ""
	}
	s := c.EncryptionSettings.Value
	parts := []string{c.Encryption, s.Mode, s.Ticket}
	if s.ServerPadding != "" {
		parts = append(parts, s.ServerPadding)
	}
	return strings.Join(append(parts, s.PrivateKey), ".")
}

// echKey 解析面板生成的密钥：长度、ECHConfig、数量（固定为 1）、config_id、长度、私钥。
// 长度与数量占 2 字节，config_id 占 1 字节。手动填写的可以是 PEM。
func (t *tlsSettings) echKey() ([]byte, error) {
	if strings.Contains(t.ECHKey, "-----BEGIN") {
		var s panel.Security
		err := s.SetECHKey(t.ECHKey)
		return s.ECHKey, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t.ECHKey))
	const keySize = 32
	be := binary.BigEndian
	if err == nil && len(raw) > 2 {
		size := int(be.Uint16(raw))
		if config, rest := raw[2:], 2+1+2+keySize; len(config) == size+rest && be.Uint16(config[size:]) == 1 {
			key := append(be.AppendUint16(nil, keySize), config[size+rest-keySize:]...)
			return append(be.AppendUint16(key, uint16(size)), config[:size]...), nil
		}
	}
	return nil, errors.New("ECH 密钥格式不正确")
}

// ReportStatus 不上报：v2board 没有服务器负载的接口。
func (p *Panel) ReportStatus(context.Context, panel.Status) error { return nil }
