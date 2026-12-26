// Package xboard 对接 Xboard。
package xboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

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
	client, err := uniproxy.New(rawURL, key, nodeID, string(protocol))
	if err != nil {
		return nil, err
	}
	return &Panel{client, protocol}, nil
}

type config struct {
	uniproxy.Config
	Decryption  string `json:"decryption"`
	Plugin      string `json:"plugin"` // Shadowsocks 的插件
	TLSSettings uniproxy.Object[struct {
		uniproxy.Reality
		ECH uniproxy.Object[struct {
			Enabled uniproxy.Bool `json:"enabled"`
			Key     string        `json:"key"`
		}] `json:"ech"`
	}] `json:"tls_settings"`
	CertConfig uniproxy.Object[struct {
		Mode        string `json:"cert_mode"`
		Certificate string `json:"cert_content"`
		PrivateKey  string `json:"key_content"`
	}] `json:"cert_config"`
	Multiplex uniproxy.Object[struct {
		Enabled uniproxy.Bool `json:"enabled"`
	}] `json:"multiplex"`
	CustomOutbounds uniproxy.Object[json.RawMessage] `json:"custom_outbounds"`
	CustomRoutes    uniproxy.Object[json.RawMessage] `json:"custom_routes"`
}

func (p *Panel) Pull(ctx context.Context) (panel.State, error) {
	var c config
	if err := p.Config(ctx, &c); err != nil {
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
	if p == panel.Shadowsocks && c.Plugin != "" {
		return panel.Node{}, fmt.Errorf("xray-core 不支持 Shadowsocks 的插件 %s", c.Plugin)
	}
	n, err := c.Node(p)
	if err != nil {
		return n, err
	}
	n.VLess.Decryption = c.Decryption
	tls := &c.TLSSettings.Value
	switch n.Security.Type {
	case panel.NoSecurity:
	case panel.TLS:
		if cert := c.CertConfig.Value; cert.Mode == "content" {
			n.Security.Certificate, n.Security.PrivateKey = cert.Certificate, cert.PrivateKey
		}
		if ech := tls.ECH.Value; ech.Enabled {
			if ech.Key == "" {
				return n, errors.New("启用了 ECH，但没有填写 ECH 密钥")
			}
			if err := n.Security.SetECHKey(ech.Key); err != nil {
				return n, err
			}
		}
	case panel.Reality:
		n.Security.Reality = tls.Settings()
	}
	if c.Multiplex.Value.Enabled {
		n.Ignored = append(n.Ignored, "多路复用（sing-mux）")
	}
	if len(c.CustomOutbounds.Value) > 0 || len(c.CustomRoutes.Value) > 0 {
		n.Ignored = append(n.Ignored, "自定义出站与路由")
	}
	return n, nil
}
