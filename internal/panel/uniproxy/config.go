package uniproxy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"goboard-node/internal/panel"
)

// Config 是两个面板的节点配置中相同的部分。
type Config struct {
	ServerPort Int `json:"server_port"`
	BaseConfig struct {
		PullInterval Int `json:"pull_interval"`
		PushInterval Int `json:"push_interval"`
	} `json:"base_config"`
	Routes []Route `json:"routes"`

	Network         string          `json:"network"`
	NetworkSettings json.RawMessage `json:"networkSettings"`
	TLS             Int             `json:"tls"` // 0：不使用，1：TLS，2：Reality
	Flow            string          `json:"flow"`

	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`

	Version      Int    `json:"version"` // Hysteria 的版本
	Obfs         string `json:"obfs"`
	ObfsPassword string `json:"obfs-password"`
	UpMbps       Int    `json:"up_mbps"`
	DownMbps     Int    `json:"down_mbps"`
}

// Node 转换相同的部分。TLS 与 Reality 的具体设置、VLESS 加密由各面板补充。
func (c *Config) Node(p panel.Protocol) (panel.Node, error) {
	n := panel.Node{Protocol: p, Port: int(c.ServerPort)}
	if n.Port < 1 || n.Port > 65535 {
		return n, fmt.Errorf("面板返回的监听端口不正确：%d", n.Port)
	}
	var err error
	switch p {
	case panel.VMess, panel.VLess, panel.Trojan:
		if n.Transport, err = c.transport(); err != nil {
			return n, err
		}
		if c.Flow != "none" {
			n.VLess.Flow = c.Flow
		}
		n.Security.Type, err = c.security()
	case panel.Socks, panel.HTTP:
		n.Transport.Type = panel.Raw
		n.Security.Type, err = c.security()
	case panel.Shadowsocks:
		n.Security.Type = panel.NoSecurity
		n.Shadowsocks = panel.ShadowsocksSettings{Cipher: c.Cipher, Key: c.ServerKey}
	case panel.Hysteria:
		if c.Version != 2 {
			return n, fmt.Errorf("xray-core 只支持 Hysteria 2，面板设置的版本为 %d", c.Version)
		}
		n.Security.Type = panel.TLS
		n.Hysteria = panel.HysteriaSettings{UpMbps: int(c.UpMbps), DownMbps: int(c.DownMbps)}
		switch c.Obfs {
		case "", "none":
		case "salamander":
			n.Hysteria.ObfsPassword = c.ObfsPassword
		default:
			return n, fmt.Errorf("不支持的 Hysteria 混淆 %s", c.Obfs)
		}
	}
	if err != nil {
		return n, err
	}
	for _, r := range c.Routes {
		r.apply(&n)
	}
	return n, nil
}

func (c *Config) security() (panel.SecurityType, error) {
	switch c.TLS {
	case 0:
		return panel.NoSecurity, nil
	case 1:
		return panel.TLS, nil
	case 2:
		return panel.Reality, nil
	default:
		return "", fmt.Errorf("不支持的 TLS 类型 %d", c.TLS)
	}
}

// networkSettings 的键名沿用 V2Ray 的配置。
type networkSettings struct {
	Path        string `json:"path"`
	ServiceName string `json:"serviceName"`
	Header      Object[struct {
		Type    string `json:"type"`
		Request Object[struct {
			Path StringList `json:"path"`
		}] `json:"request"`
	}] `json:"header"`
	Mode                string                 `json:"mode"`
	Extra               Object[map[string]any] `json:"extra"`
	AcceptProxyProtocol Bool                   `json:"acceptProxyProtocol"`

	Seed             string `json:"seed"`
	MTU              Int    `json:"mtu"`
	TTI              Int    `json:"tti"`
	UplinkCapacity   Int    `json:"uplinkCapacity"`
	DownlinkCapacity Int    `json:"downlinkCapacity"`
}

func (c *Config) transport() (panel.Transport, error) {
	var t panel.Transport
	switch c.Network {
	case "", "tcp", "raw":
		t.Type = panel.Raw
	case "ws":
		t.Type = panel.WebSocket
	case "grpc":
		t.Type = panel.GRPC
	case "httpupgrade":
		t.Type = panel.HTTPUpgrade
	case "xhttp", "splithttp":
		t.Type = panel.XHTTP
	case "kcp", "mkcp":
		t.Type = panel.MKCP
	case "http", "h2":
		return t, errors.New("xray-core 已移除 HTTP/2 传输，请改用 XHTTP 或 gRPC")
	default:
		return t, fmt.Errorf("不支持的传输方式 %s", c.Network)
	}
	var settings Object[networkSettings]
	if len(c.NetworkSettings) > 0 {
		if err := json.Unmarshal(c.NetworkSettings, &settings); err != nil {
			return t, fmt.Errorf("传输方式的设置不正确：%w", err)
		}
	}
	s := settings.Value
	header := s.Header.Value
	t.AcceptProxyProtocol = bool(s.AcceptProxyProtocol)
	switch t.Type {
	case panel.Raw:
		if header.Type == "http" {
			t.HeaderPaths = header.Request.Value.Path
			if len(t.HeaderPaths) == 0 {
				t.HeaderPaths = []string{"/"}
			}
		}
	case panel.WebSocket, panel.HTTPUpgrade:
		t.Path = s.Path
	case panel.GRPC:
		t.ServiceName = s.ServiceName
	case panel.XHTTP:
		t.Path, t.XHTTPMode, t.XHTTPExtra = s.Path, s.Mode, s.Extra.Value
	case panel.MKCP:
		t.MKCP = panel.MKCPSettings{Seed: s.Seed, MTU: int(s.MTU), TTI: int(s.TTI),
			UplinkCapacity: int(s.UplinkCapacity), DownlinkCapacity: int(s.DownlinkCapacity)}
		switch header.Type {
		case "none":
		case "wechat-video": // xray-core 现在的名称不同
			t.MKCP.Header = "wechat"
		default:
			t.MKCP.Header = header.Type
		}
	}
	return t, nil
}

// Reality 是 tls_settings 中 Reality 的部分，单个与多个的写法都接受。
type Reality struct {
	ServerName  string     `json:"server_name"`
	ServerNames StringList `json:"server_names"`
	Dest        string     `json:"dest"`
	ServerPort  Int        `json:"server_port"`
	PrivateKey  string     `json:"private_key"`
	ShortID     string     `json:"short_id"`
	ShortIDs    StringList `json:"short_ids"`
}

// Settings 返回节点的 Reality 设置，没有单独填写目标时使用域名的 443 端口。
func (r *Reality) Settings() panel.RealitySettings {
	names, shortIDs := []string(r.ServerNames), []string(r.ShortIDs)
	if len(names) == 0 {
		names = []string{r.ServerName}
	}
	if len(shortIDs) == 0 {
		shortIDs = []string{r.ShortID}
	}
	dest := cmp.Or(r.Dest, names[0])
	if _, _, err := net.SplitHostPort(dest); err != nil {
		dest = net.JoinHostPort(dest, strconv.Itoa(cmp.Or(int(r.ServerPort), 443)))
	}
	return panel.RealitySettings{Dest: dest, ServerNames: names, PrivateKey: r.PrivateKey, ShortIDs: shortIDs}
}

// Route 是面板的一条路由规则。
type Route struct {
	ID     int64      `json:"id"`
	Match  StringList `json:"match"`
	Action string     `json:"action"`
}

// apply 把规则加入节点，动作的名称包含两个面板的全部取值。
func (r *Route) apply(n *panel.Node) {
	prefix := ""
	switch r.Action {
	case "block", "direct":
	case "block_ip":
		prefix = "ip:"
	case "block_port":
		prefix = "port:"
	case "protocol":
		prefix = "protocol:"
	default: // dns、proxy、route、route_ip、default_out
		n.Ignored = append(n.Ignored, fmt.Sprintf("路由规则 %d（%s）", r.ID, r.Action))
		return
	}
	for _, match := range r.Match {
		rule := r.normalize(prefix, match)
		if r.Action == "direct" {
			n.WhiteList = append(n.WhiteList, rule)
		} else {
			n.AuditRules = append(n.AuditRules, panel.AuditRule{ID: r.ID, Rule: rule})
		}
	}
}

// normalize 补上规则的前缀，没有指定类型的 IP 与网段按 IP 匹配。
func (r *Route) normalize(prefix, match string) string {
	if prefix != "" {
		if strings.HasPrefix(match, prefix) || strings.HasPrefix(match, "geoip:") {
			return match
		}
		return prefix + match
	}
	_, addrErr := netip.ParseAddr(match)
	_, prefixErr := netip.ParsePrefix(match)
	if addrErr == nil || prefixErr == nil {
		return "ip:" + match
	}
	return match
}
