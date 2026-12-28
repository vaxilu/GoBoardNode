// Package goboard 对接 GoBoard，使用 soga-v1 webapi。
package goboard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"goboard-node/internal/panel"
	"goboard-node/internal/panel/webapi"
)

type Panel struct {
	web      *webapi.Client
	protocol panel.Protocol
}

func New(rawURL, key string, nodeID int, serverType string) (*Panel, error) {
	protocol, err := panel.ParseProtocol(serverType)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set("NODE-ID", strconv.Itoa(nodeID))
	header.Set("NODE-TYPE", string(protocol))
	header.Set("API-KEY", key)
	web, err := webapi.New(strings.TrimRight(rawURL, "/")+"/api/v1", header, nil)
	if err != nil {
		return nil, err
	}
	return &Panel{web, protocol}, nil
}

type nodeReply struct {
	Basic struct {
		PullInterval int `json:"pull_interval"`
		PushInterval int `json:"push_interval"`
		SpeedLimit   int `json:"speed_limit"`
	} `json:"basic"`
	Config config `json:"config"`
}

// config 是协议配置，各协议只使用其中一部分字段。
type config struct {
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

type user struct {
	ID          int64  `json:"id"`
	UUID        string `json:"uuid"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	SpeedLimit  int    `json:"speed_limit"`
	DeviceLimit int    `json:"device_limit"`
}

type rule struct {
	ID   int64  `json:"id"`
	Rule string `json:"rule"`
}

// Pull 拉取设置与用户，任何一个接口失败则整体作废。
func (p *Panel) Pull(ctx context.Context) (panel.State, error) {
	var reply nodeReply
	var users []user
	var rules []rule
	var whiteList []string
	for _, item := range []struct {
		path string
		v    any
	}{{"/node", &reply}, {"/audit_rules", &rules}, {"/white_list", &whiteList}, {"/users", &users}} {
		if err := p.web.Get(ctx, item.path, item.v); err != nil {
			return panel.State{}, err
		}
	}
	node, err := reply.Config.node(p.protocol)
	if err != nil {
		return panel.State{}, err
	}
	node.SpeedLimit, node.WhiteList = reply.Basic.SpeedLimit, whiteList
	switch err := p.pullRoutes(ctx, &node); {
	case errors.Is(err, webapi.ErrNotFound):
		node.Ignored = append(node.Ignored, "代理规则（需要更新 GoBoard）")
	case err != nil:
		return panel.State{}, err
	}
	for _, r := range rules {
		node.AuditRules = append(node.AuditRules, panel.AuditRule{ID: r.ID, Rule: r.Rule})
	}
	state := panel.State{PullInterval: reply.Basic.PullInterval, PushInterval: reply.Basic.PushInterval, Node: node}
	for _, u := range users {
		state.Users = append(state.Users, u.user(p.protocol))
	}
	return state, nil
}

func (u user) user(p panel.Protocol) panel.User {
	password := u.Password
	switch p {
	case panel.VMess, panel.VLess:
		password = u.UUID
	case panel.Trojan, panel.Shadowsocks, panel.Hysteria, panel.Socks, panel.HTTP:
	}
	return panel.User{ID: u.ID, Username: u.Username, Password: password, SpeedLimit: u.SpeedLimit, DeviceLimit: u.DeviceLimit}
}

func (c *config) node(p panel.Protocol) (panel.Node, error) {
	n := panel.Node{Protocol: p, Port: c.Port}
	var err error
	switch p {
	case panel.VMess, panel.VLess, panel.Trojan:
		if n.Transport, err = c.transport(); err != nil {
			return n, err
		}
		n.VLess = panel.VLessSettings{Flow: c.Flow, Decryption: c.Decryption}
	case panel.Socks, panel.HTTP:
		n.Transport.Type = panel.Raw
	case panel.Shadowsocks:
		if c.Obfs != "" && c.Obfs != "plain" {
			return n, errors.New("xray-core 不支持 Shadowsocks 的 simple-obfs 混淆")
		}
		n.Shadowsocks = panel.ShadowsocksSettings{Cipher: c.Cipher, Key: c.Password}
	case panel.Hysteria:
		n.Hysteria = panel.HysteriaSettings{UpMbps: c.UpMbps, DownMbps: c.DownMbps}
		if c.Obfs == "salamander" {
			n.Hysteria.ObfsPassword = c.ObfsPassword
		}
	}
	n.Security, err = c.security(p)
	return n, err
}

func (c *config) transport() (panel.Transport, error) {
	switch c.StreamType {
	case "", "tcp":
		return panel.Transport{Type: panel.Raw}, nil
	case "http":
		return panel.Transport{Type: panel.Raw, HeaderPaths: []string{c.Path}}, nil
	case "ws":
		return panel.Transport{Type: panel.WebSocket, Path: c.Path}, nil
	case "grpc":
		return panel.Transport{Type: panel.GRPC, ServiceName: c.ServiceName}, nil
	case "xhttp":
		x := c.XHTTPSettings
		return panel.Transport{Type: panel.XHTTP, Path: x.Path, XHTTPMode: x.Mode, XHTTPExtra: x.Extra}, nil
	case "h2":
		return panel.Transport{}, errors.New("xray-core 已移除 HTTP/2 传输，请改用 XHTTP 或 gRPC")
	default:
		return panel.Transport{}, fmt.Errorf("不支持的传输方式 %s", c.StreamType)
	}
}

func (c *config) security(p panel.Protocol) (panel.Security, error) {
	tlsType := c.TLSType
	switch p {
	case panel.Shadowsocks:
		tlsType = "none"
	case panel.Hysteria:
		tlsType = "tls"
	case panel.Trojan:
		// 面板中早期的 Trojan 节点没有 tls_type
		if tlsType == "" {
			tlsType = "tls"
		}
	case panel.VMess, panel.VLess, panel.Socks, panel.HTTP:
	}
	switch tlsType {
	case "", "none":
		return panel.Security{Type: panel.NoSecurity}, nil
	case "tls":
		s := panel.Security{Type: panel.TLS}
		return s, s.SetECHKey(c.ECHKey)
	case "reality":
		return panel.Security{Type: panel.Reality, Reality: panel.RealitySettings{
			Dest: c.Dest, ServerNames: c.ServerNames, PrivateKey: c.PrivateKey, ShortIDs: c.ShortIDs,
		}}, nil
	default:
		return panel.Security{}, fmt.Errorf("不支持的 TLS 类型 %s", tlsType)
	}
}

func (p *Panel) ReportTraffic(ctx context.Context, traffic []panel.Traffic) error {
	type item struct {
		UserID   int64 `json:"id"`
		Upload   int64 `json:"u"`
		Download int64 `json:"d"`
	}
	items := make([]item, len(traffic))
	for i, t := range traffic {
		items[i] = item(t)
	}
	return p.web.Post(ctx, "/traffic", items)
}

func (p *Panel) ReportAudits(ctx context.Context, events []panel.AuditEvent) error {
	type item struct {
		UserID int64 `json:"user_id"`
		RuleID int64 `json:"audit_id"`
	}
	items := make([]item, len(events))
	for i, e := range events {
		items[i] = item(e)
	}
	return p.web.Post(ctx, "/audit_log", items)
}

// ReportAlive 在没有用户在线时也要上报：面板用每次的内容覆盖上次的。
func (p *Panel) ReportAlive(ctx context.Context, alive []panel.AliveIP) error {
	type item struct {
		UserID int64    `json:"id"`
		IPs    []string `json:"ips"`
	}
	items := make([]item, len(alive))
	for i, a := range alive {
		items[i] = item(a)
	}
	return p.web.Post(ctx, "/alive_ip", items)
}

func (p *Panel) ReportStatus(ctx context.Context, status panel.Status) error {
	return p.web.Post(ctx, "/status", status)
}
