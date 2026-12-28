package goboard

import (
	"context"
	"errors"
	"fmt"

	"goboard-node/internal/panel"
)

// route 是按顺序匹配的路由规则，不包括拦截规则。
type route struct {
	Name     string    `json:"name"`
	Action   string    `json:"action"`
	Rules    []string  `json:"rules"`
	Outbound *outbound `json:"outbound"`
}

// outbound 是代理服务器，各类型只使用其中一部分字段。
type outbound struct {
	Type     string `json:"type"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	UUID     string `json:"uuid"`
	Cipher   string `json:"cipher"`
	Flow     string `json:"flow"`

	Network     string `json:"network"`
	WSPath      string `json:"ws_path"`
	ServiceName string `json:"service_name"`

	TLS              bool   `json:"tls"`
	SNI              string `json:"sni"`
	SkipCertVerify   bool   `json:"skip_cert_verify"`
	RealityPublicKey string `json:"reality_public_key"`
	RealityShortID   string `json:"reality_short_id"`
	ObfsParam        string `json:"obfs_param"`
}

// pullRoutes 拉取路由规则，不支持的加入 n.Ignored。
func (p *Panel) pullRoutes(ctx context.Context, n *panel.Node) error {
	var list []route
	if err := p.web.Get(ctx, "/routes", &list); err != nil {
		return err
	}
	var routes []panel.Route
	proxied := false
	for _, r := range list {
		out := panel.Route{Rules: r.Rules}
		var err error
		switch {
		case r.Action == "direct":
		case r.Action == "proxy" && r.Outbound != nil:
			out.Outbound, err = r.Outbound.convert()
		case r.Action == "dns":
			err = errors.New("不支持指定 DNS")
		default:
			err = fmt.Errorf("不支持动作 %s", r.Action)
		}
		if err != nil {
			n.Ignored = append(n.Ignored, fmt.Sprintf("路由规则“%s”：%v", r.Name, err))
			continue
		}
		proxied = proxied || out.Outbound != nil
		routes = append(routes, out)
	}
	if proxied {
		n.Routes = routes
	}
	return nil
}

func (o *outbound) convert() (*panel.Outbound, error) {
	out := &panel.Outbound{
		Server: o.Server, Port: o.Port, Username: o.Username, Password: o.Password, Cipher: o.Cipher, Flow: o.Flow,
		Transport: panel.Transport{Type: panel.Raw}, Security: panel.NoSecurity, SNI: o.SNI,
		PublicKey: o.RealityPublicKey, ShortID: o.RealityShortID, ObfsPassword: o.ObfsParam,
	}
	if o.TLS {
		out.Security = panel.TLS
	}
	switch o.Type {
	case "socks":
		out.Protocol = panel.Socks
	case "http":
		out.Protocol = panel.HTTP
	case "ss":
		out.Protocol = panel.Shadowsocks
	case "trojan":
		out.Protocol, out.Security = panel.Trojan, panel.TLS
	case "hysteria2":
		out.Protocol, out.Security = panel.Hysteria, panel.TLS
	case "vmess":
		out.Protocol, out.Password = panel.VMess, o.UUID
	case "vless":
		out.Protocol, out.Password = panel.VLess, o.UUID
	default:
		return nil, fmt.Errorf("xray-core 不支持出站类型 %s", o.Type)
	}
	if o.SkipCertVerify {
		return nil, errors.New("xray-core 不支持出站跳过证书验证")
	}
	if o.RealityPublicKey != "" {
		out.Security = panel.Reality
	}
	switch o.Network {
	case "", "tcp":
	case "ws":
		out.Transport = panel.Transport{Type: panel.WebSocket, Path: o.WSPath}
	case "grpc":
		out.Transport = panel.Transport{Type: panel.GRPC, ServiceName: o.ServiceName}
	default:
		return nil, fmt.Errorf("不支持出站的传输方式 %s", o.Network)
	}
	return out, nil
}
