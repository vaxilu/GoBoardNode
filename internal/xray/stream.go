package xray

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"

	"goboard-node/internal/panel"
)

// streamSettings 生成 xray-core 的 streamSettings，包括传输方式与 TLS。
func (b *inboundBuilder) streamSettings() (map[string]any, error) {
	s := map[string]any{}
	switch b.node.Protocol {
	case panel.VMess, panel.VLess, panel.Trojan, panel.Socks, panel.HTTP:
		b.transport(s)
	case panel.Shadowsocks:
	case panel.Hysteria:
		b.hysteria(s)
	default:
		panic("未知协议：" + string(b.node.Protocol))
	}
	trusted := b.node.Transport.TrustedXForwardedFor
	if b.readsRealIP() {
		trusted = []string{forwardedFor}
	}
	if len(trusted) > 0 {
		s["sockopt"] = map[string]any{"trustedXForwardedFor": trusted}
	}
	return s, b.security(s)
}

func (b *inboundBuilder) transport(s map[string]any) {
	t := b.node.Transport
	s["network"] = string(t.Type)
	switch t.Type {
	case panel.Raw:
		if len(t.HeaderPaths) > 0 {
			s["rawSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": map[string]any{"path": t.HeaderPaths}}}
		}
	// 以下都不检查 Host：子节点与 CDN 可以使用不同的 Host
	case panel.WebSocket:
		s["wsSettings"] = map[string]any{"path": t.Path}
	case panel.HTTPUpgrade:
		s["httpupgradeSettings"] = map[string]any{"path": t.Path}
	case panel.GRPC:
		s["grpcSettings"] = map[string]any{"serviceName": t.ServiceName}
	case panel.XHTTP:
		s["xhttpSettings"] = map[string]any{"path": t.Path, "mode": t.XHTTPMode, "extra": b.xhttpExtra()}
	case panel.MKCP:
		b.mkcp(s)
	default:
		panic("未知的传输方式：" + string(t.Type))
	}
}

// xhttpExtra 去掉只用于客户端的设置，并把面板使用的旧键名换成 xray-core 现在的键名。
func (b *inboundBuilder) xhttpExtra() map[string]any {
	extra := map[string]any{}
	maps.Copy(extra, b.node.Transport.XHTTPExtra)
	delete(extra, "downloadSettings")
	delete(extra, "xmux")
	for from, to := range map[string]string{"sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey"} {
		if v, ok := extra[from]; ok {
			extra[to] = v
			delete(extra, from)
		}
	}
	return extra
}

// mkcp 按 xray-core 移除 header 与 seed 之前的数据包格式设置，客户端普遍使用这种格式。
func (b *inboundBuilder) mkcp(s map[string]any) {
	k := b.node.Transport.MKCP
	settings := map[string]any{}
	for name, value := range map[string]int{"mtu": k.MTU, "tti": k.TTI, "uplinkCapacity": k.UplinkCapacity, "downlinkCapacity": k.DownlinkCapacity} {
		if value > 0 {
			settings[name] = value
		}
	}
	// 后面的在数据包的外层
	masks := []any{map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"value": k.Seed}}}
	if k.Header != "" {
		masks = append(masks, map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"header": k.Header}})
	}
	s["kcpSettings"], s["finalmask"] = settings, map[string]any{"udp": masks}
}

func (b *inboundBuilder) hysteria(s map[string]any) {
	h := b.node.Hysteria
	mask := map[string]any{"quicParams": map[string]any{
		"brutalUp": fmt.Sprintf("%d mbps", h.UpMbps), "brutalDown": fmt.Sprintf("%d mbps", h.DownMbps),
	}}
	if h.ObfsPassword != "" {
		mask["udp"] = []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": h.ObfsPassword}}}
	}
	s["network"], s["hysteriaSettings"], s["finalmask"] = "hysteria", map[string]any{"version": 2}, mask
}

func (b *inboundBuilder) security(s map[string]any) error {
	security := &b.node.Security
	switch security.Type {
	case panel.NoSecurity:
	case panel.TLS:
		cert, err := b.certificate()
		if err != nil {
			return err
		}
		tls := map[string]any{"certificates": []any{cert}}
		if len(security.ECHKey) > 0 {
			tls["echServerKeys"] = base64.StdEncoding.EncodeToString(security.ECHKey)
		}
		if b.node.Protocol == panel.HTTP {
			// 默认会协商 h2，而 HTTP 入站只支持 HTTP/1.1
			tls["alpn"] = []string{"http/1.1"}
		}
		s["security"], s["tlsSettings"] = "tls", tls
	case panel.Reality:
		r := security.Reality
		// xray-core 默认只接受较新的 Xray 客户端，而 mihomo、sing-box 自报的版本是 1.8.x
		s["security"], s["realitySettings"] = "reality", map[string]any{
			"minClientVer": "1.8.0",
			"target":       r.Dest, "serverNames": r.ServerNames, "privateKey": r.PrivateKey, "shortIds": r.ShortIDs,
		}
	default:
		panic("未知的 TLS 类型：" + string(security.Type))
	}
	return nil
}

func (b *inboundBuilder) certificate() (map[string]any, error) {
	if b.cert.CertFile != "" && b.cert.KeyFile != "" {
		return map[string]any{"certificateFile": b.cert.CertFile, "keyFile": b.cert.KeyFile}, nil
	}
	if s := b.node.Security; s.Certificate != "" && s.PrivateKey != "" {
		return map[string]any{"certificate": []string{s.Certificate}, "key": []string{s.PrivateKey}}, nil
	}
	return nil, errors.New("节点使用 TLS，需要设置 cert_file 与 key_file")
}
