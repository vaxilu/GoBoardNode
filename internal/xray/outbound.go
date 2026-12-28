package xray

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport"

	"goboard-node/internal/panel"
)

const routeTag = "route"

// proxyTag 是 Node.Routes 中第 i 条规则的代理出站。
func proxyTag(i int) string { return "proxy-" + strconv.Itoa(i) }

// proxyOutbound 把代理服务器转换为 xray-core 的出站。
type proxyOutbound panel.Outbound

func (o *proxyOutbound) config(tag string) map[string]any {
	settings := map[string]any{"address": o.Server, "port": o.Port}
	stream := map[string]any{}
	protocol := string(o.Protocol)
	switch o.Protocol {
	case panel.Socks, panel.HTTP:
		if o.Username != "" {
			settings["user"], settings["pass"] = o.Username, o.Password
		}
	case panel.Shadowsocks:
		settings["method"], settings["password"] = o.Cipher, o.Password
	case panel.Trojan:
		settings["password"] = o.Password
	case panel.VMess:
		settings["id"] = o.Password
	case panel.VLess:
		settings["id"], settings["flow"], settings["encryption"] = o.Password, o.Flow, "none"
	case panel.Hysteria:
		settings["version"] = 2
		stream["network"], stream["hysteriaSettings"] = "hysteria", map[string]any{"version": 2, "auth": o.Password}
		if o.ObfsPassword != "" {
			stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": o.ObfsPassword}}}}
		}
	default:
		panic("未知协议：" + protocol)
	}
	switch o.Transport.Type {
	case panel.Raw:
	case panel.WebSocket:
		stream["network"], stream["wsSettings"] = "ws", map[string]any{"path": o.Transport.Path}
	case panel.GRPC:
		stream["network"], stream["grpcSettings"] = "grpc", map[string]any{"serviceName": o.Transport.ServiceName}
	case panel.HTTPUpgrade, panel.XHTTP, panel.MKCP:
		panic("出站没有使用的传输方式：" + string(o.Transport.Type))
	default:
		panic("未知的传输方式：" + string(o.Transport.Type))
	}
	switch o.Security {
	case panel.NoSecurity:
	case panel.TLS:
		stream["security"], stream["tlsSettings"] = "tls", map[string]any{"serverName": o.SNI}
	case panel.Reality:
		stream["security"], stream["realitySettings"] = "reality", map[string]any{
			"serverName": o.SNI, "publicKey": o.PublicKey, "shortId": o.ShortID, "fingerprint": "chrome",
		}
	default:
		panic("未知的 TLS 类型：" + string(o.Security))
	}
	return map[string]any{"tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream}
}

// routeOutbound 按 Node.Routes 选择直连或代理。
//
// 白名单只用于避免拦截，之后仍要按顺序匹配直连与代理规则，xray-core 的一组路由不能表达，因此使用单独的路由。
type routeOutbound struct {
	router  *router.Router
	manager outbound.Manager
	dns     dns.Client
}

func newRouteOutbound(instance *core.Instance, manager outbound.Manager, routes []panel.Route) (*routeOutbound, error) {
	var rules []any
	for i, r := range routes {
		tag := directTag
		if r.Outbound != nil {
			tag = proxyTag(i)
		}
		var set ruleSet
		for _, rule := range r.Rules {
			set.add(rule)
		}
		rules = append(rules, set.routes(tag)...)
	}
	raw, err := json.Marshal(map[string]any{"domainStrategy": domainStrategy, "rules": rules})
	if err != nil {
		return nil, err
	}
	var file conf.RouterConfig
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	config, err := file.Build()
	if err != nil {
		return nil, err
	}
	o := &routeOutbound{new(router.Router), manager, instance.GetFeature(dns.ClientType()).(dns.Client)}
	dispatcher := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	return o, o.router.Init(context.Background(), config, o.dns, manager, dispatcher)
}

func (o *routeOutbound) Start() error                         { return nil }
func (o *routeOutbound) Close() error                         { return nil }
func (o *routeOutbound) Tag() string                          { return routeTag }
func (o *routeOutbound) SenderSettings() *serial.TypedMessage { return nil }
func (o *routeOutbound) ProxySettings() *serial.TypedMessage  { return nil }

func (o *routeOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	tag := directTag
	if route, err := o.router.PickRoute(routing_session.AsRoutingContext(ctx)); err == nil {
		tag = route.GetOutboundTag()
	}
	if tag != directTag {
		outbounds := session.OutboundsFromContext(ctx)
		target := outbounds[len(outbounds)-1].Target
		guard := &privateGuard{Reader: link.Reader, dns: o.dns, checked: map[net.Address]bool{}}
		if guard.blocks(target.Address) {
			errors.LogInfo(ctx, "不能经代理访问本机和内网：", target)
			common.Close(link.Writer)
			common.Interrupt(link.Reader)
			return
		}
		if target.Network == net.Network_UDP {
			link = &transport.Link{Reader: guard, Writer: link.Writer}
		}
	}
	o.manager.GetHandler(tag).Dispatch(ctx, link)
}

var privatePrefixes = func() []netip.Prefix {
	prefixes := make([]netip.Prefix, len(privateNetworks))
	for i, s := range privateNetworks {
		prefixes[i] = netip.MustParsePrefix(s)
	}
	return prefixes
}()

// privateGuard 禁止经代理访问本机与内网：代理程序可能就在本机，或能访问同一内网。
// UDP 的每个数据包可以有不同的目标，因此逐个检查，丢弃不允许的。
type privateGuard struct {
	buf.Reader
	dns     dns.Client
	checked map[net.Address]bool
}

func (g *privateGuard) blocks(address net.Address) bool {
	blocked, ok := g.checked[address]
	if !ok {
		blocked = g.isPrivate(address)
		g.checked[address] = blocked
	}
	return blocked
}

// isPrivate 不拒绝无法解析的域名，它们可能只有代理服务器能够解析。
func (g *privateGuard) isPrivate(address net.Address) bool {
	var ips []net.IP
	if address.Family().IsIP() {
		ips = []net.IP{address.IP()}
	} else {
		ips, _, _ = g.dns.LookupIP(address.Domain(), dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	}
	for _, ip := range ips {
		addr, _ := netip.AddrFromSlice(ip)
		for _, prefix := range privatePrefixes {
			if prefix.Contains(addr.Unmap()) {
				return true
			}
		}
	}
	return false
}

func (g *privateGuard) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := g.Reader.ReadMultiBuffer()
	kept := mb[:0]
	for _, b := range mb {
		if b.UDP != nil && g.blocks(b.UDP.Address) {
			b.Release()
			continue
		}
		kept = append(kept, b)
	}
	return kept, err
}

func (g *privateGuard) Interrupt() { common.Interrupt(g.Reader) }
