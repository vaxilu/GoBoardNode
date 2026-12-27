package xray

import (
	"context"
	"net"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/httpupgrade"
	"github.com/xtls/xray-core/transport/internet/tcp"
)

// proxyProtocolTransport 包装使用 TCP 的传输方式，读取 PROXY protocol 头。
//
// xray-core 自带的 acceptProxyProtocol 总是拒绝没有该协议头的连接，
// 并且协议头与 HTTP 伪装头一起到达时，会截断后者而使连接失败，因此不使用。
type proxyProtocolTransport struct {
	listen internet.ListenFunc
	policy proxyproto.Policy
}

// proxyProtocolListeners 的键为 xray-core 中的名称，包括 realIPTransports 注册的。
var proxyProtocolListeners = map[string]internet.ListenFunc{
	"tcp":         tcp.ListenTCP,
	"httpupgrade": httpupgrade.ListenHTTPUpgrade,
}

// 注册时加在名称后面，区分没有协议头的连接能否使用。
const (
	proxyProtocolSuffix      = "-proxyprotocol"
	forceProxyProtocolSuffix = "-forceproxyprotocol"
)

func init() {
	for name, t := range realIPTransports {
		proxyProtocolListeners[name] = t.listen
		proxyProtocolListeners[name+realIPSuffix] = t.Listen
	}
	for suffix, policy := range map[string]proxyproto.Policy{proxyProtocolSuffix: proxyproto.USE, forceProxyProtocolSuffix: proxyproto.REQUIRE} {
		for name, listen := range proxyProtocolListeners {
			common.Must(internet.RegisterTransportListener(name+suffix, proxyProtocolTransport{listen, policy}.Listen))
		}
		// Shadowsocks 等没有传输方式的设置，xray-core 会按名称创建默认设置
		common.Must(internet.RegisterProtocolConfigCreator("tcp"+suffix, func() any { return new(tcp.Config) }))
	}
}

// Listen 实现 internet.ListenFunc。
func (t proxyProtocolTransport) Listen(ctx context.Context, address xnet.Address, port xnet.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	s := *settings
	s.TcpmaskManager = finalmask.NewTcpmaskManager([]finalmask.Tcpmask{t})
	return t.listen(ctx, address, port, &s, handler)
}

func (proxyProtocolTransport) TCP()                                           {}
func (proxyProtocolTransport) WrapConnClient(conn net.Conn) (net.Conn, error) { return conn, nil }
func (t proxyProtocolTransport) WrapConnServer(conn net.Conn) (net.Conn, error) {
	// 缓冲区与 xray-core 一次读取的大小相同，避免截断后面的 HTTP 伪装头
	return proxyproto.NewConn(conn, proxyproto.WithPolicy(t.policy), proxyproto.WithBufferSize(buf.Size)), nil
}
