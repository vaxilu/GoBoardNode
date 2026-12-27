package xray

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	xgrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"goboard-node/internal/panel"
)

const forwardedFor = "X-Forwarded-For"

// realIPTransport 包装 xray-core 的传输方式，增加对 X-Real-IP 的支持。
//
// xray-core 只读取 X-Forwarded-For，因此在它处理请求之前，把 X-Real-IP 写入该请求头。
// 它没有提供处理请求的接口，只能在创建监听器后设置其中未导出的字段，升级后字段有变化时 TestRealIP 会失败。
//
// shortcut: HTTPUpgrade 没有可以设置的字段，只支持 X-Forwarded-For，需要 X-Real-IP 时要自己实现该传输方式。
type realIPTransport struct {
	listen internet.ListenFunc
	hook   func(t realIPTransport, listener reflect.Value)
}

// realIPTransports 的键为 xray-core 中的名称，注册时加上 realIPSuffix。
var realIPTransports = map[string]realIPTransport{
	"websocket": {websocket.ListenWS, realIPTransport.hookHTTP},
	"splithttp": {splithttp.ListenXH, realIPTransport.hookHTTP},
	"grpc":      {xgrpc.Listen, realIPTransport.hookGRPC},
}

const realIPSuffix = "-realip"

func init() {
	for name, t := range realIPTransports {
		common.Must(internet.RegisterTransportListener(name+realIPSuffix, t.Listen))
	}
}

// readsRealIP 表示从请求头中读取客户端的 IP。
// Reality 由客户端直接与节点握手，前面不会有添加请求头的 CDN 或反向代理，其中的请求头只可能是客户端伪造的。
func (b *inboundBuilder) readsRealIP() bool {
	switch b.node.Transport.Type {
	case panel.WebSocket, panel.HTTPUpgrade, panel.GRPC, panel.XHTTP:
		return b.node.Security.Type != panel.Reality && len(b.node.Transport.TrustedXForwardedFor) == 0
	case panel.Raw, panel.MKCP, "": // 为空的是没有传输方式的协议
		return false
	default:
		panic("未知的传输方式：" + string(b.node.Transport.Type))
	}
}

// wrapTransport 按需要改用 realIPTransport 与 proxyProtocolTransport。
func (b *inboundBuilder) wrapTransport(stream *internet.StreamConfig) {
	var suffix string
	if _, ok := realIPTransports[stream.ProtocolName]; ok && b.readsRealIP() {
		suffix = realIPSuffix
	}
	if _, ok := proxyProtocolListeners[stream.ProtocolName]; ok && b.node.Transport.AcceptProxyProtocol {
		if b.node.Transport.ForceProxyProtocol {
			suffix += forceProxyProtocolSuffix
		} else {
			suffix += proxyProtocolSuffix
		}
	}
	stream.ProtocolName += suffix
	for _, s := range stream.TransportSettings {
		s.ProtocolName += suffix
	}
}

// Listen 实现 internet.ListenFunc。
func (t realIPTransport) Listen(ctx context.Context, address xnet.Address, port xnet.Port, settings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	// xray-core 返回时已经开始接受连接，设置完成之前的连接需要等待
	ready := readyMask{make(chan struct{}), settings.TcpmaskManager}
	s := *settings
	s.TcpmaskManager = finalmask.NewTcpmaskManager([]finalmask.Tcpmask{ready})
	listener, err := t.listen(ctx, address, port, &s, handler)
	if err != nil {
		return nil, err
	}
	t.hook(t, reflect.ValueOf(listener).Elem())
	close(ready.done)
	return listener, nil
}

type readyMask struct {
	done chan struct{}
	next *finalmask.TcpmaskManager // 可以为 nil
}

func (readyMask) TCP()                                           {}
func (readyMask) WrapConnClient(conn net.Conn) (net.Conn, error) { return conn, nil }
func (m readyMask) WrapConnServer(conn net.Conn) (net.Conn, error) {
	<-m.done
	if m.next == nil {
		return conn, nil
	}
	return m.next.WrapConnServer(conn)
}

func (realIPTransport) hookHTTP(listener reflect.Value) {
	server := unexported[http.Server](listener, "server")
	next := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := parseRealIP(r.Header.Values("X-Real-IP")); ip != "" {
			r.Header.Set(forwardedFor, ip)
		}
		next.ServeHTTP(w, r)
	})
}

func (realIPTransport) hookGRPC(listener reflect.Value) {
	server := reflect.ValueOf(*unexported[*grpc.Server](listener, "s")).Elem()
	*unexported[grpc.StreamServerInterceptor](server.FieldByName("opts"), "streamInt") = func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		if ip := parseRealIP(md.Get("X-Real-IP")); ip != "" {
			md = md.Copy()
			md.Set(forwardedFor, ip)
			stream = realIPStream{stream, metadata.NewIncomingContext(stream.Context(), md)}
		}
		return handler(srv, stream)
	}
}

type realIPStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s realIPStream) Context() context.Context { return s.ctx }

// parseRealIP 返回请求头中的 IP，不正确时为空。反向代理可能填写逗号分隔的列表，第一个是客户端。
func parseRealIP(values []string) string {
	if len(values) == 0 {
		return ""
	}
	first, _, _ := strings.Cut(values[0], ",")
	ip, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return ""
	}
	return ip.String()
}

// unexported 返回结构体 v 中未导出字段的地址，类型不一致时 panic。
func unexported[T any](v reflect.Value, name string) *T {
	field := v.FieldByName(name)
	if !field.IsValid() || field.Type() != reflect.TypeFor[T]() {
		panic("xray-core 的 " + v.Type().String() + " 没有字段 " + name)
	}
	return (*T)(field.Addr().UnsafePointer())
}
