package main

import (
	"context"
	"errors"
	"sync"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Dispatcher 在 xray-core 的 dispatcher 之前检查用户、设备数和限速，这些功能 xray-core 都没有。
type Dispatcher struct {
	*dispatcher.DefaultDispatcher
	limiter *rate.Limiter // 整个节点的限速，nil 为不限

	mu     sync.Mutex
	users  map[string]*activeUser // 键为 email
	audits map[AuditEvent]struct{}
}

type activeUser struct {
	User
	email   string
	limiter *rate.Limiter // nil 为不限
	// removed 在用户被移除时结束，用来断开已有的连接
	removed context.Context
	remove  context.CancelFunc
	conns   map[string]int      // 各 IP 当前的连接数
	seen    map[string]struct{} // 上次上报后出现过的 IP
}

// AuditEvent 是一次拦截，与面板的上报格式一致。
type AuditEvent struct {
	UserID  int64 `json:"user_id"`
	AuditID int64 `json:"audit_id"`
}

// AliveIP 是一个用户的在线 IP，与面板的上报格式一致。
type AliveIP struct {
	ID  int64    `json:"id"`
	IPs []string `json:"ips"`
}

// xray-core 按配置的 protobuf 类型查找组件，这里不需要配置，借用标准的空消息，避免为此生成代码。
var dispatcherConfig = &emptypb.Empty{}

func init() {
	common.Must(common.RegisterConfig(dispatcherConfig, func(ctx context.Context, _ any) (any, error) {
		d := &Dispatcher{DefaultDispatcher: new(dispatcher.DefaultDispatcher), users: map[string]*activeUser{}, audits: map[AuditEvent]struct{}{}}
		err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager) error {
			return d.Init(&dispatcher.Config{}, om, router, pm, sm)
		})
		return d, err
	}))
}

// newLimiter 的 mbps 为 0 时不限速。
func newLimiter(mbps int) *rate.Limiter {
	if mbps <= 0 {
		return nil
	}
	const bytesPerMbps = 1_000_000 / 8
	return rate.NewLimiter(rate.Limit(mbps*bytesPerMbps), mbps*bytesPerMbps)
}

func (d *Dispatcher) addUser(u User, email string) *activeUser {
	a := &activeUser{User: u, email: email, limiter: newLimiter(u.SpeedLimit), conns: map[string]int{}, seen: map[string]struct{}{}}
	a.removed, a.remove = context.WithCancel(context.Background())
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users[email] = a
	return a
}

// removeUser 移除用户并断开其全部连接。
func (d *Dispatcher) removeUser(email string) {
	d.mu.Lock()
	u := d.users[email]
	delete(d.users, email)
	d.mu.Unlock()
	if u != nil {
		u.remove()
	}
}

func (d *Dispatcher) hasUser(email string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.users[email] != nil
}

// admit 检查连接所属的用户与设备数，并在 ctx 结束前计入在线 IP。
// Hysteria 与多路复用在一次认证后可以不断新建连接，因此每个连接都要确认用户仍然有效。
func (d *Dispatcher) admit(ctx context.Context) (*activeUser, *session.Inbound, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil {
		return nil, nil, errors.New("连接没有用户")
	}
	ip := inbound.Source.Address.String()
	d.mu.Lock()
	defer d.mu.Unlock()
	u := d.users[inbound.User.Email]
	if u == nil {
		return nil, nil, errors.New("用户已失效")
	}
	if u.conns[ip] == 0 && u.DeviceLimit > 0 && len(u.conns) >= u.DeviceLimit {
		return nil, nil, errors.New("超出设备数限制")
	}
	u.conns[ip]++
	u.seen[ip] = struct{}{}
	context.AfterFunc(ctx, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if u.conns[ip]--; u.conns[ip] == 0 {
			delete(u.conns, ip)
		}
	})
	return u, inbound, nil
}

// onRemoved 在用户被移除时执行 f，连接先结束则不执行。
func (u *activeUser) onRemoved(ctx context.Context, f func()) {
	stop := context.AfterFunc(u.removed, f)
	context.AfterFunc(ctx, func() { stop() })
}

// Dispatch 实现 routing.Dispatcher。
func (d *Dispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	u, inbound, err := d.admit(ctx)
	if err != nil {
		return nil, err
	}
	limits := d.limits(ctx, u, inbound)
	link, err := d.DefaultDispatcher.Dispatch(ctx, dest)
	if err != nil {
		return nil, err
	}
	// UDP 入站没有 inbound.Conn，只能从 link 断开
	u.onRemoved(ctx, func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	})
	return limits.wrap(link), nil
}

// DispatchLink 实现 routing.Dispatcher。
func (d *Dispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	u, inbound, err := d.admit(ctx)
	if err != nil {
		return err
	}
	if inbound.Conn != nil {
		u.onRemoved(ctx, func() { inbound.Conn.Close() })
	}
	return d.DefaultDispatcher.DispatchLink(ctx, dest, d.limits(ctx, u, inbound).wrap(link))
}

// limits 返回连接适用的限速，两个方向共用。
func (d *Dispatcher) limits(ctx context.Context, u *activeUser, inbound *session.Inbound) limits {
	l := limits{ctx: ctx}
	for _, limiter := range []*rate.Limiter{d.limiter, u.limiter} {
		if limiter != nil {
			l.limiters = append(l.limiters, limiter)
		}
	}
	if len(l.limiters) > 0 {
		// 3 表示禁止 splice：splice 由内核直接转发，不经过限速
		inbound.CanSpliceCopy = 3
	}
	return l
}

type limits struct {
	ctx      context.Context
	limiters []*rate.Limiter
}

func (l limits) wrap(link *transport.Link) *transport.Link {
	if len(l.limiters) == 0 {
		return link
	}
	return &transport.Link{Reader: &limitedReader{link.Reader, l}, Writer: &limitedWriter{link.Writer, l}}
}

func (l limits) wait(n int) error {
	for _, limiter := range l.limiters {
		// WaitN 一次不能超过桶的容量
		for rest := n; rest > 0; rest -= limiter.Burst() {
			if err := limiter.WaitN(l.ctx, min(rest, limiter.Burst())); err != nil {
				return err
			}
		}
	}
	return nil
}

type limitedReader struct {
	buf.Reader
	limits limits
}

func (r *limitedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if waitErr := r.limits.wait(int(mb.Len())); waitErr != nil {
		buf.ReleaseMulti(mb)
		return nil, waitErr
	}
	return mb, err
}

func (r *limitedReader) Interrupt() { common.Interrupt(r.Reader) }

type limitedWriter struct {
	buf.Writer
	limits limits
}

func (w *limitedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := w.limits.wait(int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *limitedWriter) Close() error { return common.Close(w.Writer) }
func (w *limitedWriter) Interrupt()   { common.Interrupt(w.Writer) }

// takeAlive 返回上次调用后在线过的 IP。
func (d *Dispatcher) takeAlive() []AliveIP {
	d.mu.Lock()
	defer d.mu.Unlock()
	alive := []AliveIP{}
	for _, u := range d.users {
		if len(u.seen) == 0 {
			continue
		}
		item := AliveIP{ID: u.ID}
		for ip := range u.seen {
			item.IPs = append(item.IPs, ip)
			if u.conns[ip] == 0 {
				delete(u.seen, ip)
			}
		}
		alive = append(alive, item)
	}
	return alive
}

// takeAudits 返回上次调用后的拦截记录，相同的只保留一条。
func (d *Dispatcher) takeAudits() map[AuditEvent]struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	audits := d.audits
	d.audits = map[AuditEvent]struct{}{}
	return audits
}

// auditOutbound 是拦截规则对应的出站：记录后关闭连接，每个规则 ID 一个。
type auditOutbound struct {
	dispatcher *Dispatcher
	id         int64
}

func (o *auditOutbound) Start() error                         { return nil }
func (o *auditOutbound) Close() error                         { return nil }
func (o *auditOutbound) Tag() string                          { return auditTag(o.id) }
func (o *auditOutbound) SenderSettings() *serial.TypedMessage { return nil }
func (o *auditOutbound) ProxySettings() *serial.TypedMessage  { return nil }

func (o *auditOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	common.Close(link.Writer)
	common.Interrupt(link.Reader)
	d := o.dispatcher
	d.mu.Lock()
	defer d.mu.Unlock()
	if u := d.users[session.InboundFromContext(ctx).User.Email]; u != nil {
		d.audits[AuditEvent{u.ID, o.id}] = struct{}{}
	}
}
