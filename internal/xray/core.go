// Package xray 用 xray-core 运行一个节点，并提供 xray-core 没有的用户校验、设备数限制、限速和拦截记录。
package xray

import (
	"context"
	"strings"
	"sync"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"

	"goboard-node/internal/panel"
)

// Core 是一个 xray-core 实例，对应一份 panel.Node。除 Dispatcher 外只在一个 goroutine 中使用。
type Core struct {
	in         inboundBuilder
	instance   *core.Instance
	dispatcher *Dispatcher
	users      map[int64]*activeUser
	// owners 是各 email 所属的用户，包括已移除但流量还没有取完的
	owners map[string]int64
}

// newMu 使各节点依次创建实例：core.New 会修改 xray-core 的全局变量。
var newMu sync.Mutex

// New 检查设置并创建实例，Start 之前不监听端口。可以并发调用。
func New(node panel.Node, cert Certificate) (*Core, error) {
	newMu.Lock()
	defer newMu.Unlock()
	c := &Core{in: inboundBuilder{node, cert}, users: map[int64]*activeUser{}, owners: map[string]int64{}}
	config, err := baseConfig(&node)
	if err != nil {
		return nil, err
	}
	in, err := c.in.config(nil)
	if err != nil {
		return nil, err
	}
	config.Inbound = []*core.InboundHandlerConfig{in}
	if c.instance, err = core.New(config); err != nil {
		return nil, err
	}
	c.dispatcher = c.instance.GetFeature(routing.DispatcherType()).(*Dispatcher)
	c.dispatcher.limiter = newLimiter(node.SpeedLimit)
	om := c.instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if len(node.Routes) > 0 {
		out, err := newRouteOutbound(c.instance, om, node.Routes)
		if err != nil {
			return nil, err
		}
		if err := om.AddHandler(context.Background(), out); err != nil {
			return nil, err
		}
	}
	added := map[int64]bool{}
	for _, r := range node.AuditRules {
		if added[r.ID] {
			continue
		}
		added[r.ID] = true
		if err := om.AddHandler(context.Background(), &auditOutbound{c.dispatcher, r.ID}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Node 返回创建时的设置。
func (c *Core) Node() panel.Node { return c.in.node }

func (c *Core) Start() error { return c.instance.Start() }

// Close 停止监听并断开全部连接，之后仍然可以读取流量。
func (c *Core) Close() error {
	err := c.instance.Close()
	for _, u := range c.users {
		c.dispatcher.removeUser(u.email)
	}
	return err
}

// TakeAlive 返回上次调用后在线过的 IP。
func (c *Core) TakeAlive() []panel.AliveIP { return c.dispatcher.takeAlive() }

// TakeAudits 返回上次调用后的拦截记录，相同的只保留一条。
func (c *Core) TakeAudits() map[panel.AuditEvent]struct{} { return c.dispatcher.takeAudits() }

// TakeTraffic 取出上次调用后的流量，计入 total。
func (c *Core) TakeTraffic(total map[int64]panel.Traffic) {
	manager := c.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	const uplink, downlink = ">>>traffic>>>uplink", ">>>traffic>>>downlink"
	active := map[string]bool{}
	manager.VisitCounters(func(name string, counter stats.Counter) bool {
		name, isUser := strings.CutPrefix(name, "user>>>")
		email, isUpload := strings.CutSuffix(name, uplink)
		if !isUpload {
			email = strings.TrimSuffix(name, downlink)
		}
		id, ok := c.owners[email]
		if !isUser || !ok {
			return true
		}
		n := counter.Set(0)
		if n == 0 {
			return true
		}
		active[email] = true
		t := total[id]
		t.UserID = id
		if isUpload {
			t.Upload += n
		} else {
			t.Download += n
		}
		total[id] = t
		return true
	})
	for email := range c.owners {
		if !active[email] && !c.dispatcher.hasUser(email) {
			_ = manager.UnregisterCounter("user>>>" + email + uplink)
			_ = manager.UnregisterCounter("user>>>" + email + downlink)
			delete(c.owners, email)
		}
	}
}
