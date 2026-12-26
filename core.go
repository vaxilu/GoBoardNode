package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
)

// Core 是一个运行中的 xray-core 实例，对应一份 Settings。除 Dispatcher 外只在一个 goroutine 中使用。
type Core struct {
	instance   *core.Instance
	dispatcher *Dispatcher
	protocol   Protocol
	settings   Settings
	cert       Certificate
	users      map[int64]*activeUser
	generation int
}

// finalRules 禁止用户访问节点的本机与内网，域名解析后同样检查。
// xray-core 默认只对部分协议禁止，不包括 SOCKS5。
var finalRules = []any{map[string]any{"action": "block", "ip": []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8",
}}}

// NewCore 检查设置并创建实例，Start 之前不监听端口。
func NewCore(p Protocol, s Settings, cert Certificate) (*Core, error) {
	c := &Core{protocol: p, settings: s, cert: cert, users: map[int64]*activeUser{}}
	config, err := s.xrayConfig()
	if err != nil {
		return nil, err
	}
	in, err := c.inbound(nil)
	if err != nil {
		return nil, err
	}
	config.Inbound = []*core.InboundHandlerConfig{in}
	if c.instance, err = core.New(config); err != nil {
		return nil, err
	}
	c.dispatcher = c.instance.GetFeature(routing.DispatcherType()).(*Dispatcher)
	c.dispatcher.limiter = newLimiter(s.SpeedLimit)
	om := c.instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	added := map[int64]bool{}
	for _, r := range s.AuditRules {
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

func (c *Core) Start() error { return c.instance.Start() }

// Close 停止监听并断开全部连接，之后仍然可以读取流量。
func (c *Core) Close() error {
	err := c.instance.Close()
	for _, u := range c.users {
		c.dispatcher.removeUser(u.email)
	}
	return err
}

func (c *Core) inbound(users []User) (*core.InboundHandlerConfig, error) {
	sniff := len(c.settings.AuditRules)+len(c.settings.WhiteList) > 0
	return c.settings.Config.inbound(c.protocol, c.cert, sniff, users)
}

// SetUsers 更新用户，不影响没有变化的用户的连接。没有成功添加的用户在下次调用时重试。
func (c *Core) SetUsers(users []User) error {
	want := make(map[int64]User, len(users))
	for _, u := range users {
		want[u.ID] = u
	}
	if c.protocol == Socks {
		return c.setSocksUsers(want, users)
	}
	im := c.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	handler, err := im.GetHandler(context.Background(), inboundTag)
	if err != nil {
		return err
	}
	manager := handler.(proxy.GetInbound).GetInbound().(proxy.UserManager)
	var errs []error
	for id, u := range c.users {
		if want[id] == u.User {
			continue
		}
		if err := manager.RemoveUser(context.Background(), u.email); err != nil {
			errs = append(errs, err)
		}
		c.removeUser(u)
	}
	for id, u := range want {
		if c.users[id] != nil {
			continue
		}
		// 同一用户每次添加都使用新的 email，凭据更换后，用旧凭据认证的 Hysteria 连接不能继续使用
		c.generation++
		email := fmt.Sprintf("%d#%d", id, c.generation)
		m, err := c.settings.Config.memoryUser(c.protocol, u, email)
		if err == nil {
			c.users[id] = c.dispatcher.addUser(u, email)
			if err = manager.AddUser(context.Background(), m); err != nil {
				c.removeUser(c.users[id])
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("添加用户 %d 失败：%w", id, err))
		}
	}
	return errors.Join(errs...)
}

// setSocksUsers 重新创建入站：xray-core 的 SOCKS5 不能单独增删用户。已有的连接不受影响。
func (c *Core) setSocksUsers(want map[int64]User, users []User) error {
	im := c.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	_, err := im.GetHandler(context.Background(), inboundTag)
	changed := err != nil // 上次重新创建失败
	for id, u := range c.users {
		if want[id] != u.User {
			c.removeUser(u)
			changed = true
		}
	}
	for id, u := range want {
		if c.users[id] == nil {
			// 此时 xray-core 以用户名作为 email
			c.users[id] = c.dispatcher.addUser(u, u.Username)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	config, err := c.inbound(users)
	if err != nil {
		return err
	}
	_ = im.RemoveHandler(context.Background(), inboundTag)
	return core.AddInboundHandler(c.instance, config)
}

func (c *Core) removeUser(u *activeUser) {
	c.dispatcher.removeUser(u.email)
	delete(c.users, u.ID)
}

// Traffic 是一个用户的流量，与面板的上报格式一致。
type Traffic struct {
	ID       int64 `json:"id"`
	Upload   int64 `json:"u"`
	Download int64 `json:"d"`
}

// takeTraffic 取出上次调用后的流量，计入 total。
func (c *Core) takeTraffic(total map[int64]Traffic) {
	manager := c.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	var stale []string
	manager.VisitCounters(func(name string, counter stats.Counter) bool {
		parts := strings.Split(name, ">>>") // user>>>{email}>>>traffic>>>{uplink|downlink}
		if len(parts) != 4 || parts[0] != "user" {
			return true
		}
		n := counter.Set(0)
		if n == 0 {
			if !c.dispatcher.hasUser(parts[1]) {
				stale = append(stale, name)
			}
			return true
		}
		text, _, _ := strings.Cut(parts[1], "#")
		id, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return true
		}
		t := total[id]
		t.ID = id
		if parts[3] == "uplink" {
			t.Upload += n
		} else {
			t.Download += n
		}
		total[id] = t
		return true
	})
	for _, name := range stale {
		_ = manager.UnregisterCounter(name)
	}
}

const directTag = "direct"

func auditTag(id int64) string { return "audit-" + strconv.FormatInt(id, 10) }

// xrayConfig 生成除入站以外的配置。
func (s *Settings) xrayConfig() (*core.Config, error) {
	// 白名单优先于拦截
	var white ruleSet
	for _, rule := range s.WhiteList {
		white.add(rule)
	}
	rules := white.routes(directTag)
	hasIP := len(white.ips) > 0

	audits := map[int64]*ruleSet{}
	var ids []int64
	for _, r := range s.AuditRules {
		if audits[r.ID] == nil {
			audits[r.ID] = &ruleSet{}
			ids = append(ids, r.ID)
		}
		audits[r.ID].add(r.Rule)
	}
	for _, id := range ids {
		rules = append(rules, audits[id].routes(auditTag(id))...)
		hasIP = hasIP || len(audits[id].ips) > 0
	}
	// 只在有 IP 规则时解析域名
	strategy := "AsIs"
	if hasIP {
		strategy = "IPIfNonMatch"
	}

	raw, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "warning", "access": "none"},
		"stats":     map[string]any{},
		"policy":    map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}}},
		"routing":   map[string]any{"domainStrategy": strategy, "rules": rules},
		"outbounds": []any{map[string]any{"tag": directTag, "protocol": "freedom", "settings": map[string]any{"finalRules": finalRules}}},
	})
	if err != nil {
		return nil, err
	}
	var file conf.Config
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	config, err := file.Build()
	if err != nil {
		return nil, err
	}
	for i, app := range config.App {
		if app.Type == serial.GetMessageType(&dispatcher.Config{}) {
			config.App[i] = serial.ToTypedMessage(dispatcherConfig)
		}
	}
	return config, nil
}

// ruleSet 按类型收集面板的匹配规则。xray-core 的一条路由要求各类条件同时满足，所以每类单独一条。
type ruleSet struct{ domains, ips, ports []string }

func (r *ruleSet) add(rule string) {
	kind, value, _ := strings.Cut(rule, ":")
	switch kind {
	case "ip":
		r.ips = append(r.ips, value)
	case "geoip":
		r.ips = append(r.ips, rule)
	case "port":
		r.ports = append(r.ports, value)
	default: // domain、full、regexp、geosite 与 xray-core 写法相同，没有前缀的是关键字
		r.domains = append(r.domains, rule)
	}
}

func (r *ruleSet) routes(tag string) []any {
	var routes []any
	if len(r.domains) > 0 {
		routes = append(routes, map[string]any{"outboundTag": tag, "domain": r.domains})
	}
	if len(r.ips) > 0 {
		routes = append(routes, map[string]any{"outboundTag": tag, "ip": r.ips})
	}
	if len(r.ports) > 0 {
		routes = append(routes, map[string]any{"outboundTag": tag, "port": strings.Join(r.ports, ",")})
	}
	return routes
}
