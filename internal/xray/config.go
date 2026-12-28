package xray

import (
	"encoding/json"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/log"
	commonlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"goboard-node/internal/panel"
)

// finalRules 禁止用户访问节点的本机与内网，域名解析后同样检查。
// xray-core 默认只对部分协议禁止，不包括 SOCKS5。
// 只作用于 direct 出站，经代理访问的由 routeOutbound 检查。
var finalRules = []any{map[string]any{"action": "block", "ip": privateNetworks}}

var privateNetworks = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8",
}

// logHandler 输出 xray-core 的警告与错误，所有实例共用。
// xray-core 的日志是全局的，使用它的日志模块时，一个实例停止后其他实例也可能不再输出。
type logHandler struct{}

func init() { commonlog.RegisterHandler(logHandler{}) }

func (logHandler) Handle(msg commonlog.Message) {
	if m, ok := msg.(*commonlog.GeneralMessage); ok && m.Severity <= commonlog.Severity_Warning {
		slog.Warn(m.String())
	}
}

const directTag = "direct"

// domainStrategy 只在匹配到 IP 规则时解析域名，并保证先匹配的规则生效。
// IPIfNonMatch 会让后面的域名规则和匹配全部地址的规则先于 IP 规则。
const domainStrategy = "IPOnDemand"

func auditTag(id int64) string { return "audit-" + strconv.FormatInt(id, 10) }

// baseConfig 生成除入站以外的配置。
func baseConfig(node *panel.Node) (*core.Config, error) {
	outbounds := []any{map[string]any{"tag": directTag, "protocol": "freedom", "settings": map[string]any{"finalRules": finalRules}}}
	for i, r := range node.Routes {
		if r.Outbound != nil {
			outbounds = append(outbounds, (*proxyOutbound)(r.Outbound).config(proxyTag(i)))
		}
	}
	// 没有被拦截的连接去往 exit
	exit := directTag
	if len(node.Routes) > 0 {
		exit = routeTag
	}

	// 白名单优先于拦截
	var white ruleSet
	for _, rule := range node.WhiteList {
		white.add(rule)
	}
	rules := white.routes(exit)

	audits := map[int64]*ruleSet{}
	var ids []int64
	for _, r := range node.AuditRules {
		if audits[r.ID] == nil {
			audits[r.ID] = &ruleSet{}
			ids = append(ids, r.ID)
		}
		audits[r.ID].add(r.Rule)
	}
	for _, id := range ids {
		rules = append(rules, audits[id].routes(auditTag(id))...)
	}
	if exit != directTag {
		rules = append(rules, (&ruleSet{all: true}).routes(exit)...)
	}

	raw, err := json.Marshal(map[string]any{
		"stats":     map[string]any{},
		"policy":    map[string]any{"levels": map[string]any{"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true}}},
		"routing":   map[string]any{"domainStrategy": domainStrategy, "rules": rules},
		"outbounds": outbounds,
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
	config.App = slices.DeleteFunc(config.App, func(app *serial.TypedMessage) bool {
		return app.Type == serial.GetMessageType(&log.Config{})
	})
	for i, app := range config.App {
		if app.Type == serial.GetMessageType(&dispatcher.Config{}) {
			config.App[i] = serial.ToTypedMessage(dispatcherConfig)
		}
	}
	return config, nil
}

// ruleSet 按类型收集面板的匹配规则。xray-core 的一条路由要求各类条件同时满足，所以每类单独一条。
type ruleSet struct {
	all                            bool
	domains, ips, ports, protocols []string
}

func (r *ruleSet) add(rule string) {
	kind, value, _ := strings.Cut(rule, ":")
	switch kind {
	case "*":
		r.all = true
	case "ip":
		r.ips = append(r.ips, value)
	case "geoip":
		r.ips = append(r.ips, rule)
	case "port":
		r.ports = append(r.ports, value)
	case "protocol":
		r.protocols = append(r.protocols, value)
	default: // domain、full、regexp、geosite 与 xray-core 写法相同，没有前缀的是关键字
		r.domains = append(r.domains, rule)
	}
}

func (r *ruleSet) routes(tag string) []any {
	if r.all {
		return []any{map[string]any{"outboundTag": tag, "network": "tcp,udp"}}
	}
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
	if len(r.protocols) > 0 {
		routes = append(routes, map[string]any{"outboundTag": tag, "protocol": r.protocols})
	}
	return routes
}
