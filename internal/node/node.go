// Package node 负责同步：定时从面板拉取设置并应用到代理，再把代理产生的数据上报给面板。
package node

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"time"

	"goboard-node/internal/panel"
	"goboard-node/internal/xray"
)

// Node 保存运行中的代理和还没有上报的数据。
type Node struct {
	panel panel.Panel
	cert  xray.Certificate
	log   *slog.Logger
	core  *xray.Core // 还没有成功启动时为 nil

	proxyProtocol      bool // 与面板的设置任一开启即可
	forceProxyProtocol bool // 对面板开启的 PROXY protocol 同样有效

	pullInterval int
	pushInterval int

	traffic map[int64]panel.Traffic
	audits  map[panel.AuditEvent]struct{}
}

// New 创建节点，日志写入 log，由调用方附加区分节点的信息。
func New(p panel.Panel, cert xray.Certificate, proxyProtocol, forceProxyProtocol bool, log *slog.Logger) *Node {
	return &Node{panel: p, cert: cert, proxyProtocol: proxyProtocol, forceProxyProtocol: forceProxyProtocol, log: log, traffic: map[int64]panel.Traffic{}, audits: map[panel.AuditEvent]struct{}{}}
}

const (
	defaultInterval = 60 // 秒
	minInterval     = 5
	// retryInterval 是代理没有运行时的拉取间隔
	retryInterval = 10 * time.Second
)

func interval(seconds int) time.Duration {
	if seconds <= 0 {
		seconds = defaultInterval
	}
	return time.Duration(max(seconds, minInterval)) * time.Second
}

// Run 运行到 ctx 结束，退出前上报剩余的流量。
func (n *Node) Run(ctx context.Context) {
	pushEvery := interval(0)
	pull, push := time.NewTimer(0), time.NewTimer(pushEvery)
	for {
		select {
		case <-ctx.Done():
			n.stop()
			return
		case <-pull.C:
			if err := n.pull(ctx); err != nil && ctx.Err() == nil {
				n.log.Error("同步失败", "err", err)
			}
			if n.core == nil {
				pull.Reset(retryInterval)
			} else {
				pull.Reset(interval(n.pullInterval))
			}
			if d := interval(n.pushInterval); d != pushEvery {
				pushEvery = d
				push.Reset(d)
			}
		case <-push.C:
			n.push(ctx)
			push.Reset(pushEvery)
		}
	}
}

func (n *Node) pull(ctx context.Context) error {
	state, err := n.panel.Pull(ctx)
	if err != nil {
		return err
	}
	n.pullInterval, n.pushInterval = state.PullInterval, state.PushInterval
	if n.proxyProtocol {
		state.Node.Transport.AcceptProxyProtocol = true
	}
	state.Node.Transport.ForceProxyProtocol = n.forceProxyProtocol
	if n.core != nil && reflect.DeepEqual(n.core.Node(), state.Node) {
		return n.core.SetUsers(state.Users)
	}
	next, err := xray.New(state.Node, n.cert)
	if err != nil {
		if n.core != nil {
			// 新设置有误时沿用正在运行的，仍要移除已失效的用户
			err = errors.Join(err, n.core.SetUsers(state.Users))
		}
		return err
	}
	if err := next.SetUsers(state.Users); err != nil {
		n.log.Error("部分用户没有生效", "err", err)
	}
	n.closeCore()
	if err := next.Start(); err != nil {
		next.Close()
		return err
	}
	n.core = next
	n.log.Info("节点已启动", "protocol", state.Node.Protocol, "port", state.Node.Port, "users", len(state.Users))
	if len(state.Node.Ignored) > 0 {
		n.log.Warn("面板中的部分设置不支持，已忽略", "items", state.Node.Ignored)
	}
	return nil
}

// closeCore 停止代理，并留下还没有上报的数据。
func (n *Node) closeCore() {
	if n.core == nil {
		return
	}
	if err := n.core.Close(); err != nil {
		n.log.Warn("停止代理时出错", "err", err)
	}
	n.collect()
	n.core = nil
}

func (n *Node) collect() {
	if n.core != nil {
		n.core.TakeTraffic(n.traffic)
		maps.Copy(n.audits, n.core.TakeAudits())
	}
}

func (n *Node) push(ctx context.Context) {
	n.collect()
	n.report(ctx)
	if n.core != nil {
		n.accepted(n.panel.ReportAlive(ctx, n.core.TakeAlive()))
	}
	n.accepted(n.panel.ReportStatus(ctx, currentStatus()))
}

// report 上报流量与拦截记录，面板没有接收的留到下次。
func (n *Node) report(ctx context.Context) {
	if len(n.traffic) > 0 && n.accepted(n.panel.ReportTraffic(ctx, slices.Collect(maps.Values(n.traffic)))) {
		clear(n.traffic)
	}
	if len(n.audits) > 0 && n.accepted(n.panel.ReportAudits(ctx, slices.Collect(maps.Keys(n.audits)))) {
		clear(n.audits)
	}
}

// accepted 记录上报的错误，返回 false 表示面板肯定没有接收。
func (n *Node) accepted(err error) bool {
	if err != nil {
		n.log.Error("上报失败", "err", err)
	}
	_, rejected := errors.AsType[panel.NotAccepted](err)
	return !rejected
}

func (n *Node) stop() {
	n.closeCore()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n.report(ctx)
}
