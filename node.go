package main

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// Node 定时与面板同步，并保存还没有上报的数据。
type Node struct {
	panel    *Panel
	protocol Protocol
	cert     Certificate
	core     *Core // 还没有成功启动时为 nil
	basic    Basic

	traffic map[int64]Traffic
	audits  map[AuditEvent]struct{}
}

// NewNode 从环境变量读取配置，名称与面板中复制的节点配置一致。
func NewNode(getenv func(string) string) (*Node, error) {
	protocol, err := ParseProtocol(getenv("server_type"))
	if err != nil {
		return nil, err
	}
	id, err := strconv.Atoi(getenv("node_id"))
	if err != nil || id <= 0 {
		return nil, errors.New("node_id 应为正整数")
	}
	if getenv("webapi_key") == "" {
		return nil, errors.New("没有设置 webapi_key")
	}
	panel, err := NewPanel(getenv("webapi_url"), getenv("webapi_key"), id, protocol)
	if err != nil {
		return nil, err
	}
	return &Node{
		panel: panel, protocol: protocol, cert: Certificate{getenv("cert_file"), getenv("key_file")},
		traffic: map[int64]Traffic{}, audits: map[AuditEvent]struct{}{},
	}, nil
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
				slog.Error("同步失败", "err", err)
			}
			if n.core == nil {
				pull.Reset(retryInterval)
			} else {
				pull.Reset(interval(n.basic.PullInterval))
			}
			if d := interval(n.basic.PushInterval); d != pushEvery {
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
	basic, settings, users, err := n.panel.Pull(ctx)
	if err != nil {
		return err
	}
	n.basic = basic
	if n.core != nil && reflect.DeepEqual(n.core.settings, settings) {
		return n.core.SetUsers(users)
	}
	next, err := NewCore(n.protocol, settings, n.cert)
	if err != nil {
		if n.core != nil {
			// 新设置有误时沿用正在运行的，仍要移除已失效的用户
			err = errors.Join(err, n.core.SetUsers(users))
		}
		return err
	}
	if err := next.SetUsers(users); err != nil {
		slog.Error("部分用户没有生效", "err", err)
	}
	n.closeCore()
	if err := next.Start(); err != nil {
		next.Close()
		return err
	}
	n.core = next
	slog.Info("节点已启动", "protocol", n.protocol, "port", settings.Config.Port, "users", len(users))
	return nil
}

// closeCore 停止代理，并留下还没有上报的数据。
func (n *Node) closeCore() {
	if n.core == nil {
		return
	}
	if err := n.core.Close(); err != nil {
		slog.Warn("停止代理时出错", "err", err)
	}
	n.collect()
	n.core = nil
}

func (n *Node) collect() {
	if n.core != nil {
		n.core.takeTraffic(n.traffic)
		maps.Copy(n.audits, n.core.dispatcher.takeAudits())
	}
}

func (n *Node) push(ctx context.Context) {
	n.collect()
	n.report(ctx)
	if n.core != nil {
		n.post(ctx, "/alive_ip", n.core.dispatcher.takeAlive())
	}
	n.post(ctx, "/status", currentStatus())
}

// report 上报流量与拦截记录，面板没有接收的留到下次。
func (n *Node) report(ctx context.Context) {
	if len(n.traffic) > 0 && n.post(ctx, "/traffic", slices.Collect(maps.Values(n.traffic))) {
		clear(n.traffic)
	}
	if len(n.audits) > 0 && n.post(ctx, "/audit_log", slices.Collect(maps.Keys(n.audits))) {
		clear(n.audits)
	}
}

// post 上报一项数据，返回 false 表示面板肯定没有接收。
func (n *Node) post(ctx context.Context, path string, v any) bool {
	err := n.panel.Post(ctx, path, v)
	if err != nil {
		slog.Error("上报失败", "err", err)
	}
	_, kept := errors.AsType[notAccepted](err)
	return !kept
}

func (n *Node) stop() {
	n.closeCore()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n.report(ctx)
}

type usage struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

// Status 是服务器的负载，读取失败的项目为 0。
type Status struct {
	CPU    float64 `json:"cpu"`
	Mem    usage   `json:"mem"`
	Swap   usage   `json:"swap"`
	Disk   usage   `json:"disk"`
	Uptime uint64  `json:"uptime"`
}

func currentStatus() Status {
	var s Status
	// 间隔为 0 时返回上次调用以来的平均值
	if v, err := cpu.Percent(0, false); err == nil && len(v) > 0 {
		s.CPU = v[0]
	}
	if v, err := mem.VirtualMemory(); err == nil {
		s.Mem = usage{v.Total, v.Used}
	}
	if v, err := mem.SwapMemory(); err == nil {
		s.Swap = usage{v.Total, v.Used}
	}
	if v, err := disk.Usage("/"); err == nil {
		s.Disk = usage{v.Total, v.Used}
	}
	s.Uptime, _ = host.Uptime()
	return s
}
