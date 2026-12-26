// goboard-node 是对接多种面板的节点程序，代理部分使用 xray-core。
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"goboard-node/internal/config"
	"goboard-node/internal/node"
	"goboard-node/internal/panel"
	"goboard-node/internal/panel/goboard"
	"goboard-node/internal/panel/v2board"
	"goboard-node/internal/panel/xboard"
	"goboard-node/internal/xray"
)

func main() {
	path := flag.String("config", "/etc/goboard-node/config.toml", "配置文件的路径")
	flag.Parse()
	configs, err := config.Load(*path)
	if err != nil {
		slog.Error("配置不正确", "err", err)
		os.Exit(1)
	}
	var nodes []*node.Node
	for _, c := range configs {
		log := slog.With("webapi_url", c.URL, "server_type", c.ServerType, "node_id", c.ID)
		p, err := newPanel(c)
		if err != nil {
			log.Error("配置不正确", "err", err)
			os.Exit(1)
		}
		nodes = append(nodes, node.New(p, xray.Certificate(c.Cert), log))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Go(func() { n.Run(ctx) })
	}
	wg.Wait()
}

func newPanel(c config.Node) (panel.Panel, error) {
	switch c.Panel {
	case config.GoBoard:
		return goboard.New(c.URL, c.Key, c.ID, c.ServerType)
	case config.Xboard:
		return xboard.New(c.URL, c.Key, c.ID, c.ServerType)
	case config.V2board:
		return v2board.New(c.URL, c.Key, c.ID, c.ServerType)
	default:
		panic("未知的面板类型：" + string(c.Panel))
	}
}
