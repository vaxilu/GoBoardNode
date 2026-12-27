// goboard-node 是对接多种面板的节点程序，代理部分使用 xray-core。
package main

import (
	"context"
	"flag"
	"fmt"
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

// 发布时由 -ldflags 设置
var version = "dev"

func main() {
	path := flag.String("config", "/etc/goboard-node/config.toml", "配置文件的路径")
	check := flag.Bool("check", false, "只检查配置文件，每行输出一个节点")
	showVersion := flag.Bool("version", false, "显示版本")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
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
		nodes = append(nodes, node.New(p, xray.Certificate(c.Cert), c.ProxyProtocol, c.ForceProxyProtocol, log))
	}
	if *check {
		for _, c := range configs {
			fmt.Printf("%s:%d %s\n", c.ServerType, c.ID, c.URL)
		}
		return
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
