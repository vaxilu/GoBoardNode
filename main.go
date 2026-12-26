// goboard-node 是 GoBoard 面板的节点程序，代理部分使用 xray-core。
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	node, err := NewNode(os.Getenv)
	if err != nil {
		slog.Error("配置不正确", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	node.Run(ctx)
}
