package node

import (
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"

	"goboard-node/internal/panel"
)

// statusCache 是各节点共用的服务器负载。
// CPU 占用是两次读取之间的平均值，多个节点接连读取时间隔过短，结果没有意义。
var statusCache struct {
	sync.Mutex
	status panel.Status
	at     time.Time
}

// currentStatus 返回服务器的负载，最短间隔内的多次调用返回相同的结果。
func currentStatus() panel.Status {
	c := &statusCache
	c.Lock()
	defer c.Unlock()
	if time.Since(c.at) >= minInterval*time.Second {
		c.status, c.at = readStatus(), time.Now()
	}
	return c.status
}

func readStatus() panel.Status {
	var s panel.Status
	// 间隔为 0 时返回上次调用以来的平均值
	if v, err := cpu.Percent(0, false); err == nil && len(v) > 0 {
		s.CPU = v[0]
	}
	if v, err := mem.VirtualMemory(); err == nil {
		s.Mem = panel.Usage{Total: v.Total, Used: v.Used}
	}
	if v, err := mem.SwapMemory(); err == nil {
		s.Swap = panel.Usage{Total: v.Total, Used: v.Used}
	}
	if v, err := disk.Usage("/"); err == nil {
		s.Disk = panel.Usage{Total: v.Total, Used: v.Used}
	}
	s.Uptime, _ = host.Uptime()
	return s
}
