// Package panel 定义与具体面板无关的节点模型，各面板的适配在子包中。
package panel

import "context"

// Panel 是一个节点与面板之间的对接，只在一个 goroutine 中使用。
//
// 面板没有对应接口的上报直接返回 nil。面板肯定没有处理的上报返回 NotAccepted。
type Panel interface {
	Pull(ctx context.Context) (State, error)
	ReportTraffic(ctx context.Context, traffic []Traffic) error
	ReportAudits(ctx context.Context, events []AuditEvent) error
	ReportAlive(ctx context.Context, alive []AliveIP) error
	ReportStatus(ctx context.Context, status Status) error
}

// NotAccepted 表示面板肯定没有处理这次上报，可以并入下一次。
// 其他错误无法确定面板是否已经入账，宁可少计也不重复计费。
type NotAccepted struct{ Err error }

func (e NotAccepted) Error() string { return e.Err.Error() }
func (e NotAccepted) Unwrap() error { return e.Err }

// State 是一次拉取的结果。间隔的单位为秒，0 表示面板没有设置。
type State struct {
	PullInterval int
	PushInterval int
	Node         Node
	Users        []User
}

// User 是可以使用该节点的用户。限速的单位为 Mbps，0 为不限。
type User struct {
	ID          int64
	Username    string // 只用于 SOCKS5 和 HTTP
	Password    string // VMess、VLESS 为 UUID
	SpeedLimit  int
	DeviceLimit int
}

// Traffic 是一个用户的流量，单位为字节。
type Traffic struct{ UserID, Upload, Download int64 }

// AuditEvent 是一次拦截。
type AuditEvent struct{ UserID, RuleID int64 }

// AliveIP 是一个用户的在线 IP。
type AliveIP struct {
	UserID int64
	IPs    []string
}

// Usage 是一项资源的总量与已用量，单位为字节。
type Usage struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

// Status 是服务器的负载，读取失败的项目为 0。各面板的上报格式相同。
type Status struct {
	CPU    float64 `json:"cpu"`
	Mem    Usage   `json:"mem"`
	Swap   Usage   `json:"swap"`
	Disk   Usage   `json:"disk"`
	Uptime uint64  `json:"uptime"`
}
