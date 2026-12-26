// Package uniproxy 是 Xboard 与 v2board 共用的 UniProxy 接口，两者的差异在各自的包中处理。
package uniproxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"goboard-node/internal/panel"
	"goboard-node/internal/panel/webapi"
)

const prefix = "/api/v1/server/UniProxy"

// Client 实现 panel.Panel 中除 Pull 以外的部分。
type Client struct{ web *webapi.Client }

func New(rawURL, key string, nodeID int, nodeType string) (*Client, error) {
	web, err := webapi.New(rawURL, nil, url.Values{"token": {key}, "node_id": {strconv.Itoa(nodeID)}, "node_type": {nodeType}})
	if err != nil {
		return nil, err
	}
	return &Client{web}, nil
}

// Config 拉取节点配置，v 由面板决定，一般内嵌 Config。
func (c *Client) Config(ctx context.Context, v any) error { return c.Get(ctx, prefix+"/config", v) }

// Get 拉取 UniProxy 以外的接口。
func (c *Client) Get(ctx context.Context, path string, v any) error { return c.web.Get(ctx, path, v) }

type user struct {
	ID          int64  `json:"id"`
	UUID        string `json:"uuid"`
	SpeedLimit  Int    `json:"speed_limit"`
	DeviceLimit Int    `json:"device_limit"`
}

// Users 拉取用户，凭据全部由 UUID 得出。
func (c *Client) Users(ctx context.Context, node panel.Node) ([]panel.User, error) {
	var reply struct {
		Users *[]user `json:"users"`
	}
	if err := c.web.Get(ctx, prefix+"/user", &reply); err != nil {
		return nil, err
	}
	if reply.Users == nil {
		return nil, errors.New("面板没有返回用户列表")
	}
	size := 0
	if node.Protocol == panel.Shadowsocks {
		size = node.Shadowsocks.KeySize()
	}
	users := make([]panel.User, len(*reply.Users))
	for i, u := range *reply.Users {
		password := u.UUID
		if size > 0 {
			if len(password) < size {
				return nil, fmt.Errorf("用户 %d 的 UUID 不正确", u.ID)
			}
			password = base64.StdEncoding.EncodeToString([]byte(password[:size]))
		}
		users[i] = panel.User{ID: u.ID, Username: u.UUID, Password: password, SpeedLimit: int(u.SpeedLimit), DeviceLimit: int(u.DeviceLimit)}
	}
	return users, nil
}

func (c *Client) ReportTraffic(ctx context.Context, traffic []panel.Traffic) error {
	items := make(map[int64][2]int64, len(traffic))
	for _, t := range traffic {
		items[t.UserID] = [2]int64{t.Upload, t.Download}
	}
	return c.web.Post(ctx, prefix+"/push", items)
}

// ReportAlive 只上报在线的用户，其他用户的记录由面板按时间清除。
func (c *Client) ReportAlive(ctx context.Context, alive []panel.AliveIP) error {
	if len(alive) == 0 {
		return nil
	}
	items := make(map[int64][]string, len(alive))
	for _, a := range alive {
		items[a.UserID] = a.IPs
	}
	return c.web.Post(ctx, prefix+"/alive", items)
}

func (c *Client) ReportStatus(ctx context.Context, status panel.Status) error {
	return c.web.Post(ctx, prefix+"/status", status)
}

// ReportAudits 不上报：UniProxy 没有拦截记录的接口。
func (c *Client) ReportAudits(context.Context, []panel.AuditEvent) error { return nil }
