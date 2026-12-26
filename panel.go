package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Panel 是面板 soga-v1 webapi 的客户端，只在一个 goroutine 中使用。
type Panel struct {
	base     string
	key      string
	nodeID   int
	protocol Protocol
	client   *http.Client
	cache    map[string]cachedBody
}

type cachedBody struct {
	etag string
	body []byte
}

func NewPanel(rawURL, key string, nodeID int, protocol Protocol) (*Panel, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("webapi_url 应为 http 或 https 地址")
	}
	return &Panel{
		base: strings.TrimSuffix(rawURL, "/") + "/api/v1", key: key, nodeID: nodeID, protocol: protocol,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// 跟随跳转会把对接密钥发给跳转后的地址
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		cache: map[string]cachedBody{},
	}, nil
}

// Basic 是面板对节点程序的设置，间隔的单位为秒，限速为 Mbps。
type Basic struct {
	PullInterval int `json:"pull_interval"`
	PushInterval int `json:"push_interval"`
	SpeedLimit   int `json:"speed_limit"`
}

// Rule 是一条拦截规则，同一个 ID 可以有多条。
type Rule struct {
	ID   int64  `json:"id"`
	Rule string `json:"rule"`
}

// User 是可以使用该节点的用户，凭据字段由协议决定。
type User struct {
	ID          int64  `json:"id"`
	UUID        string `json:"uuid"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	SpeedLimit  int    `json:"speed_limit"`
	DeviceLimit int    `json:"device_limit"`
}

// Settings 是节点的全部设置，任何一项变化都需要重启代理。
type Settings struct {
	Config     Config
	SpeedLimit int
	AuditRules []Rule
	WhiteList  []string
}

// Pull 拉取设置与用户，任何一个接口失败则整体作废。
func (p *Panel) Pull(ctx context.Context) (basic Basic, s Settings, users []User, err error) {
	var node struct {
		Basic  Basic  `json:"basic"`
		Config Config `json:"config"`
	}
	for _, item := range []struct {
		path string
		v    any
	}{
		{"/node", &node}, {"/audit_rules", &s.AuditRules}, {"/white_list", &s.WhiteList}, {"/users", &users},
	} {
		if err = p.get(ctx, item.path, item.v); err != nil {
			return basic, s, nil, fmt.Errorf("拉取 %s 失败：%w", item.path, err)
		}
	}
	s.Config, s.SpeedLimit = node.Config, node.Basic.SpeedLimit
	return node.Basic, s, users, nil
}

func (p *Panel) get(ctx context.Context, path string, v any) error {
	cached := p.cache[path]
	resp, err := p.do(ctx, http.MethodGet, path, nil, cached.etag)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotModified {
		if cached.body, err = io.ReadAll(resp.Body); err != nil {
			return err
		}
		cached.etag = resp.Header.Get("ETag")
		p.cache[path] = cached
	}
	return json.Unmarshal(cached.body, v)
}

// notAccepted 表示面板肯定没有处理这次上报，可以并入下一次。
// 其他错误无法确定面板是否已经入账，宁可少计也不重复计费。
type notAccepted struct{ error }

// Post 上报数据。
func (p *Panel) Post(ctx context.Context, path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sent := false
	resp, err := p.do(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { sent = true }}),
		http.MethodPost, path, body, "")
	if err != nil {
		err = fmt.Errorf("上报 %s 失败：%w", path, err)
		var status statusError
		if !sent || errors.As(err, &status) && status.rejected() {
			return notAccepted{err}
		}
		return err
	}
	return resp.Body.Close()
}

type statusError int

func (e statusError) Error() string {
	if e == http.StatusUnauthorized {
		return "面板拒绝了请求，请检查 webapi_key、node_id、server_type，以及节点是否已启用"
	}
	return "面板返回 HTTP " + strconv.Itoa(int(e))
}

func (e statusError) rejected() bool {
	switch int(e) {
	case http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

func (p *Panel) do(ctx context.Context, method, path string, body []byte, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("NODE-ID", strconv.Itoa(p.nodeID))
	req.Header.Set("NODE-TYPE", string(p.protocol))
	req.Header.Set("API-KEY", p.key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && !(etag != "" && resp.StatusCode == http.StatusNotModified) {
		resp.Body.Close()
		return nil, statusError(resp.StatusCode)
	}
	return resp, nil
}
