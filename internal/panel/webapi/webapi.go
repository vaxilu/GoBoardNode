// Package webapi 是各面板共用的 HTTP 客户端：缓存没有变化的响应，并区分上报是否可以重发。
package webapi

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
	"strings"
	"time"

	"goboard-node/internal/panel"
)

// Client 只在一个 goroutine 中使用。
type Client struct {
	base   string
	header http.Header
	query  string
	http   *http.Client
	cache  map[string]cachedBody
}

type cachedBody struct {
	etag string
	body []byte
}

// New 创建客户端，每个请求都带上 header 与 query。
func New(rawURL string, header http.Header, query url.Values) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("webapi_url 应为 http 或 https 地址")
	}
	return &Client{
		base: strings.TrimRight(rawURL, "/"), header: header, query: query.Encode(),
		http: &http.Client{
			Timeout: 30 * time.Second,
			// 跟随跳转会把对接密钥发给跳转后的地址
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		cache: map[string]cachedBody{},
	}, nil
}

// Get 拉取 path 并解析到 v，内容没有变化时使用上次的响应。
func (c *Client) Get(ctx context.Context, path string, v any) error {
	cached := c.cache[path]
	resp, err := c.do(ctx, http.MethodGet, path, nil, cached.etag)
	if err != nil {
		return fmt.Errorf("拉取 %s 失败：%w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotModified {
		if cached.body, err = io.ReadAll(resp.Body); err != nil {
			return fmt.Errorf("拉取 %s 失败：%w", path, err)
		}
		cached.etag = resp.Header.Get("ETag")
		c.cache[path] = cached
	}
	if err := json.Unmarshal(cached.body, v); err != nil {
		return fmt.Errorf("%s 返回的内容不正确：%w", path, err)
	}
	return nil
}

// Post 上报数据，面板肯定没有处理时返回 panel.NotAccepted。
func (c *Client) Post(ctx context.Context, path string, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sent := false
	trace := &httptrace.ClientTrace{WroteHeaders: func() { sent = true }}
	resp, err := c.do(httptrace.WithClientTrace(ctx, trace), http.MethodPost, path, body, "")
	if err != nil {
		err = fmt.Errorf("上报 %s 失败：%w", path, err)
		if status, ok := errors.AsType[statusError](err); !sent || ok && status.rejected() {
			return panel.NotAccepted{Err: err}
		}
		return err
	}
	return resp.Body.Close()
}

// ErrNotFound 表示面板没有该接口。
var ErrNotFound = errors.New("面板没有该接口")

type statusError struct {
	code    int
	message string // 面板返回的说明，可能为空
}

func (e statusError) Error() string {
	text := fmt.Sprintf("面板返回 HTTP %d", e.code)
	if e.message != "" {
		text += "：" + e.message
	}
	if e.code == http.StatusUnauthorized {
		text += "，请检查 webapi_key 与 nodes，以及节点是否已启用"
	}
	return text
}

func (e statusError) Is(target error) bool {
	return target == ErrNotFound && e.code == http.StatusNotFound
}

// rejected 表示请求在处理之前就被面板或反向代理拒绝。
func (e statusError) rejected() bool {
	switch e.code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable,
		http.StatusUnprocessableEntity: // Laravel 的参数校验，密钥不正确时也返回它
		return true
	default:
		return false
	}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, etag string) (*http.Response, error) {
	target := c.base + path
	if c.query != "" {
		target += "?" + c.query
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = c.header.Clone()
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error 的文字包含完整地址，其中可能有对接密钥
		if e, ok := errors.AsType[*url.Error](err); ok {
			err = e.Err
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && !(etag != "" && resp.StatusCode == http.StatusNotModified) {
		defer resp.Body.Close()
		var reply struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&reply)
		return nil, statusError{resp.StatusCode, reply.Message}
	}
	return resp, nil
}
