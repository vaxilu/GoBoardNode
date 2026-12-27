// Package config 读取节点程序自身的配置文件。
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

type PanelType string

const (
	GoBoard PanelType = "goboard"
	Xboard  PanelType = "xboard"
	V2board PanelType = "v2board"
)

// Node 是要运行的一个节点，以及它所在的面板。
type Node struct {
	Panel      PanelType
	URL        string
	Key        string
	ID         int
	ServerType string
	Cert       Cert
	// ProxyProtocol 表示连接来自中转，以 PROXY protocol 头中的地址作为客户端的 IP
	ProxyProtocol bool
	// ForceProxyProtocol 表示拒绝没有 PROXY protocol 头的连接
	ForceProxyProtocol bool
}

// Cert 是证书与私钥文件，两项同时设置或同时为空。
type Cert struct {
	CertFile string `toml:"cert_file"`
	KeyFile  string `toml:"key_file"`
}

func (c Cert) check() error {
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("cert_file 与 key_file 应同时设置")
	}
	return nil
}

type file struct {
	Panels []panel `toml:"panels"`
}

type panel struct {
	Type  PanelType `toml:"type"`
	URL   string    `toml:"webapi_url"`
	Key   string    `toml:"webapi_key"`
	Nodes string    `toml:"nodes"` // 如 vless:1,2,3;trojan:2,3,4
	Cert
	ProxyProtocol      bool `toml:"proxy_protocol"`
	ForceProxyProtocol bool `toml:"force_proxy_protocol"`
}

// Load 读取配置文件，返回其中全部面板的节点。
func Load(path string) ([]Node, error) {
	var f file
	meta, err := toml.DecodeFile(path, &f)
	if err != nil {
		return nil, err
	}
	if keys := meta.Undecoded(); len(keys) > 0 {
		return nil, fmt.Errorf("不支持的配置项：%v", keys)
	}
	return f.nodes()
}

func (f *file) nodes() ([]Node, error) {
	if len(f.Panels) == 0 {
		return nil, errors.New("没有设置 panels")
	}
	var nodes []Node
	// 同一节点运行两次会争用端口
	type identity struct {
		url, serverType string
		id              int
	}
	seen := map[identity]bool{}
	for i, p := range f.Panels {
		list, err := p.nodes()
		if err != nil {
			return nil, fmt.Errorf("第 %d 个面板：%w", i+1, err)
		}
		for _, n := range list {
			key := identity{strings.TrimRight(n.URL, "/"), n.ServerType, n.ID}
			if seen[key] {
				return nil, fmt.Errorf("第 %d 个面板：节点 %s:%d 重复", i+1, n.ServerType, n.ID)
			}
			seen[key] = true
		}
		nodes = append(nodes, list...)
	}
	return nodes, nil
}

// nodes 检查面板的设置，返回其中的节点。
func (p *panel) nodes() ([]Node, error) {
	switch p.Type {
	case GoBoard, Xboard, V2board:
	default:
		return nil, fmt.Errorf("不支持的面板类型 %q，可用的有 goboard、xboard、v2board", p.Type)
	}
	if p.Key == "" {
		return nil, errors.New("没有设置 webapi_key")
	}
	if err := p.Cert.check(); err != nil {
		return nil, err
	}
	if p.ForceProxyProtocol && !p.ProxyProtocol {
		return nil, errors.New("设置 force_proxy_protocol 时，应同时设置 proxy_protocol = true")
	}
	var nodes []Node
	for group := range strings.SplitSeq(p.Nodes, ";") {
		if strings.TrimSpace(group) == "" {
			continue
		}
		serverType, ids, _ := strings.Cut(group, ":")
		serverType = strings.TrimSpace(serverType)
		for text := range strings.SplitSeq(ids, ",") {
			id, err := strconv.Atoi(strings.TrimSpace(text))
			if err != nil || id <= 0 || serverType == "" {
				return nil, fmt.Errorf("nodes 中的 %q 不正确，格式应为 vless:1,2,3;trojan:2,3,4", group)
			}
			nodes = append(nodes, Node{Panel: p.Type, URL: p.URL, Key: p.Key, ID: id, ServerType: serverType, Cert: p.Cert, ProxyProtocol: p.ProxyProtocol, ForceProxyProtocol: p.ForceProxyProtocol})
		}
	}
	if len(nodes) == 0 {
		return nil, errors.New("没有设置 nodes")
	}
	return nodes, nil
}
