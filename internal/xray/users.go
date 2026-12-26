package xray

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"

	"goboard-node/internal/panel"
)

// SetUsers 更新用户，不影响没有变化的用户的连接。没有成功添加的用户在下次调用时重试。
func (c *Core) SetUsers(users []panel.User) error {
	want := make(map[int64]panel.User, len(users))
	for _, u := range users {
		want[u.ID] = u
	}
	switch c.in.node.Protocol {
	case panel.Socks, panel.HTTP:
		return c.setAccounts(want, users)
	case panel.VMess, panel.VLess, panel.Trojan, panel.Shadowsocks, panel.Hysteria:
		return c.setMemoryUsers(want)
	default:
		panic("未知协议：" + string(c.in.node.Protocol))
	}
}

// setMemoryUsers 逐个增删用户。
func (c *Core) setMemoryUsers(want map[int64]panel.User) error {
	im := c.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	handler, err := im.GetHandler(context.Background(), inboundTag)
	if err != nil {
		return err
	}
	manager := handler.(proxy.GetInbound).GetInbound().(proxy.UserManager)
	var errs []error
	for id, u := range c.users {
		if want[id] == u.User {
			continue
		}
		if err := manager.RemoveUser(context.Background(), u.email); err != nil {
			errs = append(errs, err)
		}
		c.removeUser(u)
	}
	for id, u := range want {
		if c.users[id] != nil {
			continue
		}
		// Hysteria 客户端会一直复用认证过的连接，连接中保存的是认证时的 email：
		// 用户恢复后 email 相同，连接可以继续使用；凭据更换后 email 不同，旧连接不能使用
		email := fmt.Sprintf("%d#%x", id, sha256.Sum256([]byte(u.Password)))
		m, err := c.in.memoryUser(u, email)
		if err == nil {
			c.addUser(u, email)
			if err = manager.AddUser(context.Background(), m); err != nil {
				c.removeUser(c.users[id])
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("添加用户 %d 失败：%w", id, err))
		}
	}
	return errors.Join(errs...)
}

// setAccounts 重新创建入站：xray-core 的 SOCKS5 和 HTTP 不能单独增删用户。已有的连接不受影响。
func (c *Core) setAccounts(want map[int64]panel.User, users []panel.User) error {
	im := c.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	_, err := im.GetHandler(context.Background(), inboundTag)
	changed := err != nil // 上次重新创建失败
	for id, u := range c.users {
		if want[id] != u.User {
			c.removeUser(u)
			changed = true
		}
	}
	for id, u := range want {
		if c.users[id] == nil {
			// 此时 xray-core 以用户名作为 email
			c.addUser(u, u.Username)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	config, err := c.in.config(users)
	if err != nil {
		return err
	}
	_ = im.RemoveHandler(context.Background(), inboundTag)
	return core.AddInboundHandler(c.instance, config)
}

func (c *Core) addUser(u panel.User, email string) {
	c.users[u.ID] = c.dispatcher.addUser(u, email)
	c.owners[email] = u.ID
}

func (c *Core) removeUser(u *activeUser) {
	c.dispatcher.removeUser(u.email)
	delete(c.users, u.ID)
}
