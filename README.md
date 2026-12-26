# GoBoardNode

[GoBoard](https://github.com/vaxilu/GoBoard) 面板的开源节点程序，代理部分使用 [xray-core](https://github.com/XTLS/Xray-core)。

从面板拉取节点配置和用户，上报流量、在线 IP、拦截记录和服务器负载，并执行用户限速、设备数限制、节点限速，以及拦截和直连规则。用户或规则变化后自动生效，用户失效时立即断开其连接。

## 支持的协议

| 协议 | 传输方式 | TLS |
|---|---|---|
| `vmess` | TCP、HTTP、WebSocket、gRPC | 无、TLS |
| `vless` | TCP、HTTP、WebSocket、gRPC、XHTTP | 无、TLS、Reality，支持 Vision 与 Encryption |
| `trojan` | TCP、HTTP、WebSocket、gRPC | TLS、Reality |
| `shadowsocks` | TCP、UDP | - |
| `hysteria`（Hysteria 2） | UDP，支持 Salamander 混淆 | TLS |
| `socks` | TCP、UDP | 无、TLS |

TLS 节点都支持 ECH，SOCKS5 除外。

以下功能 xray-core 没有提供，不支持：AnyTLS、Mieru、HTTP/2 传输、Shadowsocks 的 `simple-obfs` 混淆和 `aes-192-gcm`。

以下功能尚未实现：

- 路由规则中的“代理”和“DNS”，配置中的 `routes_url` 与 `dns_config_url` 不起作用。
- 自动申请证书，需要用 `cert_file` 与 `key_file` 指定证书文件。

## 安装

编译需要 Go 1.27：

```bash
go build -trimpath -ldflags "-s -w" -o goboard-node .
```

把程序放到 `/usr/local/goboard-node/`，`goboard-node@.service` 放到 `/etc/systemd/system/`。

规则中用到 `geosite:` 或 `geoip:` 时，还需要把 [geosite.dat 与 geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases) 放到程序所在的目录，缺少时节点无法启动。

## 配置

每个节点一个配置文件 `/etc/goboard-node/<名称>.conf`，内容为面板节点详情中的“复制配置”，使用 TLS 的节点再加上证书：

```
webapi_url=https://www.example.com/soga/
webapi_key=<对接密钥>
node_id=<节点 ID>
server_type=vless
cert_file=/path/to/fullchain.pem
key_file=/path/to/privkey.pem
```

程序只读取以上几项。启动：

```bash
systemctl enable --now goboard-node@<名称>
journalctl -u goboard-node@<名称> -f
```

证书文件更新后，一小时内自动生效。

## 说明

- 用户不能通过节点访问服务器本机和内网地址。
- 限速对上传和下载合并计算。
- 修改节点的协议配置、限速或规则后，该节点会重新启动，已有的连接断开。只有用户变化时，其他用户不受影响。
- Reality 接受 mihomo、sing-box 等客户端，因此没有启用 xray-core 默认的最低客户端版本限制。

## 许可证

[MIT](LICENSE)
