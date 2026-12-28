# GoBoardNode

对接多种面板的开源节点程序，代理部分使用 [xray-core](https://github.com/XTLS/Xray-core)。

从面板拉取节点配置和用户，上报流量和在线 IP，并执行用户限速、设备数限制，以及拦截、直连和代理规则。用户或规则变化后自动生效，用户失效时立即断开其连接。

## 支持的面板

| 面板 | `type` | 说明 |
|---|---|---|
| [GoBoard](https://github.com/vaxilu/GoBoard) | `goboard` | 另外支持代理规则、节点限速、拦截记录、服务器负载 |
| [Xboard](https://github.com/cedar2025/Xboard) | `xboard` | 另外支持服务器负载 |
| [v2board](https://github.com/wyx2685/v2board) | `v2board` | wyx2685 的修改版，只支持其中 `v2node` 类型的节点 |

## 支持的协议

面板提供的选项可能少于下表。

| 协议 | 传输方式 | TLS |
|---|---|---|
| `vmess` | 见下方 | 无、TLS |
| `vless` | 见下方 | 无、TLS、Reality，支持 Vision 与 Encryption |
| `trojan` | 见下方 | TLS、Reality |
| `shadowsocks` | TCP、UDP | - |
| `hysteria`（Hysteria 2） | UDP，支持 Salamander 混淆 | TLS |
| `socks` | TCP、UDP | 无、TLS |
| `http` | TCP | 无、TLS |

- `vmess`、`vless` 和 `trojan` 的传输方式：TCP、HTTP 伪装、WebSocket、HTTPUpgrade、gRPC、XHTTP、mKCP。
- Shadowsocks 的加密方式：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`。
- TLS 支持 ECH，密钥在面板中设置。

以下功能 xray-core 没有提供，不支持：AnyTLS、TUIC、Mieru、Naive、Hysteria 1、HTTP/2 传输、sing-mux 多路复用，Shadowsocks 的插件与混淆、`aes-192-gcm` 和 `2022-blake3-chacha20-poly1305`。

以下功能尚未实现：

- 路由规则中的指定 DNS，Xboard 与 v2board 的代理和指定出站，以及 Xboard 的自定义出站与路由。
- 自动申请证书和自签证书。
- 跨节点的设备数限制，设备数在每个节点上单独计算。

不支持的规则会被忽略，节点启动时在日志中列出。

### 代理规则

GoBoard 的代理规则把匹配的访问转发到指定的出站。GoBoard 的版本过低时代理规则不生效，日志中会提示更新。

- 出站支持 SOCKS5、HTTP、Shadowsocks、Trojan、VMess、VLESS 和 Hysteria 2。xray-core 不支持 AnyTLS 和跳过证书验证，使用这类出站的规则会被忽略。
- 经 HTTP 出站不能转发 UDP。
- 代理规则不能用于访问服务器本机和内网地址。

## 安装

需要使用 systemd 的 Linux，amd64 或 arm64。以 root 用户运行，安装后自动对接并启动：

```bash
bash <(curl -fLs https://raw.githubusercontent.com/vaxilu/GoBoardNode/main/install.sh) \
  type=xboard \
  webapi_url=https://xboard.example.com/ \
  webapi_key='<对接密钥>' \
  nodes='vless:1,2,3;trojan:2,3,4' \
  cert_file=/path/to/fullchain.pem \
  key_file=/path/to/privkey.pem
```

参数与[配置](#配置)中的同名配置项相同，没有使用 TLS 的节点时不需要 `cert_file` 和 `key_file`。

- 再次运行时，`webapi_url` 与已有的面板相同则替换该面板的全部配置，不同则增加一个面板。修改前的配置保存为 `config.toml.bak`。
- 不带参数运行时，保留配置文件，只更新程序和规则文件。
- 每次运行都会更新到最新版本，并重新启动全部节点。

程序和规则文件 [geosite.dat 与 geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 安装在 `/usr/local/goboard-node/`。

### 从源码编译

需要 Go 1.27：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o goboard-node .
```

把程序放到 `/usr/local/goboard-node/`，`goboard-node.service` 放到 `/etc/systemd/system/`。规则中用到 `geosite:` 或 `geoip:` 时，还需要把上述规则文件放到程序所在的目录，缺少时用到它们的节点无法启动。填写配置文件后用 `systemctl enable --now goboard-node` 启动。

## 配置

配置文件为 `/etc/goboard-node/config.toml`，可以用 `-config` 指定其他路径。一个进程运行其中的全部节点，这些节点可以属于不同的面板：

```toml
[[panels]]
type = "xboard"
webapi_url = "https://xboard.example.com/"
webapi_key = "<对接密钥>"
nodes = "vless:1,2,3;trojan:2,3,4"
cert_file = "/path/to/fullchain.pem"
key_file = "/path/to/privkey.pem"

[[panels]]
type = "goboard"
webapi_url = "https://goboard.example.com/node/"
webapi_key = "<对接密钥>"
nodes = "shadowsocks:1"
```

| 配置 | 内容 |
|---|---|
| `type` | 面板类型：`goboard`、`xboard`、`v2board` |
| `webapi_url` | GoBoard 为节点详情的“复制配置”中的地址，Xboard 与 v2board 为面板的网址 |
| `webapi_key` | 面板的对接密钥，Xboard 与 v2board 中为通讯密钥 |
| `nodes` | 要运行的节点，格式为 `协议:节点 ID,节点 ID`，多种协议用 `;` 分隔。协议见上表，要与面板中该节点的协议一致；v2board 的 `v2node` 节点同样填写具体的协议 |
| `cert_file`、`key_file` | 证书与私钥文件，用于该面板的全部节点，没有使用 TLS 的节点时不需要 |
| `proxy_protocol` | 设为 `true` 时，该面板的全部节点从 PROXY protocol 头中读取用户的 IP，默认为 `false`，见[用户的真实 IP](#用户的真实-ip) |
| `force_proxy_protocol` | 设为 `true` 时，拒绝没有 PROXY protocol 头的 TCP 连接，用户只能通过中转连接，默认为 `false`。需要同时设置 `proxy_protocol = true` |

- 同一台服务器上的节点要在面板中设置不同的监听端口。
- Xboard 与 v2board 节点中直接填写了证书内容时，可以不设置证书文件；两者都有时使用证书文件。

修改配置文件后，用 `systemctl restart goboard-node` 生效，全部节点会重新启动。`goboard-node -check` 可以检查配置文件并列出其中的节点。

### 用户的真实 IP

节点在 CDN、反向代理或中转后面时，按以下方式得到用户的 IP，用于设备数限制和在线 IP：

- **CDN、反向代理**：WebSocket、gRPC 和 XHTTP 自动读取请求头 `X-Real-IP` 与 `X-Forwarded-For`，优先使用 `X-Real-IP`；HTTPUpgrade 只读取 `X-Forwarded-For`。使用 Reality 的节点不读取。v2board 节点中设置了信任的请求头时，以该设置为准。
- **TCP 中转**：在中转程序中开启 PROXY protocol（v1 或 v2），并设置 `proxy_protocol = true`。用户仍然可以直接连接，不允许直接连接时再设置 `force_proxy_protocol = true`，面板的节点中开启的 PROXY protocol 也按该项处理。UDP 不支持，包括 Hysteria 2 和 mKCP。

用户可以直接连接节点时，能够伪造这些请求头和 PROXY protocol 头，绕过设备数限制，`force_proxy_protocol` 也不能防止。需要严格限制时，在防火墙中只允许 CDN、反向代理或中转访问节点的端口。

查看日志：

```bash
journalctl -u goboard-node -f
```

证书文件更新后，一小时内自动生效。

## 说明

- 用户不能通过节点访问服务器本机和内网地址。
- 限速对上传和下载合并计算。
- 修改节点的协议配置、限速或规则后，该节点会重新启动，已有的连接断开。只有用户变化时，其他用户不受影响。
- Reality 接受 mihomo、sing-box 等客户端，因此没有启用 xray-core 默认的最低客户端版本限制。

## 许可证

[MIT](LICENSE)
