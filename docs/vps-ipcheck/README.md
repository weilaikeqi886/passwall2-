# ipcheck.xiguanet.net —— 落地 IP 检测服务（可选组件）

「PassWall2 口令器」的绑定成功页会请求本服务，用来显示手机当前**节点出口 IP**与归属信息。

本目录包含服务端源码与公开页面（不含任何服务器地址、账号、密码、TLS 证书或备份数据）。

## 接口

| 接口 | 说明 |
| --- | --- |
| `GET /` | 中文 IP 检测页（出口 IP、国家/地区/城市、ISP/ASN、时区；支持 IPv4/IPv6） |
| `GET /api/ip` | 返回访问者出口 IP 与归属信息 JSON（CORS `*`，`Cache-Control: no-store`） |
| `GET /api/lookup?ip=x.x.x.x` | 按 /24 查询预设标签（如 `原生 IP` / `双ISP` / `家庭宽带IP`），返回 JSON |
| `GET /cn.zone` | 中国国内 IPv4 CIDR 列表（纯文本，一行一个，供路由器 nftables 同步） |
| `GET /api/health` | 健康检查 |

`/api/ip` 返回示例：

```json
{"ok":true,"ip":"203.0.113.10","version":"IPv4","country":"美国","country_code":"US",
 "region":"加州","city":"洛杉矶","isp":"Example ISP","asn":"AS64500",
 "org":"Example Org","timezone":"America/Los_Angeles","cf_colo":"LAX","source":"cloudflare"}
```

## 部署说明（通用）

- 运行环境：Python 3（标准库即可），需要 80/443 端口与 TLS 证书（可用 Cloudflare + 源站证书）；
- 若经 Cloudflare 代理：服务端读取 `CF-Connecting-IP` 头作为访客真实 IP，并保留 `CF-Ray` 对应的机房代码；
- 页面与 API 均无外部 CDN 依赖；`data/records.json` 为可选的网段标签库（热加载）；
- 本目录只提供示例源码，服务器地址、证书、备份、部署凭据请按你的环境自行配置，**不要提交到仓库**。

## 目录

```
server/ipcheck_server.py      # 纯 Python3 标准库服务端
server/www/index.html         # 检测页（中文、移动端友好）
screenshots/                  # 页面截图
```
