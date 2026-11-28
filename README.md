# EdgeProbe

EdgeProbe 面向 Cloudflare Tunnel 公开应用，比较不同入口地址在本机网络上的可达性、响应延迟和持续吞吐。当前仓库包含首版设计和验收标准。

| 测试范围 | 首版设计 |
| --- | --- |
| 本机 → Cloudflare 入口 | 对候选 IPv4/IPv6 分别测 TCP 建连、HTTPS 的 HTTP/1.1、HTTP/2 和 HTTP/3 |
| 本机 → Tunnel 后的应用 | 用同一域名验证 HTTPS 响应和下载。实际业务使用 WSS 时，测消息往返、吞吐和断连 |
| VPS → Tunnel 边缘 | 读取 `cloudflared` 的 QUIC/UDP 7844 与 HTTP/2/TCP 7844 诊断和运行数据 |

[查看协议范围、采样规则与验收标准](docs/design.md)

提交 Issue 时，请提供程序版本、操作系统、协议、失败阶段和可复现步骤。域名和 IP 请使用示例值，凭据、原始测速结果和隧道日志请保存在本地。
