# EdgeProbe 设计

## 测试路径

EdgeProbe 服务于通过公开域名访问 Cloudflare Tunnel 应用的场景。用户选择的是当前网络出口到该域名的候选入口地址。Cloudflare 使用 Anycast，实际入口机房由每次测量的 `colo` 标识。 [Cloudflare 路由说明](https://developers.cloudflare.com/support/troubleshooting/general-troubleshooting/geographic-traffic-routing/)

```mermaid
flowchart LR
    client["本机"]
    edge["Cloudflare 访客入口"]
    tunnel["Cloudflare Tunnel 边缘"]
    connector["VPS 上的 cloudflared"]
    origin["VPS 应用"]
    client -->|"公开域名 · HTTPS 或 WSS"| edge
    edge --> tunnel
    connector -->|"主动建立 7844 连接"| tunnel
    connector -->|"转发应用请求"| origin
```

| 范围 | 目标与协议 | 验证 |
| --- | --- | --- |
| 入口 | 公开域名及显式候选地址。TCP 443、HTTP/1.1 和 HTTP/2 over TCP 443、HTTP/3 over QUIC/UDP 443 | 建连成功、握手及 HTTP 版本、首字节时延和入口 `colo`。站点须启用所测协议 |
| 应用 | 同一个公开域名下的自有 HTTPS 测速端点或实际 WSS 路径 | 响应内容、下载及消息吞吐、消息往返和断连。用源站日志确认请求走过隧道 |
| 连接器 | VPS 上的官方诊断输出、运行指标和注册状态。QUIC/UDP 7844、HTTP/2/TCP 7844 | 探测与注册分别记录，保留时间、连接协议和可用的机房信息 |

入口的 HTTP/3 由 Cloudflare 终止。Tunnel 的 QUIC 使用独立连接。从 VPS 侧已有的官方预检和运行数据可定位连接器问题。普通公开 Tunnel hostname 的协议覆盖按 Cloudflare 文档确定。明文 HTTP、自定义端口、私网 gRPC 和 Spectrum TCP/UDP 按实际部署需求扩展。 [HTTP/3](https://developers.cloudflare.com/speed/optimization/protocol/http3/) · [公开应用协议](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/protocols/) · [Tunnel 连接预检](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/troubleshoot-tunnels/connectivity-prechecks/)

## 复用与改进

| 来源 | 复用方式 | EdgeProbe 的设计 |
| --- | --- | --- |
| CloudflareSpeedTest、CFST-GUI | 外部对照。参考候选输入、多阶段测试和 CSV 工作流 | 每种协议独立完成首轮，TCP 超时的候选仍进入 H3 探测 |
| bgscan、cf-scanner | 参考固定目标地址、保留 Host 和 SNI、H3 探针的设计 | 从实际响应和连接取得协议证据。冷连接与复用连接分别统计。启用域名证书校验，严格模式禁用协议回退并记录重定向响应 |
| curl、h2load | 外部验收。用固定地址和显式协议核对小请求，按需复核少量候选的持续传输 | 内置 Go 探针统一记录失败阶段和采样配置。同一批样本保留默认 DNS 对照 |
| cloudflared | 使用原生诊断与指标，保持其自动发现、连接和回退机制 | 连接器数据用于定位瓶颈，入口评分基于本机访问 |

项目内部使用 Go 标准库的 `net/http` 和 `httptrace` 实现 H1、H2。H3 使用 `quic-go/http3` 并自定义 UDP Dial。WSS 使用能注入 HTTP 客户端的 WebSocket 库。以依赖锁定、测试夹具和 curl 对照验证各探针。 [CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest) · [CFST-GUI](https://github.com/axuitomo/CFST-GUI) · [bgscan](https://github.com/MohsenBg/bgscan) · [cf-scanner](https://github.com/radioactiveAHM/cf-scanner) · [quic-go](https://quic-go.net/docs/http3/client/) · [coder/websocket](https://github.com/coder/websocket)

## 探测流程

1. **建立对照。** 每次运行记录业务域名、网络出口标签和本轮系统 DNS 的返回地址。把系统 DNS 访问与显式绑定 IP 的访问都纳入采样，记录各自实际拨号地址。候选输入为显式 IP 列表，使用 `netip.AddrPort` 统一 IPv4/IPv6 和端口。只在明确指定的域名、地址和端口建立连接。
2. **并列采样。** 为每个候选直接调度各协议，共享整体并发和字节预算，分别设置超时。测试客户端禁用会话恢复和 0-RTT。冷连接样本每次新建连接。复用样本可以共享同一候选和协议的连接，实际重拨归类为冷连接。不同候选之间各自使用连接池，调度器按轮交错协议和候选，并为各协议预留采样机会。
3. **校验实际连接。** 显式 IP 模式仅覆盖底层 dial 地址。URL、SNI、HTTP Host 或 `:authority` 跟随域名，证书按域名校验。严格协议模式校验实际 HTTP 版本和拨号地址，停在重定向响应并记录状态。连接、证书或协议协商失败均保留错误类型。H3 的成功条件是完成 QUIC 握手并返回预期的 H3 响应。
4. **复测应用。** 入口小请求可读取同一域名的 `/cdn-cgi/trace`。HTTP 下载使用固定大小、相同缓存策略的自有资源。应用测试端点应绕过缓存，记录与源站日志一致的请求标识。WSS 用约定的应用消息验证回包，分别测建立耗时、消息往返和持续传输。 [trace 端点](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/) · [缓存响应](https://developers.cloudflare.com/cache/concepts/cache-responses/)
5. **控制下载规模。** 首轮报告各协议可用性和延迟。应用层下载只对选定协议的少量候选及 DNS 对照进行，固定文件大小、连接数、时限和轮次。停止时取消待执行任务和在途请求。

## 实现职责

- CLI 负责读取目标、候选和预算，校验输入，并输出结果路径。入口、应用和连接器诊断各有明确入口。
- 采样调度器处理轮次、对照组、并发和取消。各协议探针只返回一次请求的证据和时间。
- 汇总器从原始样本计算可用率、时延分位数和吞吐。对相同样本重算应得到相同排名。
- 连接器诊断从本地导出文件读取已存在的运行信息。它与本机探针以时间标签关联。

## 结果与排序

- 原始记录使用带版本号的 JSONL，每次尝试写一条。字段包括场景、轮次、目标和实际 IP/端口、网络出口标签、预期和实际协议、连接是否复用、`colo`、HTTP 状态、各阶段耗时、有效字节数及错误阶段。无法测得的数值用空值。
- TCP 建连、TLS/QUIC 握手、TTFB 和应用有效吞吐分别记录。TTFB 从开始发送应用请求计至首个响应字节，另记录从发起连接到首字节的总耗时。无首字节时间戳时保留空值，并单列收到完整响应头的耗时。QUIC 握手计时在握手完成时结束。复用样本的建连和握手字段为空。
- 错误分为 DNS、连接、TLS/QUIC 握手、实际协议不符、HTTP 状态、内容校验和读取失败。超时作为各阶段的原因，手动取消单独计数。可用率按已完成尝试计算，失败计入分母。连接失败率和传输层丢包使用各自数据。
- 分协议、地址族、场景、冷连接或复用汇总。入口榜单先按可用率从高到低，再按冷连接首字节总耗时的中位数从低到高。TCP 单独使用建连耗时。应用榜单按实际业务协议生成，延迟模式用应用往返或首字节耗时，吞吐模式用有效吞吐中位数，可用率始终优先。显示样本数和中位数，有至少 30 条成功样本时再给 p95。保留与本轮默认 DNS 对照的差异。

## 公开数据边界

本地配置、IP 列表、结果、抓包和诊断文件默认落在忽略目录或使用 `.local` 命名。公开示例使用 `example.com`、`192.0.2.0/24` 和 `2001:db8::/32` 等保留地址。分享摘要由使用者主动导出，只包含聚合指标及本次报告内的候选编号。域名、绝对路径、原始 IP、Ray ID、连接标识和认证头留在本地。VPS 侧诊断先使用人工导出的必要字段。

## 实施与验收

| 阶段 | 交付 | 验收条件 |
| --- | --- | --- |
| 1 | Go CLI、IPv4/IPv6 候选输入、TCP/H1/H2/H3 探针、JSONL | 在受控测试端点验证握手、证书、地址选择、实际协议和超时。TCP 不通而 H3 可达时保留两个结果。H3 不通而 H2 可达时，H3 记录失败。与 curl 对照同一条路径 |
| 2 | HTTPS 应用下载、WSS 测量、分组 CSV | 同一资源的字节数和吞吐可核对，能匹配源站日志。冷连接和复用样本的公式与输出字段一致，导出摘要中只有允许公开的字段 |
| 3 | 可选的 `cloudflared` 诊断导入 | 预检、运行连接与入口结果可以按时间核对，连接器回退到 HTTP/2 时保留实际协议。导入只使用诊断数据 |

HTTP 基准工具使用支持目标协议的 curl 构建。使用 `--resolve` 绑定地址，H3 用 `--http3-only`，每次核对实际地址和响应协议。 [curl 手册](https://curl.se/docs/manpage.html) · [Cloudflare Tunnel 可观测性](https://developers.cloudflare.com/tunnel/observability/)
