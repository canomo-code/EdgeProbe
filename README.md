# EdgeProbe

EdgeProbe 比较本机到 Cloudflare 入口的网络表现，并用 Tunnel 后的自有应用复核候选地址。支持本地图形界面和命令行。

| 命令 | 用途 |
| --- | --- |
| `gui` | 打开图形界面，开始测试时自动获取官方网段 |
| `edge` | 独立测 TCP 建连、HTTP/1.1、HTTP/2 和 HTTP/3，记录实际协议、地址和入口 `colo` |
| `app` | 测自有 HTTPS 文件下载或 WSS 二进制回显，输出吞吐、时延和失败原因 |
| `connector` | 导入 `cloudflared` 诊断和注册记录，查看 VPS 到 Tunnel 边缘的 QUIC 或 HTTP/2 连接 |

## 图形界面

双击 `edgeprobe.exe`，或运行 `edgeprobe gui`，页面会在默认浏览器中打开。

1. 测本机到 Cloudflare 边缘时选择「入口测速」，目标留空即可使用官方端点 `h3.speed.cloudflare.com`。应用复测使用自有 HTTPS 文件地址或 WSS 回显 URL。
2. 选择常规测速、快速筛选、稳定性复测或延迟 + 下载预设，再按需调整候选数量、每 IP 次数、并发数、地址族和机房。
3. 点击「开始测试」。界面会提示缺少的设置，并在官方 IP 列表下载完成后显示 IPv4、IPv6 和合计地址数。
4. 查看进度和排名，点击候选地址可复制。界面支持停止、重新测试和导出 CSV。

每次开测都从 Cloudflare 的 IP API 获取完整 IPv4 与 IPv6 CIDR 列表。地址总数精确计算网段并集。候选数量是本次抽样上限，界面另外显示实际候选数和纳入测速的数量。落在官方网段内的目标 DNS 地址优先加入候选，系统 DNS 对照单独计入样本进度。 [Cloudflare IP 网段](https://www.cloudflare.com/ips/) · [IP API](https://developers.cloudflare.com/api/resources/ips/methods/list/)

选择机房时，程序先探测各候选的 Cloudflare 入口，再按实测机房和协议纳入正式测速。TCP 和 WSS 用同一候选的 HTTP/1.1 追踪结果识别机房。可选常见机房，也能输入逗号分隔的自定义机房代码。候选数量设置决定本轮筛选范围。 [Cloudflare 路由说明](https://developers.cloudflare.com/support/troubleshooting/general-troubleshooting/geographic-traffic-routing/) · [机房代码](https://www.cloudflarestatus.com/locations)

选择「延迟 + 下载」或启用下载测试时，入口探测和下载均通过同一个候选 IP 连接 Cloudflare 官方测速域名。下载请求使用 `https://h3.speed.cloudflare.com/__down?bytes=…`，仅需设置每次下载的数据量。官方端点支持 HTTP/1.1、HTTP/2 和 HTTP/3，HTTP/3 使用 UDP 443。延迟、可用率和吞吐分别统计。自有应用的端到端下载在「应用复测」中运行。 [Cloudflare HTTP/3 Speed Test](https://h3.speed.cloudflare.com/) · [官方测速接口](https://github.com/cloudflare/speedtest#configuration)

每个 IP 的每种所选协议独立采样。过滤失败 IP 会隐藏该协议下零成功的候选，并应用到界面的 CSV 下载，原始样本可在本地结果中查看。

Windows 的图形界面结果默认保存在 `%APPDATA%\EdgeProbe\results`，也可用 `gui --output` 指定目录。服务器仅监听本机回环地址。可在页面上选择「退出程序」结束。现有 `edge`、`app`、`connector` 子命令仍可单独使用。

## 构建

需要 Go 1.26 或更高版本。在 Windows PowerShell 中运行以下命令。

```powershell
go test ./...
go build -trimpath -o bin/edgeprobe.exe ./cmd/edgeprobe
.\bin\edgeprobe.exe --help
```

在 Linux 或 macOS 上，把输出文件名改成 `bin/edgeprobe`。

## 测试入口地址

在 `candidates.local.txt` 中每行填写一个候选 IP。也可填写 `IP:端口`，IPv6 带端口时使用方括号。以下地址和域名仅供示例，请换成你管理的测试服务和明确指定的候选。

```text
192.0.2.10
[2001:db8::10]:443
```

```powershell
.\bin\edgeprobe.exe edge --target https://probe.example.com --candidates .\candidates.local.txt --rounds 5
```

- HTTPS 默认探测 `tcp,h1,h2,h3`，目标站点须启用对应协议。明文 HTTP 默认探测 `tcp,h1`。`--protocols` 可选择子集。
- URL 未填写路径时，`edge` 使用 `/cdn-cgi/trace`。指定候选地址时，HTTP Host 和 TLS SNI 仍使用目标域名。HTTP/3 探测和 TCP 探测各自执行，结果以实际拨号地址和协议为准。
- 系统 DNS 默认加入对照。可以用 `--dns-control=false` 只测候选。默认每次使用冷连接，用 `--reuse` 观察 HTTP 连接复用。
- 用 `--parallel`、`--timeout` 和 `--budget` 控制并发、单次时限和计划应用负载。入口默认四个并发任务，应用复测默认串行，每次八秒、整次运行共 256 MiB 的计划应用负载上限。测试私有 CA 时使用 `--ca-file`。

## 复测应用

HTTPS 下载用支持固定大小、绕过缓存的自有端点。`--bytes` 指定精确响应大小，`--sha256` 可选校验正文。请求携带 `X-EdgeProbe-Request-ID`，可在应用端日志中匹配。WSS 需要能返回相同二进制消息的回显服务。

```powershell
.\bin\edgeprobe.exe app --target https://probe.example.com/benchmark.bin --candidates .\candidates.local.txt --protocols h2,h3 --bytes 1048576
.\bin\edgeprobe.exe app --target wss://probe.example.com/echo --candidates .\candidates.local.txt --messages 5 --message-bytes 4096
```

`app` 的 HTTPS 结果默认按吞吐排序，WSS 默认按回显往返时间排序。可用率优先。`--rank latency` 可切换为延迟排序。

## 导入 Tunnel 诊断

从 VPS 取得 `cloudflared tunnel diag` 的 `prechecks.json`，也可提供 JSON Lines 日志中的注册记录。导入保留已识别的预检结果、注册协议、可用时间和机房。预检握手与实际注册分别标记。 [Cloudflare 诊断说明](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/troubleshoot-tunnels/diag-logs/)

```powershell
.\bin\edgeprobe.exe connector --prechecks .\local\prechecks.json --logs .\local\cloudflared.jsonl
```

## 结果与分享

每次运行在 `results/` 下创建独立目录。`samples.jsonl` 保留每次原始尝试。`summary.csv` 按协议、地址族和连接复用状态汇总。CSV 的 DNS 差值是候选减去同组的 DNS 对照。成功且具有对应时延的样本达到 30 条时输出 p95。用 `--share-summary` 额外生成 `share.csv`，其中包含候选编号和聚合指标。

HTTP 延迟排名使用从发起尝试到首字节的总耗时。TCP 使用建连时长，WSS 使用单次会话内的回显 RTT 中位数。HTTP 吞吐按有效正文和接收时间计算，WSS 吞吐按回显的有效接收字节计算。退出码 2 表示输入错误，1 表示运行错误或没有成功样本，130 表示用户取消。

本地候选、未脱敏结果和 Tunnel 日志请放在忽略目录里。提交 Issue 时可以附上审阅过的 `share.csv`、操作系统、失败阶段和复现步骤。

[设计与验收标准](docs/design.md)
