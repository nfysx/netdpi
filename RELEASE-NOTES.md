# NetDPI 1.1 发布说明

## 1.1 版变化（相对 1.0）

- **pcap 文件改为浏览器上传**：顶栏选 `.pcap` / `.pcapng` 即上传（带进度），服务端流式落盘到 `data/uploads/`，
  不再需要手填服务器路径；新增「用样例」按钮可直接回放内置样本。
- 新增 `POST /api/upload`：扩展名 + 文件头魔数双重校验（伪装扩展名直接拒），上限 256 MB，只保留最近 20 个上传文件。
- 帮助页、README、架构文档接口表同步；新增 `docs/CHANGE-REQUEST-1.0.md`（变更请求记录）。
- 解析、DPI、告警、预分析、攻击侧与自检逻辑未改动。

## 附件

| 附件 | 面向 | 内容 | 大小 |
| --- | --- | --- | --- |
| `NetDPI-1.1-windows-x64.zip` | Windows 用户 | 已编译的 `windows/out`（71 个 class）、批处理脚本、前端、规则、样例抓包、三份文档 | 1.23 MB |
| `NetDPI-1.1-linux-x64.tar.gz` | Linux / macOS 用户 | 已编译的 `linux/out`、shell 脚本、同一套前端与文档 | 1.19 MB |
| `NetDPI-1.1-source.zip` | 想改代码 / 重新生成文档的人 | 完整源码（含 `docsrc` 文档生成脚本、`pom.xml`、`release.ps1`） | 1.21 MB |

另附 `SHA256SUMS.txt`，下载后可校验：

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
# Windows PowerShell
Get-FileHash .\NetDPI-1.1-windows-x64.zip -Algorithm SHA256
```

## 开箱即用（无需编译）

前置只需要 **JDK 17 或更高**（不含任何其它依赖）。

**Windows**

```bat
:: 解压后进入 NetDPI-1.1 目录
windows\run.bat            :: 打开界面（默认待机，点「开始抓包」）
windows\run-live.bat 15 "tcp port 443"   :: 以管理员身份实时抓包
windows\run-file.bat samples\demo.pcap   :: 回放样例抓包
windows\test.bat                          :: 四套自检
```

**Linux / macOS**

```bash
# 压缩包内 .sh 不带可执行位（Windows 上打的包），先加一次权限
chmod +x linux/*.sh
linux/run.sh
sudo linux/run-live.sh eth0
linux/run-file.sh samples/demo.pcap
linux/test.sh
```

浏览器访问 `http://127.0.0.1:8770/`（端口被占用会自动顺延）。

界面里把数据源切到「pcap 文件回放」，选择本地 `.pcap` / `.pcapng` 即可上传并回放，全程不用敲路径。

## 功能概览

- **采集**：dumpcap / tcpdump 子进程实时抓包，或上传/回放 pcap、pcapng；不合成任何模拟流量。
- **包检测**：Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP / ARP / SLL。
- **深度包检测**：TCP 重组 + HTTP（keep-alive、chunked）/ TLS（SNI、ALPN、JA3、JA4、ECH）/ DNS（压缩指针）解析，明文凭据识别。
- **加密流量判定**：ECH/ESNI、TLS-in-TLS 封装、握手分片、高熵载荷、DoH、JA4 指纹库归类、环境基线（时间衰减 + 持久化）。
- **告警与预分析**：16 条规则 + 3 条基线规则；每条告警可展开结论、置信度（多因子）、判定依据、相关报文与时间线、IOC、ATT&CK 映射、建议核查，并可复制为 Markdown。
- **前端**：7 个页面的纯静态 SPA（无 CDN，可离线），WebSocket 实时推送。
- **攻击侧**：4 个模块（报文重放 / ARP 中间人 / DNS 伪造 / Wi-Fi 握手采集），需 `--offense` 启用，只执行外部工具并写审计日志。
- **自检**：SelfTest、EdgeCaseProbe（42 条）、FuzzCheck（12 万帧）、Bench（性能基准）。

## 已知限制

- 实时抓包需要管理员 / root 权限，且需 Npcap（Windows）或 tcpdump（Linux）。
- 只做被动分析，不解密 TLS，不做中间人注入（攻击侧模块需显式 `--offense`）。
- 解析为单线程，基线开启时约为无基线吞吐的 80%。
- Linux 脚本未在本机实测（开发机为 Windows），仅做了语法与换行核对。
- 上传单文件上限 256 MB，超出请改用 `--file` 命令行回放。

## 许可证

MIT，见 `LICENSE`。样例抓包与测试流量均为脚本合成，不含真实用户数据。
