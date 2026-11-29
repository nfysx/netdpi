# NetDPI · Java 流量检测与深度包检测实验系统

一个**纯 Java、零第三方依赖**的网络流量检测程序：实时捕获网卡流量（或回放 pcap 文件），
逐层解析协议完成**包检测（Packet Inspection）**，再对 TCP 流做重组、对应用层载荷做
**深度包检测（DPI）**，最后用内置的 **Web 前端**（类网页样式）把结果实时可视化，并按规则产生安全告警。

```
采集(网卡/pcap 文件)  →  链路/网络/传输层解析  →  TCP 重组  →  应用层 DPI  →  统计/流表/告警  →  Web 实时推送
```

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **不想编译？** 直接下载 Releases 里的 `NetDPI-1.0-windows-x64.zip` 或 `NetDPI-1.0-linux-x64.tar.gz`，
> 解压后只需 JDK 17+，双击脚本即可运行（见 [下载发布包](#下载发布包releases)）。

---

## 1. 五分钟跑起来

前置：**JDK 17 或更高**（开发环境为 JDK 21），无需 Maven、无需任何 jar 包。

源码与前端只有一份（src/、web/），两个平台各有一套启动脚本与独立编译产物：

| 平台 | 编译 | 启动 | 实时抓包 | 测试 |
| --- | --- | --- | --- | --- |
| Windows | windows\build.bat | windows\run.bat | windows\run-live.bat 15 "tcp port 443" | windows\test.bat |
| Linux / macOS | linux/build.sh | linux/run.sh | sudo linux/run-live.sh eth0 | linux/test.sh |

Windows 双击 windows\run.bat 即可；Linux 首次需要 chmod +x linux/*.sh。
两个平台都默认只监听 127.0.0.1:8770，需要局域网访问加 --host 0.0.0.0。

浏览器会自动打开 `http://127.0.0.1:8770/`。程序**不再合成任何模拟流量**：默认处于待机状态，选择网卡后点「开始抓包」即可；也可以切到「pcap 文件」回放现成的抓包。
如果 8770 被占用，程序会自动顺延到 8771、8772……

### 下载发布包（Releases）

| 附件 | 适用 | 说明 |
| --- | --- | --- |
| `NetDPI-1.0-windows-x64.zip` | Windows | 已编译 class + 批处理脚本，解压即用 |
| `NetDPI-1.0-linux-x64.tar.gz` | Linux / macOS | 已编译 class + shell 脚本，解压后 `chmod +x linux/*.sh` |
| `NetDPI-1.0-source.zip` | 改造 / 二次开发 | 完整源码 + 文档生成脚本 + 打包脚本 |
| `SHA256SUMS.txt` | 校验 | `sha256sum -c SHA256SUMS.txt` |

自己打包（改完代码后重新发布）：

```bash
# Windows
release.bat                 # 等价于 powershell -File release.ps1
# 产物在 dist\ 下：三个压缩包 + SHA256SUMS.txt
```

### 从 GitHub 克隆后第一步

```bash
git clone <你的仓库地址> netdpi && cd netdpi
# Windows
windows\build.bat && windows\run.bat
# Linux / macOS
chmod +x linux/*.sh && linux/build.sh && linux/run.sh
```

仓库里**不含**编译产物（`out/`）与运行时数据（`data/`），首次必须先跑一次 build。
`samples/demo.pcap` 已随仓库提供，打开界面切到「pcap 文件」就能立刻回放。

### 两种数据源

| 模式 | 说明 | 前提 |
| --- | --- | --- |
| 实时网卡 | 通过 `dumpcap`（Windows/Npcap）或 `tcpdump`（Linux）把原始帧以 pcap 流写到标准输出，Java 端自己解析 | 抓包工具 + 权限 |
| pcap 文件 | 在界面直接**上传** `.pcap` / `.pcapng`（浏览器选文件 → `POST /api/upload` 落盘到 `data/uploads/`），服务端回放并完成全量 DPI 分析；也可点“用样例”回放内置样本 | 无 |

**实时抓包怎么做**

- Windows：安装 [Npcap](https://npcap.com/)（或 Wireshark，自带 dumpcap），**以管理员身份**运行 `run-live.bat`；
  接口序号参照窗口里打印的 `dumpcap -D` 列表（例如 `以太网` 是 15、`Adapter for loopback traffic capture` 是 13）。
- Linux：`sudo apt install tcpdump`，然后 `sudo linux/run-live.sh eth0`（或 `sudo linux/run.sh --mode live --iface eth0`）。
- BPF 过滤留空 = 全量；也可以填 `tcp port 443`、`udp port 53`、`host 192.168.1.5`。
- 暂时不想折腾抓包权限：用 `windows\run-file.bat`（Linux 用 `linux/run-file.sh`）以"pcap 文件"模式回放
  `samples/demo.pcap`；该文件由 `--sample` 按脚本生成，可用 Wireshark 打开对照。

### 命令行参数

```bat
java -cp windows\out com.netdpi.Main            :: 打开界面，不自动抓包（Linux 换成 linux/out）
java -cp windows\out com.netdpi.Main --mode live --iface 15 --filter "tcp port 443"
java -cp windows\out com.netdpi.Main --mode file --file samples/demo.pcap --no-browser
java -cp windows\out com.netdpi.Main --port 9000 --host 0.0.0.0    :: 只开界面并允许局域网访问
java -cp windows\out com.netdpi.Main --sample          :: 生成测试用 samples/demo.pcap 后退出
java -cp windows\out com.netdpi.Main --offense         :: 启用攻击侧（plan + start/stop）
java -cp windows\out com.netdpi.tools.SelfTest         :: 自检（不依赖网卡），验证 DPI 是否全部命中
```

---

## 2. 界面（七个页面）

| 页面 | 内容 |
| --- | --- |
| **总览仪表盘** | 总流量 / 报文数 / 实时 pps / 会话数 / 告警数，近 60 秒吞吐曲线（包速率 + 字节速率），应用层协议分布，Top Talker，最近告警 |
| **数据包检测** | 报文列表（序号、时间、源/目的、协议、应用、长度、DPI 摘要），支持按 IP/端口/域名/关键字搜索与协议过滤；**点击任意一行**弹出报文详情：链路层/网络层/传输层全部字段 + DPI 结论 + 结构化字段 + 十六进制载荷（Hex Dump） |
| **会话流表** | 按五元组聚合的双向会话：协议、应用、通信双方、域名/SNI、报文数、字节数、TCP 状态、最后活动时间 |
| **深度包检测** | HTTP 访问域名、TLS SNI、DNS 查询记录、JA3 指纹、**明文凭据嗅探结果** |
| **模糊查询** | 输入类 Wireshark 的表达式（子串/正则/十六进制掩码/CIDR/相似度），对缓冲区历史报文做检索，结果带得分与匹配原因，可点开看报文详情 |
| **安全告警** | 按级别筛选的告警列表；每条告警可**展开分析**：结论、置信度、判定依据、相关报文与时间线、IOC、ATT&CK 映射、建议核查、误报可能，并可复制成 Markdown |
| **使用说明** | 程序能力、三种模式、DPI 判定依据、项目结构（答辩时可直接投屏） |

前端是**原生 HTML + CSS + JavaScript**（无框架、无 CDN），深色仪表盘风格，通过 WebSocket 实时接收数据；
后端只用 JDK 自带的 `ServerSocket` 手写 HTTP/1.1 与 RFC6455 WebSocket，不依赖 Spring/Tomcat。

---

## 3. 目录结构

```
netdpi/
├─ src/main/java/com/netdpi/
│  ├─ Main.java                 入口：参数解析、启动 Web 服务、自动开浏览器
│  ├─ pcap/PcapReader.java      纯 Java 解析 pcap（微秒/纳秒）+ pcapng（IDB/EPB/SPB、if_tsresol）
│  ├─ capture/                  【采集层】
│  │   ├─ CaptureSource.java    数据源接口
│  │   ├─ ProcessCaptureSource.java  dumpcap / tcpdump 子进程，pcap 流走 stdout
│  │   ├─ PcapFileSource.java   文件回放
│  │   ├─ Interfaces.java       网卡枚举（dumpcap -D）
│  │   └─ PcapFixtures.java     报文构造器（Ethernet/IP/TCP/DNS/HTTP/TLS）
│  ├─ fixtures/TrafficFixture.java  测试流量生成器（仅自检与 --sample 使用，不参与运行时）
│  ├─ decode/                   【包检测】
│  │   ├─ Decoder.java          Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP/ARP/SLL/Raw
│  │   └─ PacketRecord.java     一条报文的解析结果（含 DPI 字段与熵缓存）
│  ├─ dpi/                      【深度包检测】
│  │   ├─ Reassembler.java      单向 TCP 流重组（乱序、重传、SYN 占序号）
│  │   ├─ Http.java             有状态 HTTP（keep-alive 上的多条消息、chunked 停止）
│  │   ├─ Tls.java              记录层/握手层：SNI、ALPN、版本、套件、JA3/JA4、ECH
│  │   ├─ Dns.java              DNS 名称（压缩指针）、类型、应答
│  │   ├─ Classifier.java       端口先验 + 载荷签名的协议识别
│  │   └─ Inspector.java        每条流的 DPI 状态机与加密流量评分
│  ├─ analysis/                 【分析层】
│  │   ├─ Analyzer.java         告警/报文的初步预分析（结论、置信度、依据、ATT&CK、建议）
│  │   ├─ Baseline.java         环境基线（时间衰减 + TSV 持久化）
│  │   └─ Ja4Db.java            JA4 结构解读与已知指纹比对
│  ├─ offense/                  【攻击侧】OffenseModule / ProcessModule + 4 个模块 + 审计
│  ├─ core/
│  │   ├─ Engine.java           采集线程 + 环形缓冲 + 流水线编排
│  │   ├─ Flows.java            会话表
│  │   ├─ Stats.java            统计、Top Talker、域名库、速率曲线
│  │   └─ Alerts.java           规则引擎（明文凭据/DNS 隧道/端口扫描/SYN Flood/ARP 欺骗…）
│  ├─ query/Fuzzy.java          模糊查询（子串、相似、正则、hex、CIDR、通配、熵/长度）
│  ├─ web/WebServer.java        手写 HTTP 服务 + WebSocket 推送 + REST 接口
│  ├─ tools/                    SelfTest / EdgeCaseProbe / FuzzCheck / Bench 四个检查与基准工具
│  └─ util/                     Json / Bytes / Console
├─ web/                         前端：index.html / style.css / app.js（无 CDN、可离线）
├─ rules/ja4-known.txt          已知 JA4 指纹表（可自行补充完整哈希）
├─ samples/demo.pcap            随仓库提供的样例抓包（也可用 --sample 重新生成）
├─ docs/                        三份文档（需求分析 / 架构设计 / 测试报告，.docx）+ assets/ 架构图
├─ docsrc/                      文档生成脚本（python-docx + Pillow）
├─ tools/stub-tool.bat          攻击侧自检用的测试桩（不产生任何流量）
├─ windows/                     build / run / run-live / run-file / test 脚本
├─ linux/                       build / run / run-live / run-file / test 脚本
├─ data/                        运行时生成：baseline.tsv、offense-audit.log、uploads/（上传的 pcap，不入库）
├─ pom.xml                      可选用 Maven 打包（零依赖）
├─ LICENSE                      MIT 许可证
├─ RELEASE-NOTES.md             发布说明（各附件的区别、开箱即用步骤）
├─ release.bat / release.ps1    一键打包 Releases 附件（编译 + 三个压缩包 + SHA256）
├─ dist/                        打包产物（不入库）
├─ .gitattributes               换行约定（.bat 保持 CRLF，其余 LF）
└─ README.md
```

## 4. 实现要点（答辩可讲的技术细节）

### 4.1 包检测：逐层解析

| 层 | 解析内容 |
| --- | --- |
| 链路层 | Ethernet II、802.1Q VLAN / QinQ、`LINKTYPE_NULL`（回环）、Linux SLL / SLL2、Raw IP |
| 网络层 | IPv4（IHL、总长、ID、DF/MF、片偏移、TTL、上层协议）、IPv6（扩展头链：Hop-by-Hop / Routing / DestOpts / AH）、ARP |
| 传输层 | TCP（端口、seq/ack、数据偏移、8 个标志位、窗口）、UDP（长度）、ICMP/ICMPv6（类型/代码/描述） |

IPv4 分片、TCP 选项、载荷截断（snaplen）等边界情况都做了处理，不会因为畸形包让采集线程崩掉。

### 4.2 深度包检测：从载荷里"看出"应用

- **TCP 流重组**：按四元组维护双向 `nextSeq`，处理乱序（`TreeMap` 缓冲）、重传承（丢弃已交付部分）和
  **SYN 占用 1 个序号**（否则首个数据段会永远"少 1 字节"卡住——这是实测踩到的坑）。
- **HTTP**：有状态解析器，累积到 `CRLF CRLF` 后解析起始行与头部；按 `Content-Length` 消费报文体，
  消费完就回到"等下一条消息"状态，因此**同一 keep-alive 连接上的多个请求/响应都能逐条识别**。
  提取 `Host`、`User-Agent`、`Content-Type`、`Content-Length`；对 `Authorization: Basic` 做 Base64 解码，
  对 URI 里的 `password=` / `token=` / `api_key=` 做提取。
- **TLS**：解析记录层 0x16 握手，进入 ClientHello 遍历扩展：
  `server_name`(SNI)、`ALPN`、`supported_versions`、`supported_groups`、`ec_point_formats`；
  再按 JA3 规则拼出 `版本,套件,扩展,曲线,点格式` 并取 MD5 作为客户端指纹。
  ServerHello 解析协商版本与选中套件。**加密流量也能知道"访问了哪个域名、用什么客户端"**，这是 DPI 的典型价值。
- **DNS**：解析头部计数、名称（含压缩指针 `0xC0`）、查询类型与 A/AAAA/CNAME/TXT 应答；
  域名超长或单标签过长 → 标记为**疑似 DNS 隧道**。
- **协议识别**：端口先验 + 载荷签名双判（`0x16 0x03` → TLS、`GET ` → HTTP、`SSH-` → SSH、`0xFF 0xFB` → Telnet…），
  并且**无载荷的裸 SYN 不做端口猜测**，避免把端口扫描误判成一堆应用协议。

### 4.3 告警规则（简易 IDS）

| 规则 | 级别 | 触发条件 |
| --- | --- | --- |
| `CLEARTEXT_CRED` | 高 | HTTP Basic / URL 口令 / FTP `PASS` 被明文捕获 |
| `DNS_TUNNEL` | 高 | DNS 域名或标签异常超长（隧道/外带特征） |
| `PORT_SCAN` | 高 | 同一源 10 秒内探测 ≥8 个不同目的端口 |
| `SYN_FLOOD` | 高 | 同一源 5 秒内 ≥100 个 SYN |
| `CLEARTEXT_PROTO` | 中 | Telnet 等明文交互协议出现载荷 |
| `SCANNER_UA` | 中 | User-Agent 命中 sqlmap / nikto / nmap / zgrab 等指纹 |
| `ARP_SPOOF` | 中 | 同一 IP 的 MAC 在短时间内变化 |
| `ICMP_FLOOD` | 中 | 5 秒内 ≥40 个 ICMP |
| `LARGE_UPLOAD` | 中 | 单条流上行 > 5 MB（数据外传） |
| `TLS_OLD_VERSION` | 低 | 客户端仍在使用 TLS1.0/1.1 |

同一规则对同一源做了时间窗限流，避免刷屏。

### 4.4 为什么不用 jNetPcap / Pcap4J？

那些库要 JNI/JNA、要匹配本地 libpcap 版本、换台机器就容易挂。
本项目的做法是：把 `dumpcap`/`tcpdump` 当**子进程**，让它把 pcap 流写到标准输出（`-w -`），
Java 端用自己写的 `PcapReader` 解析。于是：零本地依赖、Windows/Linux/macOS 通用，
而且**离线回放与实时抓包共用同一套解析代码**。

---

## 5. 文档

| 文档 | 内容 | 位置 |
| --- | --- | --- |
| 需求分析与市场调研 | 背景、15 条功能需求 + 8 条非功能需求、用例、竞品对比（Wireshark/tcpdump/Suricata/Zeek/ntopng 等） | `docs/NetDPI-1.0-requirements.docx` |
| 架构设计说明书 | 分层架构、模块与数据模型、线程/内存模型、关键流程、接口、双平台部署、设计权衡（含 4 张图） | `docs/NetDPI-1.0-architecture.docx` |
| 测试报告 | 测试策略、42 条边界用例、12 万帧模糊测试、集成与性能数据、23 条缺陷记录与回归结论 | `docs/NetDPI-1.0-test-report.docx` |

文档由 `docsrc/` 下的脚本生成（python-docx + Pillow 画图，页码由"生成→导出 PDF→定位标题→回填"两遍完成）：

```bash
python docsrc/make_diagrams.py      # 重新生成架构图
python docsrc/make_doc.py 1         # 1/2/3 分别对应三份文档（先不带页码）
```

---
## 6. 客户端指纹库与环境基线

| 能力 | 做法 | 判据 |
| --- | --- | --- |
| JA4 客户端归类 | 解析 JA4_a 结构（协议/版本/SNI/套件数/扩展数/ALPN），再查 `rules/ja4-known.txt` | 完整哈希命中 92 分、精确 a 段 72 分、通配 48 分；未命中只给结构解读 |
| 环境基线 | 记住出现过的 目的地址:端口 / 域名后缀 / JA4 指纹，带 firstSeen/lastSeen/hits | 预热（默认 40 报文 + 1.5 秒，或 60 秒封顶）之后，首次出现即判为新 |
| 时间衰减 | 权重 w = exp(−(now−lastSeen)/τ)，τ 默认 7 天 | w<0.05 视为“淡出”，重现按新处理（旧 C2 复活）；w<0.01 保存时清理 |
| 持久化 | `data/baseline.tsv`（TSV，带表头），每 15 秒 + 采集结束 + 停止时落盘 | 重启后基线不丢；实测第二轮 NEW_DESTINATION 从 4 条降到 0 条 |

新增两条告警：`NEW_DESTINATION`（首次外联目的地）、`NEW_FINGERPRINT`（首次出现的 TLS 指纹），以及
`KNOWN_TOOL_FINGERPRINT`（指纹归属已知的代理/扫描工具）。这类告警同样能展开预分析。

```bash
java -cp windows\out com.netdpi.Main --baseline-warmup 0 --baseline-min 0   # 立刻判定“新”，适合短回放
```

`rules/ja4-known.txt` 里的内置条目只做结构级归类（浏览器/命令行/无 SNI 代理等），
想精确到产品需要填**完整 JA4 哈希**——格式与示例见文件头部注释。

## 7. 攻击侧模块（需 --offense）

检测是主线，但把"要加主动能力时接哪里"显式留了出来，代码在 `com.netdpi.offense`：

| 模块 id | 名称 | 风险 | 状态 |
| --- | --- | --- | --- |
| `packet-replay` | 报文重放（验证检测规则） | medium | tcpreplay |
| `arp-mitm` | ARP 中间人（双向投毒） | high | arpspoof / bettercap |
| `dns-spoof` | DNS 应答伪造 | high | dnsspoof |
| `wifi-handshake` | Wi-Fi 握手采集 | medium | airodump-ng |

状态**不写死**：由运行时决定 —— `disabled`（没加 `--offense`）、`unavailable`（工具不在）、`ready`、`running`、`stopped`。
工具路径可用 `-Dnetdpi.tool.<模块id>=...` 指定（Windows 的 .bat 会自动用 `cmd /c` 包装）。

```bash
# 规划（只看命令，不执行）
curl -X POST localhost:8770/api/offense/plan  -d '{"module":"packet-replay","iface":"13"}'
# 真正启动 / 停止（进程输出进环形缓冲，动作写审计）
curl -X POST localhost:8770/api/offense/start -d '{"module":"packet-replay","iface":"13","file":"samples/demo.pcap"}'
curl -X POST localhost:8770/api/offense/stop  -d '{"module":"packet-replay"}'
```

每个 start/stop 都会追加一行到 `data/offense-audit.log`（时间、模块、动作、命令行）。
接口：`GET /api/offense`、`POST /api/offense/plan|start|stop`；界面「使用说明」页有可直接点的面板。

---

## 8. 加密流量检测（参考 GFW 公开研究，全程不解密）

加密流量看不到明文，但**握手元数据 + 行为特征**足以做出判断。本项目把公开研究里的几类手法都实现了：

| 技术 | 本项目实现 | 能回答什么问题 |
| --- | --- | --- |
| TLS ClientHello 解析 | 逐扩展遍历（SNI / ALPN / supported_versions / groups / sigalgs），输出 `tls.*` 字段 | 访问了哪个域名、客户端支持什么 |
| **JA3** | 版本,套件,扩展,曲线,点格式 → MD5 | 客户端类型（浏览器/curl/代理）粗分类 |
| **JA4** | `t13d1516h2_<排序套件哈希>_<排序扩展+签名算法哈希>`（FoxIO 规范，含 GREASE 过滤、上限两位计数、ALPN 首末字符） | 更抗随机化/更稳定的客户端指纹 |
| **ECH / ESNI** | 检测 `0xfe0d` / `0xffce` 扩展 | 客户端在刻意隐藏 SNI（审查规避特征） |
| **封装式 TLS 握手** | 在非 TLS 载荷的偏移 >0 处发现可解析的 ClientHello（USENIX Sec'24 思路） | TLS-in-TLS 隧道 / 多级封装代理 |
| **记录分片** | `4 + 握手长度 > 单条记录长度` 判为跨记录 ClientHello | 规避型代理常见手法（正常浏览器少见） |
| **小记录分布** | TLS 记录 ≥10 条且过半 ≤16 字节 | 混淆/填充类代理 |
| **高熵未知协议** | 非 TLS/HTTP 载荷平均熵 > 7.5 bit/B | Shadowsocks / VMess 一类加密隧道 |
| **DoH 识别** | SNI 命中 DoH 服务清单（dns.google、cloudflare-dns.com…） | 加密 DNS 绕过本地 DNS 审计 |
| **关键字命中** | Host / URI / UA / SNI / DNS 名 匹配可配置关键字（`rules/keywords.txt`） | GFW 式关键字过滤的可演示版本 |

**综合评分**：`ECH 5 + 封装握手 6 + 高熵 5 + 分片 4 + 小记录 3 + 无SNI 2 + 非标准端口 1 + DoH 3`，
≥8 分打 `PROXY_SUSPECT` 标签并触发 `ENCRYPTED_TUNNEL` 高危告警；单项特征各自也有独立告警
（`ECH_ESNI`、`ENCAPSULATED_TLS`、`HIGH_ENTROPY_TRAFFIC`、`FRAGMENTED_HELLO`、`DOH_TRAFFIC`、`KEYWORD_HIT`）。

**局限（必须写进报告）**：完全随机填充且做了流量整形的隧道无法仅凭被动特征识别；
TLS 1.3 之后证书链不可见；ECH 普及后 SNI 会彻底消失，只能退化到 JA4 + 行为特征；
本项目未做证书解析（Subject/CN/有效期）与主动探测（active probing）——后者属于攻击性手段，刻意不做。

### 报文模糊查询

新增 `query` 页与 `GET /api/query?q=` 接口，支持子串、正则、十六进制掩码、CIDR、域名通配、
数值比较、取反、`or` 分组，以及基于三元组重叠系数的**相似度**匹配（找"长得像"的报文）：

```
hex:16 03 01                # 掩码匹配 TLS 记录头
host:*.demo-lab.test        # 域名通配
ip:10.0.0.0/24 and port:443 # CIDR + 端口
entropy>7.2                 # 熵阈值
~"GET /admin/login"         # 相似度（重叠系数 ≥0.6）
re:"password=\d+"           # 正则
app:TLS -port:80            # 取反
```

支持深链：`/#q=<urlencoded 表达式>` 直接出结果，`/#v=dpi` 直接打开某页。

**参考来源**

- Xue et al., *Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS Handshakes*, USENIX Security 2024 — <https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting>
- FoxIO, *JA4+ TLS Client Fingerprinting* — <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>
- Hoang et al., *Great Firewall: DNS 劫持/注入与 RST 注入的测量*（GFWatch，测量 534M 域名、31.1 万个被封锁域名）— <https://core.ac.uk/download/529560980.pdf>
- FOCI 2025, *ECH Censorship in Iran/Russia/China* — <https://www.petsymposium.org/foci/2025/foci-2025-0016.pdf>
- PEARG, *Censorship Techniques*（关键字过滤、协议识别、主动探测）— <https://datatracker.ietf.org/meeting/108/agenda/pearg-drafts.pdf>

---

## 9. HTTP / WebSocket 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 前端页面 |
| GET | `/api/overview` | 首屏聚合：状态 + 统计 + 最近报文/会话/告警 + 网卡列表 |
| GET | `/api/status` | 运行状态（是否抓包、数据源、pps、缓冲区、错误信息） |
| GET | `/api/packets?limit=&q=&proto=` | 报文列表（从新到旧） |
| GET | `/api/packet?no=` | 单条报文完整详情（含 Hex Dump 与 DPI 结论） |
| GET | `/api/flows?limit=` | 会话流表 |
| GET | `/api/stats` | 统计与 DPI 资产库（协议/应用分布、域名、SNI、JA3、凭据、60 秒曲线） |
| GET | `/api/alerts?limit=` | 告警列表 |
| GET | `/api/analysis?no=&flow=` | 告警/报文的初步预分析（结论、依据、相关报文、ATT&CK、建议） |
| GET | `/api/offense` | 攻击侧模块状态（含输出尾部，默认全部 disabled） |
| POST | `/api/offense/plan` | 生成某个攻击侧模块的命令清单（只规划，不执行） |
| POST | `/api/offense/start` | 真正启动某个模块（外部进程，动作写审计） |
| POST | `/api/offense/stop` | 停止并回收进程 |
| GET | `/api/query?q=&limit=` | 模糊查询（返回命中 + 得分 + 匹配原因） |
| GET | `/api/interfaces` | 可抓包网卡 |
| POST | `/api/start` | `{"mode":"live\|file","iface":"15","filter":"tcp port 80","file":"samples/demo.pcap"}` |
| POST | `/api/stop` / `/api/clear` | 停止 / 清空缓冲区与统计 |
| GET | `/api/sample` | 生成 `samples/demo.pcap`（测试/答辩用，随后可用文件模式回放） |
| WS | `/ws` | 推送 `{"t":"packets"}`、`{"t":"alert"}`、`{"t":"tick"}`（每秒状态+统计） |

---

## 10. 自检与测试

```bat
windows\test.bat   /  linux/test.sh   :: 依次跑下面三套检查
```

| 工具 | 检查内容 | 规模 |
| --- | --- | --- |
| `com.netdpi.tools.SelfTest` | 能力自检（含预分析结论/依据/ATT&CK 断言）：把固化测试流量灌进"解析 → DPI → 加密流量识别 → 告警"，验证 HTTP Host、TLS SNI、JA3/JA4、DNS、明文凭据、DNS 隧道、ECH/封装握手/高熵/DoH/关键字告警是否全部命中 | 350 帧 |
| `com.netdpi.tools.EdgeCaseProbe` | 协议边界：HTTP 管道化 / 带实体 / chunked / 204、TLS 截断与分片、DNS 压缩指针自环、TCP 重组乱序与重传、模糊查询（CIDR `/0`、掩码、取反、相似度）、JSON 转义、IPv6 压缩 | 42 条断言 |
| `com.netdpi.tools.Bench` | 性能基准：解析流水线（开/关基线）、模糊查询、Engine 端到端，五轮取中位数 | 60 000 包 × 5 轮 |
| `com.netdpi.tools.FuzzCheck` | 健壮性：随机帧 + 真实帧位翻转/截断、畸形 pcap/pcapng、随机查询表达式，要求不崩溃、不死循环、不 OOM | 12 万帧 + 5000 表达式 |

三套都通过时最后分别输出 `[PASS]`。写实验报告时可以直接贴这三份输出（含具体计数）。

---

## 11. 常见问题

**Q1：实时模式点开始后立刻报"抓包进程启动失败"或捕获不到包？**
说明 dumpcap 没权限或接口号不对。窗口里有 `dumpcap -D` 列表，换成正确的序号；Windows 用管理员运行，或重装 Npcap 时允许普通用户抓包。

**Q2：Windows 上抓回环 / 本机流量看不到？**
Npcap 需要勾选 "Support loopback traffic capture"；对应接口是 `Adapter for loopback traffic capture`。
也可以把 BPF 换成 `host 127.0.0.1` 试试。

**Q3：控制台中文乱码？**
`windows\run.bat` 已 `chcp 65001`；程序会按"终端/管道"自动选择编码。若用 IDE 运行，把 IDE 控制台编码设为 UTF-8。

**Q4：端口被占用？**
程序会自动 +1 重试，日志里会打印最终地址；也可以用 `--port 9000` 指定。

**Q5：能不能只看某个 IP / 端口？**
BPF 过滤（实时模式）或页面左上角搜索框（客户端过滤，支持 IP/端口/域名/摘要关键字）。

**Q6：内存会不会被撑爆？**
报文环形缓冲默认 4000 条（`--buffer` 可调），会话表 8000 条、DPI 流状态 6000 条、告警 500 条，都有上限并会淘汰空闲项。

---

## 12. 还能继续扩展的方向（写"改进与展望"用）

- 用多线程/分片把 DPI 解析挪到独立线程池，提升高吞吐下的处理能力；
- 增加 HTTP/2（HPACK 明文部分）、QUIC Initial 解密后提取 SNI、SMB/Redis 协议解析；
- 增加规则可配置化（YAML/JSON 规则文件）与告警落库（SQLite）；
- 把 JA3 指纹接入已知恶意指纹库，做客户端画像；
- 增加"流量回放 + 断言"的自动化测试用例，替代目前的 `SelfTest`；
- 增加 pcap 导出功能（当前只提供 `--sample` 生成的测试文件）。

---

## 13. 许可证

本项目采用 **MIT** 许可证，见 [LICENSE](LICENSE)：可自由使用、修改、分发，保留版权声明即可。
样例抓包（`samples/demo.pcap`）与测试流量均由脚本合成，不含任何真实用户数据。

---

## 14. 发布到 GitHub

仓库已按"源码 + 脚本 + 文档"整理好，`.gitignore` 排除了编译产物（`out/`、`target/`）、
运行时数据（`data/`）、中间文件（`docs/_pdf/`、`__pycache__`）与其它抓包样本，
`.gitattributes` 固定了换行（`.bat` 检出为 CRLF，其余 LF），换机器不会产生整文件 diff。

```bash
cd netdpi
git init
git add .
git commit -m "NetDPI: 纯 Java 流量检测与 DPI 实验系统（含 web 前端、三份文档、四套检查工具）"
git branch -M main
git remote add origin git@github.com:<用户名>/netdpi.git
git push -u origin main
```

上传前自查：

| 检查 | 命令 | 期望 |
| --- | --- | --- |
| 没有编译产物 | `git status --short` | 不应出现 `out/`、`*.class` |
| 没有运行时数据 | 同上 | 不应出现 `data/`、`*.log` |
| 样例抓包在库 | `git ls-files samples` | 只有 `samples/demo.pcap` |
| 脚本换行正确 | `git ls-files --eol windows/run.bat` | `w/crlf` |
| 大文件可控 | — | 仓库约 1.2 MB（主要是文档与图） |

许可证：已附带 MIT（`LICENSE`），README 顶部有徽章。发布 Releases 时把 `dist/` 下的三个压缩包
与 `SHA256SUMS.txt` 一起上传即可。
