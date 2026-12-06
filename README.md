# NetDPI

纯 Java 实现的**流量检测 / 深度包检测 / 加密流量分析**工具，自带一个零依赖的工业风 Web 界面，并附一套可审计的「攻击侧」模块，用于**验证检测规则是否真的会响**。

- **零第三方依赖**：只用 JDK 17+ 标准库（`--release 17`），前端不联网、不引 CDN。
- **自己实现协议**：以太网 / VLAN / IPv4 / IPv6 / TCP / UDP / ICMP，HTTP/1.1 状态机，TLS ClientHello 解析（含 JA3/JA4、ECH、TLS-in-TLS、记录分片），DNS（含 DoH 域名、隧道特征），FTP 明文口令。
- **可自证的分析**：每条告警都能落到具体报文号、字段与判定依据，预分析不调用模型、不联网。
- **检测 ↔ 攻击闭环**：在报文详情里对选中的那条流直接发起扫描 / 重放 / 投毒 / 探测，输出实时镜像到网页终端。

当前版本 **1.2**，代码约 1.1 万行（51 个 Java 文件 + 4 个前端文件）。

---

## 1. 快速开始

### Windows

```bat
windows\build.bat            :: 编译到 windows\out
windows\run.bat              :: 起服务并打开浏览器（默认 127.0.0.1:8770）
windows\run-live.bat         :: 实时抓包（需要 npcap + 管理员）
windows\run-file.bat         :: 回放 pcap
windows\test.bat             :: 自检 + 边界 + 模糊测试
```

### Linux / macOS

```bash
linux/build.sh && linux/run.sh          # 需要 JDK 17+
linux/run.sh --port 8770 --web web
```

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `--host HOST` | 监听地址，默认 `127.0.0.1`（改 `0.0.0.0` 前先看「终端加固」） |
| `--port PORT` | 监听端口，默认 `8770` |
| `--web DIR` | 前端目录，默认 `web` |
| `--no-browser` | 不自动开浏览器 |
| `--no-offense` | 关闭攻击侧模块（默认开启） |
| `--offense` | 兼容旧写法，等价默认 |

常用 `-D` 开关（详见「性能与稳健性」）：

```bash
java -Dnetdpi.console=utf8 -Dnetdpi.fp=false -jar netdpi.jar --no-browser
```

---

## 2. 界面（10 个页面）

| # | 页面 | 内容 |
| --- | --- | --- |
| 01 | 总览 | KPI（总量 / 报文 / 速率 / 会话 / 告警）、速率曲线、应用分布、Top Talker、最近告警 |
| 02 | 包检测 | 报文表（时间 / 源 / 目的 / 协议 / 应用 / 长度 / 摘要），点开是两列分组详情 + 载荷 hexdump |
| 03 | 会话 | 按五元组聚合的双向会话：应用、域名、包数、字节、TCP 状态 |
| 04 | 深度检测 | HTTP 域名、TLS SNI、DNS 查询、明文凭据、加密特征标签、JA3/JA4、**设备画像**、**统一指纹**、环境基线 |
| 05 | 查询 | 模糊查询 DSL（见 §5），支持一条表达式串起多种条件 |
| 06 | 告警 | 规则告警列表，可按级别过滤，逐条「展开分析」 |
| 07 | 攻击侧 | 9 个模块卡片（状态灯 / 指标 / 启动 / 停止 / 规划）+ 输出控制台 |
| 08 | 终端 | 网页里的交互式 shell（口令 + 白名单 + 空闲回收 + 审计），攻击侧输出会镜像到这里 |
| 09 | 设置 | ECHConfig、DNS 投毒 IP、终端口令 / 白名单 / 空闲与认证窗口 |
| 10 | 说明 | 数据源、命令行、判定依据、加固方式 |

交互细节：深链 `#q=表达式`、`#v=页面`、`#p=报文号`、`#a=第 n 条告警`、`#m=模块id`；动效只做**鼠标悬停时由透明转黄**，不做常驻动画（`prefers-reduced-motion` 下全关）。

---

## 3. 检测能力

### 3.1 协议与字段

| 层 | 解析内容 |
| --- | --- |
| 链路 | 以太网、VLAN（802.1Q）、MAC、帧长 |
| 网络 | IPv4/IPv6、TTL/Hop、**IP ID**、分片 |
| 传输 | TCP 标志 / seq / ack / 窗口 / 头长 / **TCP 选项**（MSS、窗口扩大、SACK、时间戳）、UDP、ICMP |
| 应用 | HTTP/1.1（请求行、Host、UA、Cookie、状态行）、TLS（版本、SNI、ALPN、套件、扩展、JA3/JA4、ECH）、DNS（查询名、类型、DoH）、FTP（USER/PASS） |

### 3.2 加密流量识别

| 标签 | 判据 |
| --- | --- |
| `HIGH_ENTROPY` | 载荷熵 > 7.5 bit/B |
| `FRAG_HELLO` | ClientHello 跨多条 TLS 记录 |
| `TLS_IN_TLS` | 明文载荷里出现嵌套的 TLS 记录头 |
| `ECH` / `ECH_ESNI` | ClientHello 含 `encrypted_client_hello(0xfe0d)` 或 `server_name` 被加密 |
| `DOH` | SNI/Host 属于已知 DoH 端点 |

### 3.3 指纹：JA3 / JA4 / 统一指纹 / 设备画像

- **JA3**：套件、扩展、椭圆曲线、EC 点格式拼接后 MD5；**JA4**：`t13d0607h2_<套件哈希>_<扩展哈希>`，带结构解读与已知表比对（`rules/ja4-known.txt`）。
- **统一指纹**（`dpi/FlowPrint`）：`JA4 + JA3 + TCP 选项 + MSS + 窗口 + TTL + 头长` 一起做 **SipHash-2-4**（每进程随机密钥），输出 `u:xxxxxxxxxxxxxxxx`。单纯 JA4 可被逐字节伪造，TCP 栈特征由操作系统实现决定，组合后更难伪装。
- **设备画像**（`Stats.DeviceProfile`）：按 TCP 侧指纹把同一台主机的多条流归并，记录客户端 IP、JA4 集合、报文/字节，并给出两个"硬"维度：
  - **IP ID 序列模式**：`zero`（Linux 常见）/ `inc`（Windows 常见）/ `const` / `rand`；
  - **时钟偏移（ppm）**：TCP 时间戳增量与本地墙钟增量之比（对端不开 RFC 7323 时间戳时显示 `-`）。

### 3.4 告警规则（12 条）

`PORT_SCAN`、`SYN_FLOOD`、`ICMP_FLOOD`、`DNS_TUNNEL`、`CLEARTEXT_CRED`、`TRAFFIC_SPIKE`、`HIGH_ENTROPY_TRAFFIC`、`ENCAPSULATED_TLS`、`FRAGMENTED_HELLO`、`ECH_ESNI`、`DOH_TRAFFIC`、`KEYWORD_HIT`。

每条告警带：级别、规则、时间、一句话事实、涉及报文号；点「展开分析」得到预分析报告。

### 3.5 预分析（不联网、不调模型）

`analysis/Analyzer` 把「命中一条规则」升级为可复核报告：结论 + 多因子置信度 + 逐条判定依据 + 相关报文时间线 + IOC + ATT&CK 映射 + 处置建议 + Markdown 导出。依据全部来自真实观测字段（含该报文的 DPI 结论、会话状态、基线首现记录），因此离线可复现。

---

## 4. 加密流量的两条进阶路径

### 4.1 统一指纹与设备画像

见 §3.3。两者在「深度检测」页各占一栏：统一指纹是「每条流一个值」，设备画像是「每台主机一条记录」。

### 4.2 ECH 确认（主动）

被动侧只能看到「有 ECH 扩展」。要确认服务端是否**真的接受** ECH：

1. 取 ECHConfig（DNS HTTPS 记录的 `ech=` 参数，base64），填到「设置」页；
2. 程序用 HPKE（DHKEM-X25519 + HKDF-SHA256 + AES-128-GCM）把 ClientHelloInner 封起来，AAD 是 payload 全零的外层报文；
3. 发出去看反应：外层 plain 被拒、ECH 封装被接受 → **确认**；两者都成功 → 服务端没强制 ECH，**不能据此认定**。

HPKE 实现按 [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) 写，并用其附录 A.1.1 测试向量在自检里逐字段核对（`shared_secret` / `key` / `base_nonce` / 密文四段一致）；ECH 组装另有「封 → 服务端视角解 → 比对内层 SNI」的往返自检。

```bash
curl -X POST http://127.0.0.1:8770/api/offense/start -H "Content-Type: application/json" \
  -d '{"module":"ech-probe","host":"example.com","port":443,"sni":"inner.example.com"}'
```

---

## 5. 模糊查询 DSL

| 类型 | 写法 | 说明 |
| --- | --- | --- |
| 子串 | `admin` | 原始字节包含 |
| 字面串 | `~"two words"` | 带空格 |
| 正则 | `re:(?i)passw(or)?d` | Java 正则 |
| 十六进制 | `hex:47 45 54` | 支持 `??` 通配 |
| 地址 | `ip:10.0.0.0/8`、`ip:10.0.0.66` | CIDR |
| 域名 | `host:*.demo-lab.test` | 通配 |
| 字段 | `port:443`、`proto:tcp`、`app:HTTP`、`flags:SYN`、`len>500`、`entropy>7.9`、`cred:true` | 数值比较 |
| 组合 | `!tls or (host:*.tor* and len>200)` | 取反 / OR / 括号 |

前端与接口共用同一套解析（`query/Fuzzy`），一条表达式即可复现，便于写进报告。

---

## 6. 攻击侧（默认开启，`--no-offense` 关闭）

9 个模块，接口、界面、审计完全一致，都是**参数化目标、默认只打本机**。

| id | 名称 | 类型 | 用来验证 | 默认参数 |
| --- | --- | --- | --- | --- |
| `tcp-scan` | TCP 连接扫描 | 纯 Java | `PORT_SCAN` | `127.0.0.1` 1–200 端口，80ms，32 线程；open 端口读 banner / 发 HEAD |
| `flow-http` | 定向 HTTP / 会话重放 | 纯 Java | `KEYWORD_HIT`、`CLEARTEXT_CRED` | 由报文传入 host/port/载荷 |
| `http-replay` | 批量 HTTP 重放 | 纯 Java | 明文规则复现 | 需要含明文 HTTP 的 pcap |
| `dns-tunnel` | DNS 隧道模拟 | 纯 Java | `DNS_TUNNEL` | 向 `127.0.0.1:53` 发长随机子域 |
| `ech-probe` | ECH 主动探测 | 纯 Java | ECH 支持性确认 | `127.0.0.1:443`，差分两轮 |
| `packet-replay` | 报文重放 | 外部工具 | 规则复现 | tcpreplay |
| `arp-mitm` | ARP 中间人 | 外部工具 | 流量牵引 | arpspoof / bettercap，无参数时 dry-run |
| `dns-spoof` | DNS 应答伪造 | 外部工具 | 投毒验证 | dnsspoof |
| `wifi-handshake` | Wi-Fi 握手采集 | 外部工具 | 无线侧抓握手 | airodump-ng |

### 6.1 从检测侧直接发起

报文详情底部有六个按钮，接口 `POST /api/targeted`（`no`=报文号，`action` ∈ `scan|http|http-session|dns|ech|arp`）：

| 按钮 | 模块 | 参数来源 |
| --- | --- | --- |
| 端口扫描 | `tcp-scan` | 目的 IP + 目的端口 + 设置页「附带端口」（默认 21,22,23,80,443,445,3306,3389,8080,8443），多端口并发 |
| HTTP 重放 | `flow-http` | 该报文原始请求字节 |
| 会话重放（Cookie） | `flow-http`（`b64list`） | 同一流所有请求按序发，一条 TCP 连接，带 Cookie 罐 |
| DNS 投毒 | `dns-spoof` | 该流域名 + 设置页伪造 IP |
| ECH 探测 | `ech-probe` | 目的 IP:端口 + SNI |
| ARP 中间人 | `arp-mitm` | 客户端 IP ↔ 服务器 IP |

端口扫描输出：每个 open 端口一行并尽量带指纹（banner 或 `HEAD /` 的 Server 头）；
连上但没有任何响应标为 `open?`（通常是本机被代理/中间设备接管，connect 成功不代表目标真的开放），
closed/timeout 只汇总、`verbose=true` 才逐条打印。

会话重放的响应解析覆盖 `chunked` / `Content-Length` / 读到 EOF 三种情况，chunked 不会让下一条响应错位。

### 6.2 扫描画像

每次 `tcp-scan` 结束都会记一条画像：谁扫、扫了多大范围、结果像什么。判定只看本次扫描的相对关系：

| verdict | 条件 | 含义 |
| --- | --- | --- |
| `proxy-intercepted` | 全部端口「连上但无响应」 | 代理/中间设备接管，扫描结论不可信 |
| `all-filtered` | open=open?=0 | 全被过滤或防火墙拦 SYN 响应 |
| `service-discovery` | 开放比例 ≤20% | 少量开放，像服务探测 |
| `open-heavy` | 开放比例 >50% | 像服务主机而不是扫描 |
| `broad-scan` | 端口数 ≥100 且开放很少 | 典型端口扫描 |

- 存储：`data/scan-profiles.tsv`（一行一次，超过 500 行只留最近 300 行）
- 接口：`GET /api/scan-profiles?limit=20`
- 界面：攻击侧页底部「扫描画像（最近 20 次端口扫描）」表格，判定用彩色 chip 标出

### 6.3 输出与审计

- 模块输出实时**镜像到 08 终端**，结束时补一行 `──── 输出结束（N 行）────`，右下角浮层提示去哪看。
- 每行输出过 `FindingsBridge`：可达目标→`RECON_FINDING`，模板命中→`VULN_FINDING`，认证材料→`CRED_CAPTURE`，与规则告警同列。
- 去重 + 每分钟 20 条洪水保护；start/stop 写 `data/offense-audit.log`。

---

## 7. 终端加固（口令 / 白名单 / 审计 / 生命周期）

| 层 | 实现 |
| --- | --- |
| 白名单 | `terminalAllow`（CIDR，默认 `127.0.0.1/32,::1/128`）；不命中直接 403 并审计 |
| 口令 | `terminalToken`（首次访问生成 24 字节随机 hex）；WS 首帧 `{"t":"auth","d":"<token>"}`，常数时间比较 |
| 认证窗口 | `terminalAuthSec`（默认 30s，可重试；连续 5 次错误锁 5 分钟，期间返回 429） |
| 空闲回收 | `terminalIdleSec`（默认 600s，30–7200），超时关 shell 并审计 |
| 主动锁定 | 页面「锁定」按钮：关 shell + 清浏览器里的口令 |
| 审计 | `data/terminal-audit.log`：`auth-ok/auth-fail/auth-timeout/denied/locked/lock/idle-close/close/token-rotate` + 每条命令 |
| 编码 | Windows 用 GBK（cmd 默认代码页）读写、Linux 用 UTF-8，中文命令不乱码 |

---

## 8. 性能与稳健性

| 开关 | 默认 | 作用 |
| --- | --- | --- |
| `-Dnetdpi.fp=false` | 开 | 关闭统一指纹 + 设备画像 |
| `-Dnetdpi.offense=false` | 开 | 关闭攻击侧（等价 `--no-offense`） |
| `-Dnetdpi.offense.maxOutput` | 400 | 每模块保留输出行数 |
| `-Dnetdpi.offense.timeoutSec` | 0（不限） | 模块超时自动停 |
| `-Dnetdpi.offense.burstLimit` | 20 | 每分钟外部告警上限 |
| `-Dnetdpi.console=utf8` | — | 控制台按 UTF-8 输出 |

基准（`tools/Bench`，5 轮中位数，本机 i7 / JDK 21）：

| 场景 | 吞吐 | 单包 |
| --- | --- | --- |
| 含环境基线 | ≈119,000 pps | 8.4 µs |
| 不含基线 | ≈177,000 pps | 5.7 µs |
| Engine 端到端 | ≈40,900 pps | 24.5 µs |

内存有界：各维度 `MAX_KEYS=6000`、设备 512、每设备 IP/JA4/SNI 各 8 条、模块输出环形缓冲、终端 DOM 40 万字符截断。

---

## 9. 文档与自动化验证

| 文件 | 内容 |
| --- | --- |
| `docs/NetDPI-1.0-requirements.docx` | 需求规格：角色、场景、功能/非功能需求、验收标准 |
| `docs/NetDPI-1.0-architecture.docx` | 架构设计：分层、模块、数据流、接口、关键算法、性能 |
| `docs/NetDPI-1.0-test-report.docx` | 测试报告：用例矩阵、边界/模糊测试、缺陷记录（DEF-01~64） |
| `docsrc/` | 文档生成脚本（python-docx），`make_doc.py` 生成，`pages.py` 回填页码 |

三套自动化检查（`windows\test.bat` 一条命令跑完）：

```bash
java -cp windows\out com.netdpi.tools.SelfTest        # 能力自检
java -cp windows\out com.netdpi.tools.EdgeCaseProbe   # 协议边界用例
java -cp windows\out com.netdpi.tools.FuzzCheck       # 健壮性模糊测试
java -cp windows\out com.netdpi.tools.Bench           # 性能基准
```

`SelfTest` 覆盖：DPI 全链路、模糊查询、告警、预分析、指纹、**SipHash 标准向量**、**RFC 9180 HPKE 向量**、**ECH 往返**。

---

## 10. 目录结构

```
netdpi/
├─ src/main/java/com/netdpi/
│  ├─ Main.java                 命令行入口与参数
│  ├─ capture/                  dumpcap/tcpdump 子进程 + pcap 读取
│  ├─ decode/                   链路/网络/传输层解码 + TCP 选项
│  ├─ dpi/                      HTTP、TLS、DNS、重组、指纹、ECH 组装
│  ├─ crypto/Hpke.java          HPKE base 模式（RFC 9180）
│  ├─ analysis/                 告警预分析、环境基线、JA4 库
│  ├─ core/                     Engine / Stats / Flows / Alerts
│  ├─ query/Fuzzy.java          模糊查询 DSL
│  ├─ web/                      HTTP/WS 服务、Settings、Terminal、AllowList
│  ├─ offense/                  9 个攻击侧模块 + 审计 + FindingsBridge
│  ├─ util/                     Json / Bytes / Console / SipHash
│  └─ tools/                    SelfTest / EdgeCaseProbe / FuzzCheck / Bench
├─ web/                         index.html / app.js / style.css / motion.css
├─ rules/ja4-known.txt          已知 JA4 指纹表
├─ samples/demo.pcap            回归样例（含扫描/隧道/ECH/凭据等场景）
├─ docs/                        三份 docx
├─ docsrc/                      文档生成脚本
├─ windows/ linux/              各平台脚本
└─ data/                        运行时数据（基线、审计、设置），已 gitignore
```

---

## 11. 已知限制

1. 只做 TCP 重组与 HTTP/1.1，不解析 HTTP/2 帧、QUIC、WebSocket 消息体。
2. 统一指纹用 SipHash 而非密码学哈希：适合展示/聚类，不适合当作准入判据。
3. 时间戳时钟偏移依赖对端开启 TCP 时间戳，Windows 默认关闭，此时该列为 `-`。
4. ECH 确认需要人工提供 ECHConfig（不内置 DNS HTTPS 记录抓取）；本机 443 出网受限时只能做本地验证。
5. 终端口令走明文 WebSocket：只建议在 `127.0.0.1` 或白名单内使用，跨网使用需自行加 TLS 前置。
6. `/api/settings` 会把终端口令以明文返回（依赖白名单约束）；后续可改成回环明文、其它来源掩码。
7. 会话重放只发请求、不维护 HTTP/2/连接复用，且不模拟浏览器行为（TLS 指纹、Cookie 过期策略）。

---

## 12. License

MIT，见 [LICENSE](LICENSE)。
