# 版本记录

## v1.2（当前）

**检测侧**

- 新增统一指纹 `u:`（JA4 + JA3 + TCP 选项/MSS/窗口/TTL），哈希改为带密钥的 **SipHash-2-4**（标准向量自检：空串 `726fdb47dd0e0e31`、`0x00` `74f839c593dc67fd`）。
- 新增设备画像：按 TCP 指纹把同一主机多条流归并，补 **IP ID 序列模式**（zero/inc/const/rand）与 **TCP 时间戳时钟偏移（ppm）** 两个维度。
- TCP 解码补选项解析（MSS、窗口扩大、SACK、时间戳）与 `tsVal/tsEcr` 字段。
- 指纹计算改按流变体缓存 + 缓存满清空重建；可 `-Dnetdpi.fp=false` 关闭。

**ECH**

- 新增 `dpi/Ech`：ECHConfig 解析、ClientHelloInner 组装、HPKE 封装与 AAD 计算、服务端视角解封（自检用）。
- 新增 `crypto/Hpke`：DHKEM-X25519 + HKDF-SHA256 + AES-128-GCM，对 RFC 9180 附录 A.1.1 向量逐字段一致。
- `ech-probe` 改为差分探测：plain vs ECH 各一轮，结论区分「确认/未强制/解析但配置不可用/非 TLS 端点」。

**攻击侧**

- 端口扫描升级：端口表达式（`1-1024`/`22,80,443`/`1-100,8000-8100`）、默认 32 线程并发、open 端口读 banner 或发 `HEAD /` 取 `Server` 头；
  连上但无响应记为 `open?`，全部端口可连时提示代理接管；定向扫描 = 该报文端口 + 设置页附带端口。
- 新增**扫描画像**：每次扫描落一条记录（目标/端口范围/计数/判定/耗时），判定分 `proxy-intercepted`、`all-filtered`、
  `service-discovery`、`open-heavy`、`broad-scan`；存 `data/scan-profiles.tsv`，`GET /api/scan-profiles` 读取，攻击侧页有表格。

- 默认开启（`--no-offense` 关闭），解决「攻击侧启动键点不动」。
- 新增 `flow-http` 定向重放：单条请求重放 + 会话重放（`b64list`，一条连接顺序发，Cookie 罐，响应支持 chunked / Content-Length / EOF 三种解析）。
- 新增 `POST /api/targeted`：报文详情六个按钮（扫描 / HTTP 重放 / 会话重放 / DNS 投毒 / ECH 探测 / ARP 中间人）。
- 输出实时镜像到 08 终端，结束时浮层提示位置；每行输出过 `FindingsBridge` 转为告警。

**终端与设置**

- 新增 08 终端页：WebSocket + 本地 shell，口令（`terminalToken`）+ CIDR 白名单 + 认证窗口（默认 30s，可重试，5 次锁 5 分钟）+ 空闲回收 + 退出时回收子进程。
- 新增 09 设置页：ECHConfig、DNS 投毒 IP、终端口令/白名单/空闲/认证窗口，存 `data/settings.json`。
- 终端编码修正：Windows 走 GBK、Linux 走 UTF-8，中文命令不再出现 `More?` 或乱码。

**界面**

- 报文详情改两列分组网格（基本/链路层/网络层/传输层/应用层），长内容各自滚动。
- 动效改为鼠标悬停由透明转黄，去掉常驻动画；右下角 toast 替代只显示在仪表盘的提示。
- 新增设备画像与统一指纹两栏；页面数 8 → 10。

**文档**

- 三份 docx 重建（需求 / 架构 / 测试），测试报告缺陷记录扩到 DEF-64，新增终端、设置、定向攻击、指纹、ECH 相关用例。
- README 重写：快速开始、10 页说明、检测能力、DSL、攻击侧与定向、终端加固、性能开关、目录结构、已知限制。

**性能**

| 场景 | 吞吐 | 单包 |
| --- | --- | --- |
| 含环境基线 | ≈119,000 pps | 8.4 µs |
| 不含基线 | ≈177,000 pps | 5.7 µs |
| Engine 端到端 | ≈40,900 pps | 24.5 µs |

---

## v1.1

- 告警预分析：结论、置信度、判定依据、相关报文时间线、IOC、ATT&CK、处置建议、Markdown 导出。
- 环境基线：目的地址/域名后缀/客户端指纹首现判定，衰减系数 τ=7 天，TSV 持久化。
- JA4 结构解读与已知表比对（`rules/ja4-known.txt`）。
- 抓包修复：dumpcap 关闭顺序导致的死锁；控制台 UTF-8；`dataOffset` 16 位溢出（DEF-33）。
- 模糊查询 DSL 独立成模块，支持正则、hex 掩码、CIDR、通配、数值比较、取反、OR。

---

## v1.0

- 首次发布：抓包（实时/回放）、协议解码、DPI、会话流表、模糊查询、12 条告警规则、Web 界面。
- 攻击侧雏形：3 个纯 Java 模块 + 4 个外部工具封装，审计与规划接口。
- 三套自动化检查：SelfTest / EdgeCaseProbe / FuzzCheck。
