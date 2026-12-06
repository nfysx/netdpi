# -*- coding: utf-8 -*-
"""生成《架构设计说明书》。"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from tocdata import ENTRIES  # noqa: E402
from docx_kit import (  # noqa: E402
    bullets, callout, code, figure, h1, h2, h3, mixed, new_doc, p, table, title_page, toc,
)

ASSETS = os.path.join(os.path.dirname(__file__), "..", "docs", "assets")


def build(pages=None, out=None):
    doc = new_doc("NetDPI 架构设计说明书", "NetDPI · 架构设计说明书 v1.0")

    title_page(
        doc,
        "NetDPI",
        "网络流量检测与深度包检测系统\n架构设计说明书",
        [
            ("文档编号", "NetDPI-SAD-001"),
            ("文档类型", "架构设计说明书（SAD）"),
            ("产品名称", "NetDPI 网络流量检测与深度包检测系统"),
            ("版本 / 状态", "V1.0 / 已发布"),
            ("日期", "2026-11-29"),
            ("技术栈", "JDK 17+（零第三方依赖）· 手写 HTTP/WebSocket · 原生 HTML/CSS/JS"),
        ],
    )

    toc(doc, ENTRIES[2], pages)

    # ------------------------------------------------------------------ 1
    h1(doc, "1  设计目标与原则", page_break=False)
    h2(doc, "1.1  设计目标")
    p(doc, "本系统的设计目标可以拆成四条，并按此顺序取舍：")
    bullets(doc, [
        "**能讲清楚**：每个判断（域名、凭据、指纹、风险标签）都要能追溯到具体报文与具体字段，而不是一个黑箱分数。",
        "**能跑起来**：解压即用、双击即开；目标环境没有 Npcap 或没有管理员权限时，用 pcap 文件回放同样能完整走一遍解析链路。",
        "**不越界**：全程被动、不解密、不外发；默认只监听本机，抓到的内容只留在内存。",
        "**可验证**：能力、边界、健壮性三套检查能用一条命令跑完，输出可贴进工单与发布记录，也可作为回归依据。",
    ])

    h2(doc, "1.2  设计原则")
    table(doc, ["原则", "含义", "落地方式"], [
        ["单向数据流", "采集 → 解码 → DPI → 聚合 → 分发 → 呈现，不反向依赖", "上层只通过接口与数据对象被调用，下层不知道 HTTP 的存在"],
        ["数据源可替换", "三种采集方式对上层完全等价", "统一 CaptureSource 接口，只暴露 next() / close()"],
        ["状态集中在流对象", "同一条流的所有解析状态只存在一个 FlowState 里", "重组缓冲、HTTP 状态机、TLS 解析缓冲、加密统计都在 FlowState"],
        ["有界内存", "任何可能增长的结构都有上限与淘汰策略", "LRU 流表、环形报文缓冲、统计键上限、WS 队列上限"],
        ["失败隔离", "单点异常不影响整体", "逐包 try/catch；单客户端异常只断开该连接；数据源异常转成状态提示"],
        ["零依赖", "只用 JDK 标准库与原生前端", "HTTP/WS 自己写；图表用 Canvas；不引第三方 jar 与 CDN"],
    ], widths=[2.6, 5.4, 7.4], cap="表 1-1  设计原则", size=9, center_cols=[0])

    h2(doc, "1.3  技术选型与备选方案")
    table(doc, ["决策点", "选择", "备选方案", "理由"], [
        ["抓包方式", "子进程 dumpcap/tcpdump，pcap 走 stdout", "jNetPcap/Pcap4J 调 libpcap", "零依赖，免编本地库；崩溃不影响 JVM"],
        ["Web 服务", "手写 HTTP/1.1 + RFC6455", "Jetty/Tomcat 内嵌", "免第三方 jar；可讲清协议细节"],
        ["前端", "原生 HTML/CSS/JS + Canvas", "Vue/React + ECharts", "零构建、断网可用"],
        ["解析并发", "单线程串行解析", "每包丢线程池", "状态机串行更简单；实测 4.3 万包/秒"],
        ["存储", "内存环形缓冲", "SQLite / 落盘", "免安装；不留抓包内容"],
    ], widths=[2.4, 4.6, 4.0, 4.6], cap="表 1-2  关键技术选型", size=9, center_cols=[0])

    # ------------------------------------------------------------------ 2
    h1(doc, "2  总体架构")
    h2(doc, "2.1  分层架构")
    p(doc, "系统采用六层结构，自下而上依次是采集层、解码层、DPI 层、聚合层、分发层与表现层。"
           "每层只依赖下一层的数据对象，不反向调用。")
    figure(doc, os.path.join(ASSETS, "arch_layers.png"), "图 2-1  NetDPI 分层架构", 15.4)

    h2(doc, "2.2  分层职责")
    table(doc, ["层", "职责", "关键类", "对外产出"], [
        ["采集层", "把两种来源统一成“原始帧流”", "PcapFileSource、ProcessCaptureSource、Interfaces", "RawFrame（时间戳、链路类型、字节）"],
        ["解码层", "pcap/pcapng 拆帧 + L2–L4 解码", "PcapReader、Decoder", "PacketRecord 基础字段"],
        ["DPI 层", "按流维护状态，解析 L7，产出指纹与标签", "Inspector、Reassembler、Http、Tls、Dns、Classifier", "app / info / dpi / findings / verdict"],
        ["聚合层", "统计、会话、告警", "Stats、Flows、Alerts", "概览数据、会话表、告警对象"],
        ["分发层", "HTTP API + WebSocket 广播", "WebServer", "JSON / 静态资源 / WS 帧"],
        ["表现层", "渲染与交互", "web/index.html、app.js、style.css、motion.css", "10 个页面（工业风 + 响应式）"],
    ], widths=[2.0, 4.6, 5.2, 3.6], cap="表 2-1  分层职责", size=9, center_cols=[0])

    h2(doc, "2.3  包结构与依赖")
    code(doc, "com.netdpi\n"
              "├─ Main.java                 入口：参数解析、引擎与 Web 服务装配、端口顺延\n"
              "├─ capture/                  采集层（6 个类）\n"
              "│  ├─ CaptureSource          接口：next() / close()\n"
              "│  ├─ ProcessCaptureSource   dumpcap / tcpdump 子进程，-w - 输出 pcap 到 stdout\n"
              "│  ├─ PcapFileSource         pcap / pcapng 文件\n"
              "│  （测试用流量生成器在 fixtures/TrafficFixture，不参与运行时采集）\n"
              "│  ├─ PcapFixtures           报文构造工具（也是测试数据来源）\n"
              "│  └─ Interfaces             dumpcap -D / tcpdump -D 解析与缓存\n"
              "├─ pcap/PcapReader           pcap 4 种 magic + pcapng（SHB/IDB/EPB/SPB）\n"
              "├─ decode/                   Decoder（L2–L4）、PacketRecord（数据载体）\n"
              "├─ dpi/                      Inspector + Reassembler / Http / Tls / Dns / Classifier\n"
              "├─ core/                     Engine（生命周期）、Stats、Flows、Alerts\n"
              "├─ query/Fuzzy              模糊查询：词法、求值、打分\n"
              "├─ analysis/Analyzer        告警/DPI 预分析：结论、置信度、证据、ATT&CK、建议\n"
              "├─ web/WebServer             HTTP 路由 + WebSocket + 静态资源\n"
              "├─ util/                     Bytes（字节/熵/十六进制）、Json、Console\n"
              "└─ tools/                    SelfTest / EdgeCaseProbe / FuzzCheck（不参与运行时）")
    p(doc, "包之间的依赖是单向的：`web → core → dpi → decode → pcap/capture`，`query` 只依赖 `decode` 与 `util`，"
           "`tools` 可依赖全部（仅测试）。反向依赖为零，因此任意一层都能单独替换或单测。")

    # ------------------------------------------------------------------ 3
    h1(doc, "3  模块设计")
    h2(doc, "3.1  采集层")
    p(doc, "两种数据源实现同一个接口，上层的解码与 DPI 完全不知道数据从哪来；不合成任何模拟流量，看到的每条报文都来自真实网卡或指定文件。")
    table(doc, ["实现", "数据来自", "权限", "关键实现点"], [
        ["PcapFileSource", "pcap / pcapng 文件", "无", "读到文件尾返回 null，状态置“回放完成”；截断文件按 EOF 处理"],
        ["ProcessCaptureSource", "dumpcap / tcpdump 子进程", "管理员 / root", "`-w -` 直接把 pcap 写到 stdout，`-F pcap` 固定格式；退出时把 stderr 作为错误原因回传"],
    ], widths=[3.2, 4.4, 2.6, 5.2], cap="表 3-1  两种采集源", size=9, center_cols=[0, 2])
    p(doc, "工具发现顺序：先找 `dumpcap`（Windows 优先 `C:\\Program Files\\Wireshark\\`、`Npcap\\`，Linux 走 PATH），"
           "找不到再退回 `tcpdump`；两者都没有时 `/api/status` 的 `hasCaptureTool` 为 false，界面给出安装提示。")

    h2(doc, "3.2  解码层")
    table(doc, ["层次", "支持内容", "说明"], [
        ["链路层", "Ethernet II、VLAN（802.1Q）、QinQ、Linux SLL/SLL2、Raw IP、Null/Loopback", "链路类型 0/1/101/113/276 均映射到统一解析"],
        ["网络层", "IPv4（IHL、分片标记、选项跳过）、IPv6（逐跳/路由/分片/AH 扩展头链）", "IPv6 扩展头用预算循环避免死循环"],
        ["传输层", "TCP（序号、标志、窗口、选项长度）、UDP、ICMP/ICMPv6、ARP", "TCP 载荷按序号交给重组器"],
        ["文件层", "pcap（大端/小端 × 微秒/纳秒 4 种 magic）、pcapng（SHB/IDB/EPB/SPB、if_tsresol）", "纳秒时间戳用 scaleToNanos 避免溢出"],
    ], widths=[2.2, 7.4, 5.8], cap="表 3-2  解码覆盖范围", size=9, center_cols=[0])

    h2(doc, "3.3  DPI 层")
    p(doc, "DPI 层是整个系统的核心。它按五元组维护 FlowState，把重组后的字节流喂给三个解析器（HTTP、TLS、DNS），"
           "并在每个包上合并出最终结论。")
    h3(doc, "3.3.1  流状态与方向判定")
    p(doc, "首包用 SYN 判定客户端；没有 SYN 时用端口大小启发式（客户端端口通常更大）。方向一旦确定就不再改变，"
           "避免中途换向导致状态错乱。SYN 到达视为“新连接”，重置该方向的重组缓冲、HTTP 状态机与 TLS 解析状态。")
    h3(doc, "3.3.2  TCP 重组")
    p(doc, "重组器维护 `nextSeq` 与“待补片段”表：序号等于 nextSeq 的片段立即交付，超前片段暂存（上限 512 KB），"
           "重复片段直接丢弃。SYN 占 1 个序号，因此 `nextSeq = seq + 1`。")
    h3(doc, "3.3.3  HTTP 状态机")
    p(doc, "按方向各维护一个 Http 实例：字节缓冲累积报文头，找到空行后用 ISO-8859-1 解码并解析请求行/状态行与头部；"
           "按 Content-Length 消费实体，消费完回到“等下一条消息”，因此同一连接上的多个请求能逐条识别（keep-alive）。"
           "遇到 `Transfer-Encoding: chunked` 时停止解析该方向（长度不定，继续解析会误判后续报文）；204/304/1xx 忽略 Content-Length。")
    h3(doc, "3.3.4  TLS 握手解析")
    p(doc, "只解析记录层的 0x16 握手记录：先等够 5+recordLen 字节，再解析 ClientHello 的版本、随机数、会话 ID、"
           "套件列表、压缩方法与扩展链，取出 SNI、ALPN、supported_versions、groups、sigalgs，并检查 ECH（0xfe0d/0xffce）、"
           "GREASE 与“握手是否跨记录”。ServerHello 额外解析 supported_versions 以得到真实的 TLS 1.3 协商版本。")
    h3(doc, "3.3.5  DNS 解析")
    p(doc, "解析头部计数与问题段，名称解析支持压缩指针（带跳转次数上限，防止指针自环），应答段提取 A/AAAA/CNAME，"
           "并统计最长标签长度用于隧道判定。")

    h2(doc, "3.4  加密流量识别")
    p(doc, "这是“不解密也能判断”的核心。设计上分两步：先算**元数据特征**（每条流可观察的量），再按权重**加权评分**。")
    table(doc, ["标签", "判定依据", "权重", "含义"], [
        ["ECH", "ClientHello 含 0xfe0d / 0xffce 扩展", "5", "SNI 被加密，审查规避特征"],
        ["TLS_IN_TLS", "非 TLS 载荷的偏移 >0 处解析出内层 ClientHello", "6", "隧道内再套 TLS（封装式握手）"],
        ["HIGH_ENTROPY", "非 TLS/HTTP/DNS 载荷平均熵 > 7.5 bit/B", "5", "未知协议加密隧道（SS/VMess 一类）"],
        ["FRAG_HELLO", "4 + 握手长度 > 单条记录长度", "4", "握手跨记录分片，规避型代理常见"],
        ["TINY_RECORDS", "TLS 记录 ≥10 条且过半 ≤16 字节", "3", "混淆/填充类代理"],
        ["DOH", "SNI 命中已知 DoH 服务清单", "3", "加密 DNS，绕过本地审计"],
        ["NO_SNI", "握手无 SNI 且未分片", "2", "直连 IP 或刻意隐藏域名"],
        ["NONSTD_PORT", "TLS 运行在非标准端口", "1", "弱特征，仅作辅助"],
        ["GREASE", "套件/扩展含 GREASE 值", "0", "主流浏览器行为，仅记录不评分"],
        ["PROXY_SUSPECT", "总分 ≥ 8", "—", "综合判定为疑似代理/隧道"],
    ], widths=[2.8, 6.6, 1.4, 4.6], cap="表 3-3  加密流量标签与权重", size=9, center_cols=[0, 2])
    callout(doc, "评分公式：score = Σ(命中标签权重)，阈值 8 触发 PROXY_SUSPECT 与高危告警。"
                 "每次只在该包“首次出现某标签”时生成一条可读结论，避免同一特征刷屏。")
    p(doc, "JA4 的计算按 FoxIO 规范：`t13d1516h2_<排序套件哈希>_<排序扩展+签名算法哈希>`。"
           "首段由协议(t)、版本(13)、SNI 类型(d/i)、套件数、扩展数、ALPN 首末字符组成；"
           "后两段分别是排序后套件列表与排序后扩展列表（含签名算法）的 SHA-256 前 12 位。GREASE 值参与展示但不参与哈希。")

    h2(doc, "3.5  聚合与告警")
    p(doc, "聚合层由三个独立组件组成，都在采集线程内同步更新，读取时取快照，避免锁竞争。")
    table(doc, ["组件", "结构", "关键设计"], [
        ["Stats", "协议/应用/域名/指纹/标签分布 + 120 秒环形序列", "每项键数上限 6000；速率用 5 秒窗口计算；snapshot() 与 update() 同一把锁"],
        ["Flows", "五元组 LRU 表（上限 8000）", "双向计数、TCP 状态机（SYN/SYN-ACK/EST/FIN/RST）、超时淘汰 180 秒"],
        ["Alerts", "规则引擎 + 最近 500 条环形缓冲", "每条规则有独立冷却时间；状态表定期做上限保护；同一流不重复触发"],
    ], widths=[2.2, 6.4, 6.8], cap="表 3-4  聚合层组件", size=9, center_cols=[0])

    h2(doc, "3.6  模糊查询引擎")
    p(doc, "查询引擎分三步：词法/语法分析生成条件组（OR 组的列表，组内 AND）→ 逐包求值并给出相似度得分 → 排序取前 N。"
           "为了性能，一条报文的检索字符串（haystack）与载荷 ASCII 视图只构建一次，供同一次查询的多个条件复用。")
    table(doc, ["语法", "含义", "示例"], [
        ["keyword", "在 haystack（摘要/协议/应用/IP/端口/域名/UA/凭据/载荷 ASCII）中做子串匹配", "GET /admin"],
        ["\"a b\"", "带空格的字面串", "\"GET /index.html\""],
        ["~\"...\"", "相似度匹配（三元组重叠系数 ≥ 0.6）", "~\"GET /admin/login\""],
        ["re:\"...\"", "正则（不区分大小写，长度上限 256）", "re:\"password=\\d+\""],
        ["hex:16 03 ?? 01", "十六进制掩码匹配（?? 任意字节）", "hex:16 03 01"],
        ["ip:10.0.0.0/24", "CIDR，支持 /0~/32；也支持 ip:10.0.0.*", "ip:10.0.0.0/8"],
        ["host:*.a.com", "域名通配（Host/SNI/DNS 名），无通配时按后缀匹配", "host:*.demo-lab.test"],
        ["port / proto / app / flags", "端口、协议、应用、TCP 标志", "app:TLS -port:80"],
        ["len>1000 / entropy>7.2", "数值比较（>、<、=）", "entropy>7.5"],
        ["-term", "取反", "-proto:TCP"],
        ["a or b / a \\| b", "或分组", "port:53 or port:5353"],
    ], widths=[4.4, 6.6, 4.4], cap="表 3-5  查询语法", size=9, center_cols=[0])

    h2(doc, "3.7  Web 服务层")
    p(doc, "WebServer 自己实现 HTTP/1.1：一次连接处理一个请求（`Connection: close`），请求行 + 头部上限 64 KB，"
           "请求体上限 1 MB；静态资源按扩展名给 Content-Type，并做路径规范化与目录穿越校验。"
           "WebSocket 走 RFC6455 标准握手（Sec-WebSocket-Accept = Base64(SHA1(key + GUID))），支持掩码、分片与 ping/pong。")
    table(doc, ["路由", "方法", "作用", "备注"], [
        ["/", "GET", "返回 index.html", "静态资源根目录 web/"],
        ["/api/health", "GET", "健康检查", "返回 ok"],
        ["/api/status", "GET", "运行状态", "模式、源、计数、错误、速率"],
        ["/api/overview", "GET", "首屏聚合", "status + stats + flows(80) + alerts + interfaces"],
        ["/api/packets", "GET", "报文列表", "limit≤2000，支持 q / proto 过滤"],
        ["/api/packet", "GET", "报文详情", "含 Hex Dump，no 不存在返回 404"],
        ["/api/flows", "GET", "会话表", "limit≤2000"],
        ["/api/stats", "GET", "统计快照", "分布 + 60 点序列"],
        ["/api/query", "GET", "模糊查询", "q 表达式 + limit≤2000"],
        ["/api/offense", "GET", "攻击侧模块状态", "含状态/工具/输出尾部"],
        ["/api/offense/start", "POST", "启动攻击侧模块", "返回 pid 与命令行，动作写审计"],
        ["/api/offense/stop", "POST", "停止模块", "回收进程树"],
        ["/api/offense/plan", "POST", "生成命令清单", "只规划不执行"],
        ["/api/analysis", "GET", "预分析", "no=报文号 或 flow=流键；返回结论/依据/相关报文/ATT&CK/建议"],
        ["/api/alerts", "GET", "告警列表", "limit≤1000"],
        ["/api/interfaces", "GET", "网卡列表", "10 秒缓存，避免反复调 dumpcap"],
        ["/api/start", "POST", "启动采集", "mode=demo/live/file"],
        ["/api/stop", "POST", "停止采集", "写操作强制 POST，否则 405"],
        ["/api/clear", "POST", "清空数据", "重置状态与统计"],
        ["/api/sample", "GET", "生成测试 pcap", "写入 samples/demo.pcap（测试/回归用）"],
        ["/api/upload", "POST", "上传 pcap/pcapng", "请求体为文件字节（≤256 MB），落盘 data/uploads 并返回路径"],
        ["/ws", "GET(Upgrade)", "WebSocket", "推送 packets / alert / tick"],
    ], widths=[3.6, 2.4, 4.2, 5.2], cap="表 3-6  HTTP 接口", size=8.5, center_cols=[0, 1])

    h2(doc, "3.8  前端应用")
    p(doc, "前端是单页应用：左侧导航切换 10 个视图，顶部是数据源与 BPF 控制条，右侧是实时 KPI。"
           "数据来源分三条：首屏 `/api/overview` 一次性拉全量、定时 ticker 拉统计、WebSocket 增量推送报文与告警。")
    table(doc, ["视图", "内容", "刷新方式"], [
        ["总览仪表盘", "KPI、60 秒吞吐曲线（Canvas）、应用分布、Top Talker、最近告警", "1 秒 tick"],
        ["数据包检测", "报文表格 + 过滤 + 详情抽屉（各层字段、DPI 结论、Hex Dump）", "WebSocket 增量"],
        ["会话流表", "五元组会话、字节数、TCP 状态", "2.5 秒"],
        ["深度包检测", "HTTP Host / TLS SNI / DNS / JA3 / JA4 / 标签 / 凭据", "1 秒 tick"],
        ["模糊查询", "表达式输入 + 示例 + 结果（得分与匹配原因）", "手动执行"],
        ["安全告警", "按级别筛选的告警卡片", "1 秒 tick"],
        ["使用说明", "能力、模式、DPI 依据、加密流量方法、项目结构", "静态"],
    ], widths=[3.0, 8.4, 4.0], cap="表 3-7  前端视图", size=9, center_cols=[0])
    p(doc, "为控制 DOM 数量，报文表最多渲染 300 行、缓冲最多保留 3000 条；深链 `#q=表达式` 与 `#v=页面` 让演示可以一键到位。")

    h2(doc, "3.10  指纹库与环境基线")
    p(doc, "两件事解决“新”的问题：**这个客户端是谁**（JA4 指纹库）与**这个目的地见没见过**（环境基线）。")
    table(doc, ["组件", "数据结构", "判据 / 阈值", "输出"], [
        ["Ja4Db", "已知条目（模式|哈希|产品|类别）", "完整哈希 92 分 / 精确 a 段 72 / 通配 48；未命中只解读结构",
         "tls.client / tls.clientKind / tls.ja4Summary"],
        ["Baseline", "三张表：目的地、域名后缀、JA4；每条含 firstSeen/lastSeen/hits（各 ≤20000）",
         "预热 40 报文 + 1.5 秒（或 60 秒封顶）", "env.newDest / env.newSni / env.newJa4 → 三条告警"],
        ["时间衰减", "w = exp(−(now−lastSeen)/τ)，τ 默认 7 天（-Dnetdpi.baseline.tauMs）",
         "w<0.05 视为淡出、重现按新处理；w<0.01 保存时清理", "resurfaced 标记：旧 C2 复活能被识别"],
        ["持久化", "data/baseline.tsv（kind / key / firstSeen / lastSeen / hits）",
         "每 15 秒守护线程落盘 + 采集结束 + stop() 时落盘", "重启后基线不丢（实测第二轮 NEW_DESTINATION 4→0）"],
    ], widths=[2.2, 5.6, 5.4, 4.4], cap="表 3-9  指纹库与基线", size=8.5, center_cols=[0])
    p(doc, "基线只把“服务端方向”的目的地入库（目的端口 ≥32768 视为应答包丢弃），避免本机临时端口污染；"
           "预热期间只学习不判定。持久化用 TSV 而不是 JSON：零依赖、可 diff、可人工修，"
           "JSON 只在服务端有 writer 没有 parser。")

    h2(doc, "3.12  性能要点与优化结论")
    table(doc, ["要点", "做法", "收益"], [
        ["快路径零分配", "应答包且无 SNI/JA4 直接返回共享 NONE；非新事件不构造 Result", "基线开销从 55% 降到 20%"],
        ["淡出判定去 exp", "exp(−age/τ)<0.05 等价于 age>τ·ln20，热路径只做比较", "每包省 3 次 Math.exp"],
        ["正则缓存", "JA4 通配模式按 pattern 缓存 Pattern", "每个 ClientHello 省一次正则编译"],
        ["公共后缀表", "co.uk / com.cn 等取三段", "域名归并不再错到二级后缀"],
        ["脏标记落盘", "无新观测不重写文件；载入时按权重清理", "20k 条目也不会每 15 秒全量重写"],
        ["进程句柄回收", "running() 中 removeIf 掉已退出进程", "长跑不泄漏 Process 引用"],
    ], widths=[3.2, 7.6, 4.6], cap="表 3-11  性能与健壮性要点", size=9, center_cols=[0])

    h2(doc, "3.11  攻击侧模块")
    p(doc, "`com.netdpi.offense` 提供 9 个可执行模块，分两类、共用同一套接口与审计，默认启用（--no-offense 关闭）：")
    table(doc, ["类型", "模块", "实现方式", "依赖"], [
        ["纯 Java 内置", "TCP 连接扫描 tcp-scan", "多端口表达式、默认 32 线程并发；open 端口读 banner 或发 HEAD 取 Server 头；连上但无响应记为 open? 并提示代理接管", "无"],
        ["纯 Java 内置", "HTTP 请求重放 http-replay", "从 pcap 提取明文请求，按 Host 重建连接并写入", "无"],
        ["纯 Java 内置", "ECH 主动探测 ech-probe", "差分发 plain / 带 ECH 扩展的 ClientHello；有配置时用 HPKE 封装内层", "无"],
        ["纯 Java 内置", "DNS 隧道模拟 dns-tunnel", "手写 DNS 报文，向指定解析器发长随机子域查询", "无"],
        ["纯 Java 内置", "定向/会话重放 flow-http", "重发选中报文的请求；b64list 按序发整条会话并维护 Cookie 罐，响应支持 chunked", "无"],
        ["外部工具封装", "报文重放 packet-replay", "tcpreplay 按速率重放指定 pcap", "tcpreplay"],
        ["外部工具封装", "ARP 中间人 arp-mitm", "arpspoof / bettercap 双向欺骗", "arpspoof 等"],
        ["外部工具封装", "DNS 应答伪造 dns-spoof", "dnsspoof + 临时 hosts 文件", "dnsspoof"],
        ["外部工具封装", "Wi-Fi 握手采集 wifi-handshake", "airodump-ng 抓握手到 cap 文件", "aircrack-ng"],
    ], widths=[2.6, 4.0, 6.6, 2.2], cap="表 3-10  攻击侧模块清单", size=9, center_cols=[0, 3])
    p(doc, "纯 Java 模块继承 `JavaModule`（守护线程 + 停止标志 + 200 行环形缓冲），外部工具模块继承 `ProcessModule`"
           "（启动子进程、采集输出、回收进程）。两者对外表现一致，界面与 API 不需要区分。")
    table(doc, ["要点", "实现"], [
        ["状态不写死", "unavailable（工具不在）/ ready / running / stopped，全部由运行时判定；ENABLED 由 -Dnetdpi.offense 控制（默认开）"],
        ["参数化目标", "tcp-scan 默认 127.0.0.1（端口 1-200、80ms、32 线程），http-replay 默认 samples/demo.pcap，dns-tunnel 默认 127.0.0.1:53，避免误打外部目标"],
        ["工具可覆盖", "-Dnetdpi.tool.<模块id>=路径；Windows 的 .bat/.cmd 自动用 cmd /c 包装"],
        ["生命周期", "start 返回 pid 或“已启动”；stop 先停止线程/销毁子进程再回收，输出进 200 行环形缓冲"],
        ["审计", "每次 start/stop 追加 data/offense-audit.log（时间 / 模块 / 动作 / 参数或命令行）"],
        ["接口", "GET /api/offense；POST /api/offense/plan|start|stop；界面「使用说明」页可直接点"],
        ["可替换性", "外部工具模块换实现只覆写 launch()；纯 Java 模块只覆写 run()，接口与 UI 不变"],
        ["输出联动", "模块每行输出过 FindingsBridge：可达目标→RECON_FINDING，模板命中→VULN_FINDING，认证材料→CRED_CAPTURE，"
                    "与规则告警同列并可展开预分析"],
        ["防洪峰", "按「规则+主机+端口」去重；同分钟同类超 20 条只发一条 *_BURST 聚合，避免扫描把告警列表刷满"],
        ["长期跑", "环形缓冲默认 400 行（可调），溢出计 dropped；timeoutSec 到点自动 stop 并写 timeout 审计"],
        ["可观测", "info() 暴露 lines / dropped / elapsedMs / progress / startedAt，界面能判断在跑/被截断/已完成"],
    ], widths=[3.0, 12.4], cap="表 3-11  攻击侧模块设计", size=9, center_cols=[0])

    h2(doc, "3.13  网页终端与设置")
    p(doc, "终端把「攻击侧不必回命令行」做成默认能力：页面里一个 WebSocket 连到本地 shell，命令写审计，"
           "并可对访问来源、口令、空闲时间做约束。设置页承载 ECHConfig 与终端参数，落盘 data/settings.json。")
    table(doc, ["层", "实现", "失败时的行为"], [
        ["白名单", "terminalAllow（CIDR 列表，默认回环）", "升级前直接 403，审计 [denied]"],
        ["口令", "terminalToken（首次访问生成 24 字节随机 hex），WS 首帧 {t:auth}，常数时间比较",
         "计失败次数，3 秒窗口内可重试"],
        ["失败锁定", "同 IP 连续 5 次错误", "锁 5 分钟，连接返回 429，审计 [locked]"],
        ["认证窗口", "terminalAuthSec（默认 30s，5–300 可调）", "超时断开并审计 [auth-timeout]"],
        ["空闲回收", "terminalIdleSec（默认 600s），每 30 秒检查", "关闭 shell，审计 [idle-close]"],
        ["生命周期", "close() 先 destroy 子进程（cmd 拉起的 java/python）再 destroy 父进程", "不留孤儿进程"],
        ["编码", "Windows 用 GBK（cmd 默认代码页）、Linux 用 UTF-8；读侧按字节缓冲再解码", "中文命令不再乱码或触发 More?"],
        ["审计", "data/terminal-audit.log：事件带 IP 与原因，命令行单独成行", "可直接作为操作凭据"],
    ], widths=[2.4, 8.6, 5.6], cap="表 3-12  终端鉴权与生命周期", size=8.5, center_cols=[0])
    table(doc, ["设置项", "默认", "作用"], [
        ["echConfig", "空", "ECHConfigList（base64），ech-probe 未显式传参时自动采用"],
        ["dnsSpoofIp", "10.0.0.1", "「DNS 投毒」动作伪造的应答地址"],
        ["terminalToken", "自动生成", "终端口令；页面可重新生成，旧口令立即失效"],
        ["terminalAllow", "127.0.0.1/32,::1/128", "终端白名单（CIDR，逗号分隔）"],
        ["terminalIdleSec / terminalAuthSec", "600 / 30", "空闲回收与认证窗口"],
    ], widths=[3.6, 3.4, 9.6], cap="表 3-13  设置项", size=8.5, center_cols=[0])
    p(doc, "设置存服务端而不是 localStorage：ECH 探测由后端发起，配置必须后端可读；也避免把可能带隐私含义的值写进浏览器存储。")

    h2(doc, "3.14  扫描画像")
    p(doc, "扫描画像回答「这次扫描像什么」：把一次扫描的计数关系固化成一条记录，供回溯与对比，而不是只看最后一行 open=N。")
    table(doc, ["判定", "条件", "含义 / 后续动作"], [
        ["proxy-intercepted", "uncertain == total", "全都「连上但无响应」，多为代理或中间设备接管；提示结论不可信，换直连网络复核"],
        ["all-filtered", "open == 0 且 uncertain == 0", "全部未连上：过滤、防火墙拦 SYN 或目标不存在"],
        ["service-discovery", "open/total ≤ 20%", "少量端口开放，像正常的服务探测"],
        ["open-heavy", "open/total > 50%", "开放过半，更像服务主机而不是扫描行为"],
        ["broad-scan", "total ≥ 100 且开放很少", "大范围、低命中，典型端口扫描"],
    ], widths=[3.4, 4.2, 9.0], cap="表 3-14  扫描画像判定规则", size=8.5, center_cols=[0])
    table(doc, ["项", "实现"], [
        ["数据结构", "ScanProfile.Result：ts / target / ports / total / open / uncertain / closed / timeout / verdict / elapsedMs / openList"],
        ["落盘", "data/scan-profiles.tsv，一行一次扫描；超过 500 行只保留最近 300 行，避免长跑无界增长"],
        ["入口", "tcp-scan 结束时自动记录并在输出里打印判定；不依赖界面"],
        ["接口", "GET /api/scan-profiles?limit=20（上限 200），按时间倒序"],
        ["界面", "攻击侧页「扫描画像（最近 20 次端口扫描）」表格，判定用 chip 区分严重度"],
        ["与检测侧关系", "画像是「我方主动扫描」的记录，不写检测告警；与 PORT_SCAN 告警并列时可对照「谁在扫」与「我方扫了什么」"],
    ], widths=[3.0, 12.4], cap="表 3-15  扫描画像实现", size=8.5, center_cols=[0])

    h2(doc, "3.9  预分析引擎")
    p(doc, "预分析把“命中一条规则”升级成“一份能自证的分析”。它不调用任何模型、不联网，而是用规则知识库 + 真实观测字段拼装结论，"
           "因此离线可用、结论可复现，且每条依据都能落到具体报文序号。")
    table(doc, ["字段", "内容", "来源"], [
        ["结论 verdict", "一句话说明“谁对谁做了什么”，数值全部来自观测", "规则模板 + 报文/流统计"],
        ["置信度 confidence", "规则基线 + 证据强度（关联报文数、字段一致性），并解释每一项正向因子", "规则基线表 + 证据计数"],
        ["判定依据 evidence", "规则命中、触发报文、DPI 字段、报文结论、关联报文时间跨度", "PacketRecord / dpi / findings"],
        ["相关报文 related", "同流 ±30 秒内的报文；扫描类补同源其它目标端口，最多 14 条", "环形缓冲快照"],
        ["时间线 timeline", "按秒聚合的报文数量与涉及的应用", "相关报文"],
        ["资产与指标 iocs", "IP、域名（Host/SNI/DNS）、UA、JA4、端口、脱敏凭据", "dpi 字段"],
        ["可能手法 mitre", "ATT&CK 技术与战术（如 T1046 / T1572 / T1578.003）", "规则知识库"],
        ["建议核查 nextSteps", "可直接执行的下一步，含 tcpdump 过滤与指纹查表", "规则知识库"],
        ["误报可能 / 影响面", "明确哪些正常场景也会触发，以及最坏后果", "规则知识库"],
    ], widths=[3.2, 7.4, 5.0], cap="表 3-8  预分析输出的字段", size=9, center_cols=[0])
    p(doc, "知识库覆盖 12 条告警规则；未命中规则的报文则走“DPI 视角”的分析分支：按 enc.labels（ECH/TLS_IN_TLS/高熵/分片…）、"
           "应用层协议与指纹生成结论与建议，并给出 55 分起的置信度，标签越多分越高。")
    p(doc, "所有输出都可一键转为 Markdown（含依据与建议），便于直接贴进工单或分析记录。")

    # ------------------------------------------------------------------ 4
    h1(doc, "4  数据模型")
    h2(doc, "4.1  PacketRecord")
    p(doc, "PacketRecord 是全系统唯一的数据载体：解码层填基础字段，DPI 层追加应用层结论，聚合层只读。")
    table(doc, ["字段", "类型", "含义"], [
        ["no / tsNanos", "long", "序号与纳秒时间戳"],
        ["src / dst / sport / dport", "String / int", "五元组（协议另存）"],
        ["proto", "String", "TCP / UDP / ICMP / ARP / IPv6 等"],
        ["tcpFlags / seq / ack / win", "String / long / int", "TCP 控制信息"],
        ["payload / payloadLen / capLen / origLen", "byte[] / int", "载荷副本与长度（原始/捕获）"],
        ["linkType / vlan", "int", "链路类型与 VLAN 标签"],
        ["app / info / verdict", "String", "应用层协议、摘要、风险标记"],
        ["dpi", "Map<String,Object>", "结构化字段：http.host、tls.sni、tls.ja4、enc.score…"],
        ["findings", "List<String>", "人类可读的结论列表（详情页逐条显示）"],
        ["credential", "String", "明文凭据（若有）"],
        ["entropy()", "double", "懒计算的载荷熵，多处复用只算一次"],
    ], widths=[5.4, 3.0, 7.0], cap="表 4-1  PacketRecord 主要字段", size=9)

    h2(doc, "4.2  流状态与加密统计")
    table(doc, ["结构", "字段", "说明"], [
        ["FlowState", "up / down 重组器、upHttp / downHttp、tlsHead / tlsServerHead", "各方向独立，避免互相干扰"],
        ["FlowState", "clientIp/clientPort/serverIp/serverPort、tlsSeen、tlsServerParsed", "方向与握手进度"],
        ["FlowState", "clientHello / serverHello、app / host / sni / ja3", "解析结果缓存，后续包直接复用"],
        ["EncStats", "entropySum / entropyN", "平均熵（用于 HIGH_ENTROPY）"],
        ["EncStats", "records / tinyRecords", "TLS 记录总数与小记录数"],
        ["EncStats", "tlsInTls / tlsInTlsDetail", "封装式握手判定与偏移说明"],
        ["EncStats", "score / labels / announced", "评分、标签串、已播报标签集合"],
    ], widths=[2.6, 7.4, 5.4], cap="表 4-2  流状态与加密统计", size=9, center_cols=[0])

    h2(doc, "4.3  会话与告警")
    table(doc, ["结构", "字段", "说明"], [
        ["Flow（会话）", "a/b 端点、app、host、upBytes/downBytes、packets、tcpState、firstMs/lastMs", "按五元组聚合并双向统计"],
        ["Alert", "ts、severity、rule、title、detail、src/dst、flowKey、packetNo", "可定位到具体报文"],
        ["Alert 规则", "PORT_SCAN、SYN_FLOOD、ICMP_FLOOD、DNS_TUNNEL、CLEARTEXT_CRED、TRAFFIC_SPIKE、HIGH_ENTROPY_TRAFFIC、ENCAPSULATED_TLS、FRAGMENTED_HELLO、ECH_ESNI、DOH_TRAFFIC、KEYWORD_HIT", "16 条内置规则，冷却时间 15~60 秒"],
    ], widths=[2.4, 8.6, 4.4], cap="表 4-3  会话与告警", size=9, center_cols=[0])

    h2(doc, "4.4  TLS 握手信息")
    p(doc, "Tls.Info 是 ClientHello/ServerHello 的解析结果，字段较多但都是“直接读出来的值”，不做推测：")
    table(doc, ["字段", "来源", "用途"], [
        ["sni", "server_name 扩展", "域名展示、DoH 判定、host 查询"],
        ["alpn", "ALPN 扩展", "判断 h2 / http1.1 / 其他"],
        ["supportedVersions / clientVersion", "supported_versions 扩展 / 记录版本", "版本兼容性展示"],
        ["cipherCount / cipher", "套件列表 / ServerHello 选中套件", "指纹与协商结果"],
        ["extOrder / extIds / groupIds / sigAlgs", "扩展链与 supported_groups / signature_algorithms", "JA3、JA4 计算"],
        ["ech / grease / fragmented", "ECH 扩展、GREASE 值、握手长度与记录长度比较", "加密流量标签"],
        ["ja3 / ja4 / ja4a", "上述字段派生", "客户端指纹展示与统计"],
        ["error", "解析异常信息", "不吞异常：解析失败时如实标注"],
    ], widths=[4.4, 5.8, 5.2], cap="表 4-4  TLS 解析结果字段", size=9)

    # ------------------------------------------------------------------ 5
    h1(doc, "5  运行视图")
    h2(doc, "5.1  线程模型")
    figure(doc, os.path.join(ASSETS, "threads.png"), "图 5-1  线程模型与共享状态", 15.4)
    p(doc, "基线状态只有 4 个线程（main、engine-worker、http-accept、broadcast-ticker）；每接入一个浏览器标签，"
           "额外增加 2 个线程（WS 读写）。所有跨线程共享的结构都限定在一处同步边界内，避免锁顺序问题。")

    h2(doc, "5.2  内存边界")
    table(doc, ["结构", "上限", "超限策略"], [
        ["DPI 流状态 states", "6000 条", "LRU 淘汰"],
        ["会话表 Flows", "8000 条", "LRU 淘汰 + 180 秒空闲清理"],
        ["报文环形缓冲", "4000 条（可配置）", "丢弃最旧，计 dropped"],
        ["每条流 HTTP 报文头", "32 KB", "解析后缩容到 512 B；超限则该方向停止解析"],
        ["每条流 TLS 握手缓冲", "16 KB 记录 + 5 B", "记录长度非法则重置"],
        ["重组待补片段", "512 KB", "超限清空该方向"],
        ["统计维度键数", "6000 / 维度", "不再登记新键"],
        ["告警状态表", "4096 / 8192", "每 256 包检查一次，超限清空"],
        ["告警缓冲", "500 条", "丢弃最旧"],
        ["WS 每客户端队列", "3000 条", "丢弃积压，绝不反压采集线程"],
        ["请求体", "1 MB", "超出按空体处理"],
    ], widths=[5.0, 3.8, 6.6], cap="表 5-1  内存边界与淘汰策略", size=9)

    h2(doc, "5.3  生命周期与状态机")
    table(doc, ["状态", "进入条件", "界面表现"], [
        ["初始化", "进程启动", "页面显示“已连接 · 未抓包”"],
        ["抓包中", "start 成功", "开始按钮禁用，KPI 滚动"],
        ["已停止", "用户点击停止", "状态“已停止”，可重新开始"],
        ["回放完成", "文件读到 EOF", "状态“回放完成”，保留结果"],
        ["异常", "数据源或解析抛错（非主动停止）", "提示条显示错误原因，并保留 lastError"],
    ], widths=[2.6, 7.4, 5.4], cap="表 5-2  运行状态机", size=9, center_cols=[0])
    p(doc, "主动停止与异常的区别很关键：停止时先置 stopping 标志再关闭数据源，因此关闭引发的 IO 异常不会被记成故障；"
           "而真正的抓包权限错误、文件不存在等异常会带出原始 stderr 文本，便于排查。")

    # ------------------------------------------------------------------ 6
    h1(doc, "6  关键流程")
    h2(doc, "6.1  单包处理流水线")
    figure(doc, os.path.join(ASSETS, "pipeline.png"), "图 6-1  单包处理流水线与有界缓冲", 15.4)
    p(doc, "一个包从进入 JVM 到出现在浏览器上，依次经过：解码（字段+载荷副本）→ 按流取状态 → 重组与 L7 解析 → "
           "加密统计与标签 → 统计/会话/告警更新 → 入环形缓冲 → WS 推送。任何一步抛异常都只影响当前包。")

    h2(doc, "6.2  TCP 重组与 HTTP keep-alive")
    code(doc, "客户端                         重组器                       Http 状态机\n"
              "  ├─ SYN(seq=1000) ───────────► syn(1000) ── nextSeq=1001 ──► reset()\n"
              "  ├─ PSH seq=1001 \"GET ...\" ──► 交付 [1001..] ─────────────► 累积头部\n"
              "  │                                                  找到 \\r\\n\\r\\n → msgCount++\n"
              "  ├─ PSH seq=1058 \"Host...\" ──► 交付（若乱序则先暂存）\n"
              "  └─ 第二请求同一连接 ─────────► 继续交付 ────────────────► msgCount++ → 新消息\n")
    p(doc, "关键点有三个：SYN 占一个序号；乱序片段先入待补表，等缺口补齐再按序交付；重传片段（序号小于 nextSeq）直接丢弃，"
           "避免同一条请求被识别两次。")

    h2(doc, "6.3  TLS 握手解析与 JA4")
    code(doc, "记录层: 16 03 01 <len:2> | 握手: 01 <helloLen:3> <version:2> <random:32> <sidLen> <sid>\n"
              "        <套件数:2> <套件...> <压缩数:1> <压缩...> <扩展长度:2> <扩展链>\n"
              "扩展链: 0000=SNI  0010=ALPN  002b=supported_versions  000a=groups\n"
              "        000d=sigalgs  0023=session_ticket   fe0d=ECH   ffce=旧 ESNI\n"
              "JA4  : t13d1516h2_<sha256(排序套件)[:12]>_<sha256(排序扩展+sigalgs)[:12]>\n"
              "       首段: t=TCP 13=TLS1.3 d/i=有/无 SNI 15=套件数 16=扩展数 h2=ALPN\n")
    p(doc, "分片判定：若 `4 + helloLen > recordLen`，说明握手跨了多条记录，置 FRAG_HELLO 并照常解析（能解出多少算多少，"
           "解不出的字段如实标空）。这既避免误判，也保留了“分片”这个规避特征。")

    h2(doc, "6.4  DNS 解析")
    p(doc, "DNS 名称解析用游标循环：读到长度字节为 0 结束；高位为 1 表示压缩指针，跳到指针位置继续读，"
           "并限制跳转次数（20 次）与总长度（255 字节）。这样既能还原压缩域名，也不会被自环指针卡死。"
           "查询名长度 > 45 或最长标签 ≥ 32 时判为疑似 DNS 隧道。")

    h2(doc, "6.5  告警判定")
    p(doc, "告警引擎在每条报文上跑一遍规则，命中即生成 Alert（带 flowKey 与 packetNo），并对同一规则做冷却，"
           "避免刷屏。规则状态表都设了上限，长时间运行不会因随机源地址而无限增长。")
    table(doc, ["规则", "触发条件", "级别", "冷却"], [
        ["PORT_SCAN", "10 秒内同一来源探测 ≥8 个不同端口", "高", "30 s"],
        ["SYN_FLOOD", "5 秒内 SYN ≥100", "高", "30 s"],
        ["ICMP_FLOOD", "5 秒内 ICMP ≥100", "中", "30 s"],
        ["DNS_TUNNEL", "查询名超长或标签超长", "高", "60 s"],
        ["CLEARTEXT_CRED", "出现明文凭据", "高", "15 s"],
        ["ENCAPSULATED_TLS", "检测到内层 ClientHello", "高", "30 s"],
        ["ECH_ESNI", "握手含 ECH 扩展", "中", "60 s"],
        ["HIGH_ENTROPY_TRAFFIC", "未知协议熵 > 7.5", "中", "60 s"],
        ["FRAGMENTED_HELLO", "握手跨记录", "中", "60 s"],
        ["DOH_TRAFFIC", "SNI 为已知 DoH 服务", "中", "60 s"],
        ["KEYWORD_HIT", "关键字命中 Host/URI/UA/SNI/DNS", "中", "60 s"],
    ], widths=[3.8, 6.6, 1.4, 1.6], cap="表 6-1  主要告警规则（节选）", size=8.5, center_cols=[0, 2, 3])

    # ------------------------------------------------------------------ 7
    h1(doc, "7  接口设计")
    h2(doc, "7.1  REST API")
    p(doc, "所有接口返回 JSON；错误统一为 `{\"error\":\"...\"}` 加非 200 状态码（400/404/405/500）。写操作只接受 POST。")
    code(doc, "GET /api/packets?limit=50&q=admin&proto=TCP\n"
              "[{\"no\":606,\"ts\":1795943816807,\"proto\":\"TCP\",\"app\":\"TLS\",\"src\":\"10.0.0.66\",\n"
              "  \"sport\":49502,\"dst\":\"93.184.216.34\",\"dport\":443,\"len\":228,\n"
              "  \"info\":\"TLS ClientHello SNI=secure.demo-lab.test [TLS1.3]\",\n"
              "  \"dpi\":{\"tls.sni\":\"secure.demo-lab.test\",\"tls.ja4\":\"t13d...\",\"enc.score\":0}}]\n"
              "\n"
              "POST /api/start      {\"mode\":\"live\",\"iface\":\"15\",\"filter\":\"tcp port 443\"}\n"
              "→ {\"running\":true,\"mode\":\"live\",\"status\":\"抓包中\",\"errors\":0,...}\n"
              "\n"
              "GET /api/query?q=~%22GET%20/admin%22&limit=50\n"
              "→ {\"total\":4,\"tokens\":[\"相似 ~\\\"GET /admin\\\"\"],\n"
              "   \"hits\":[{\"no\":964,\"score\":1.0,\"why\":\"相似 ~\\\"GET /admin\\\"\",...}]}")

    h2(doc, "7.2  WebSocket 协议")
    table(doc, ["消息类型", "载荷", "频率"], [
        ["packets", "`{\"t\":\"packets\",\"d\":[报文对象…]}` 增量报文（每批最多 40 条）", "有包即推"],
        ["alert", "`{\"t\":\"alert\",\"d\":{...}}` 单条告警", "命中即推"],
        ["tick", "`{\"t\":\"tick\",\"d\":{\"status\":{…},\"stats\":{…}}}` 状态与统计快照", "1 秒"],
    ], widths=[2.6, 10.4, 2.4], cap="表 7-1  WebSocket 消息", size=9, center_cols=[0, 2])
    p(doc, "服务端只推送，不处理客户端消息（收到的帧仅用于维持连接与 pong）。每个客户端有独立有界队列与写线程，"
           "慢客户端只会丢自己的积压，不影响采集线程。")

    h2(doc, "7.3  静态资源与页面路由")
    p(doc, "静态资源从 `web/` 目录读取，按扩展名映射 MIME（html/css/js/svg/png/ico）；路径先 URL 解码再规范化，"
           "凡包含 `..` 或解析后不在 `web/` 下的一律 404。页面切换完全在前端完成，服务端只提供 `/` 与静态文件。")

    # ------------------------------------------------------------------ 8
    h1(doc, "8  部署视图")
    h2(doc, "8.1  双平台目录结构")
    figure(doc, os.path.join(ASSETS, "deploy.png"), "图 8-1  双平台部署视图", 15.4)
    p(doc, "源码与前端只有一份（`src/`、`web/`），两个平台目录只放脚本与编译产物。这样做的好处是：修一个 bug 只改一处，"
           "不会出现“Windows 版能跑、Linux 版没同步”的情况；同时每个平台目录又能独立编译运行，便于分别提交与演示。")

    h2(doc, "8.2  权限与依赖")
    table(doc, ["平台", "运行前提", "实时抓包前提", "脚本"], [
        ["Windows 10/11", "JDK 17+（PATH 中有 java/javac）", "管理员 + Npcap（Wireshark 自带）", "build.bat / run.bat / run-live.bat / run-file.bat / test.bat"],
        ["Linux / macOS", "JDK 17+", "root 或 `setcap cap_net_raw,cap_net_admin+eip $(which dumpcap)`", "build.sh / run.sh / run-live.sh / run-file.sh / test.sh"],
    ], widths=[2.8, 5.0, 4.4, 3.2], cap="表 8-1  平台要求", size=9, center_cols=[0])

    h2(doc, "8.3  网络与端口")
    bullets(doc, [
        "默认监听 `127.0.0.1:8770`，只允许本机访问；需要局域网演示时用 `--host 0.0.0.0`。",
        "端口被占用时自动顺延（最多 +20），并把实际地址打印到控制台。",
        "程序不访问外网，前端不加载 CDN；机房断网不影响使用。",
    ])

    # ------------------------------------------------------------------ 9
    h1(doc, "9  非功能设计")
    h2(doc, "9.1  性能设计")
    table(doc, ["措施", "效果"], [
        ["熵只算一次并缓存", "同一包在标签判定与 findings 两处复用，省一次 256 桶统计"],
        ["HTTP 头部字节缓冲 + 增量扫描", "去掉每字节 String 分配与 O(n²) 重扫，畸形长头不再拖慢流水线"],
        ["查询上下文复用", "一次查询内 haystack / ASCII 视图只构建一次"],
        ["单线程串行解析", "无锁竞争、缓存友好；实测 43 750 包/秒（22.9 µs/包）"],
        ["接口列表缓存 10 秒", "避免每次打开页面都调 dumpcap -D"],
        ["WS 批量推送", "每 60 ms 合并一次报文，减少帧数量"],
    ], widths=[6.4, 9.0], cap="表 9-1  性能设计措施", size=9)

    h2(doc, "9.2  可靠性设计")
    bullets(doc, [
        "逐包异常隔离：单条畸形报文只累加 errors，不终止采集。",
        "数据源异常回传 stderr：抓包权限不足、接口写错时给出原始错误而不是静默失败。",
        "主动停止不算故障：stopping 标志区分“被关闭导致的 IO 异常”和真实错误。",
        "文件截断按 EOF 处理：半个 pcap 帧不会让整个回放失败。",
        "客户端隔离：单个浏览器连接异常只断开该连接。",
    ])

    h2(doc, "9.3  安全性设计")
    table(doc, ["风险", "措施"], [
        ["界面被同网段访问", "默认绑定 127.0.0.1；开放需要显式 --host"],
        ["目录穿越", "路径规范化 + 前缀校验 + 拒绝 .."],
        ["超大请求", "请求头 64 KB、请求体 1 MB 上限"],
        ["正则拒绝服务", "正则长度 ≤256；相似度计算有阈值与长度上限"],
        ["内存耗尽", "所有集合有界（见 5.2）"],
        ["抓包内容外泄", "不落盘、不外发；程序退出即释放"],
        ["越界解密", "设计上不做 TLS 解密与主动探测"],
    ], widths=[4.0, 11.4], cap="表 9-2  安全性设计", size=9)

    h2(doc, "9.4  可维护性设计")
    p(doc, "统一命名与分层；每层只有一个入口（Decoder.decode / Inspector.inspect / Engine.handle）；"
           "数据载体只有 PacketRecord 一个；平台差异集中在脚本与 ProcessCaptureSource；"
           "三套检查保证改动后能快速回归。前端不引入构建工具，改完刷新即可看到效果。")

    # ------------------------------------------------------------------ 10
    h1(doc, "10  设计权衡与扩展")
    h2(doc, "10.1  关键权衡")
    table(doc, ["权衡", "选择", "代价", "何时该改"], [
        ["零依赖 vs 生态复用", "手写 HTTP/WS/解析", "代码量增加，边界情况要自己覆盖", "需要 HTTPS 服务或集群时改用成熟框架"],
        ["单线程 vs 多线程", "单线程串行", "吞吐上限约数万 pps", "生产环境改为采集线程 + 分片解析线程池"],
        ["内存 vs 持久化", "只保留环形缓冲", "重启即丢，无法回溯历史", "需要取证/审计时接列式存储"],
        ["浏览器 GUI vs 桌面 GUI", "浏览器", "依赖本机浏览器；WS 连接数受限", "需要离线单文件分发时改 JavaFX"],
        ["不解密 vs 解密", "只做元数据分析", "看不到 URL 路径、响应内容", "企业自有环境可用证书注入（本项目不做）"],
    ], widths=[3.4, 3.6, 4.4, 4.0], cap="表 10-1  关键权衡", size=9, center_cols=[0])

    h2(doc, "10.2  扩展点")
    table(doc, ["想加什么", "改哪里", "大致工作量"], [
        ["新协议解析（如 Redis/MQTT）", "新增 dpi/Xxx.java + 在 Inspector 分支里调用；Classifier 加端口/签名", "0.5~1 天"],
        ["新告警规则", "core/Alerts.java 增加一个判定与冷却，或在 rules/keywords.txt 加关键字", "1 小时"],
        ["新数据源（如从 socket 收 pcap）", "实现 CaptureSource 并在 Engine.start 里分支", "半天"],
        ["新页面/面板", "web/index.html 加 view，app.js 加渲染函数，必要时加一个 API", "半天"],
        ["新查询语法", "query/Fuzzy.java 的 Term 分支 + 帮助文本", "2 小时"],
    ], widths=[5.2, 7.6, 2.6], cap="表 10-2  扩展点与工作量估算", size=9)

    doc.save(out)
    return out
