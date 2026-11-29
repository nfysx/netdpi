# -*- coding: utf-8 -*-
"""生成架构设计文档用的示意图（Pillow 绘制，输出到 docs/assets）。"""
import os
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(__file__), "..", "docs", "assets")
os.makedirs(OUT, exist_ok=True)

FONT = r"C:\Windows\Fonts\msyh.ttc"
FONT_BD = r"C:\Windows\Fonts\msyhbd.ttc"


def f(size, bold=False):
    return ImageFont.truetype(FONT_BD if bold else FONT, size)


def wrap(draw, text, font, max_w):
    lines = []
    for seg in text.split("\n"):
        cur = ""
        for ch in seg:
            if draw.textlength(cur + ch, font=font) <= max_w:
                cur += ch
            else:
                lines.append(cur)
                cur = ch
        lines.append(cur)
    return lines


def box(draw, xy, text, fill, outline, size=17, bold=False, radius=12, max_w=None):
    x0, y0, x1, y1 = xy
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=2)
    font = f(size, bold)
    lines = wrap(draw, text, font, max_w or (x1 - x0 - 24))
    total = len(lines) * (size + 6)
    ty = y0 + (y1 - y0 - total) / 2
    for ln in lines:
        w = draw.textlength(ln, font=font)
        draw.text((x0 + (x1 - x0 - w) / 2, ty), ln, font=font, fill="#1b2430")
        ty += size + 6


def arrow(draw, p1, p2, color="#54657a", width=3, head=12):
    draw.line([p1, p2], fill=color, width=width)
    import math
    ang = math.atan2(p2[1] - p1[1], p2[0] - p1[0])
    for s in (-0.5, 0.5):
        x = p2[0] - head * math.cos(ang + s)
        y = p2[1] - head * math.sin(ang + s)
        draw.line([p2, (x, y)], fill=color, width=width)


def canvas(w, h):
    img = Image.new("RGB", (w, h), "#ffffff")
    return img, ImageDraw.Draw(img)


def title(draw, text, w):
    font = f(26, True)
    tw = draw.textlength(text, font=font)
    draw.text(((w - tw) / 2, 26), text, font=font, fill="#0f1a26")


def two_line_box(draw, xy, head, sub, fill, outline, head_size=19, sub_size=15):
    x0, y0, x1, y1 = xy
    draw.rounded_rectangle(xy, radius=12, fill=fill, outline=outline, width=2)
    hf = f(head_size, True)
    hw = draw.textlength(head, font=hf)
    draw.text((x0 + (x1 - x0 - hw) / 2, y0 + 16), head, font=hf, fill="#16202c")
    sf = f(sub_size)
    lines = wrap(draw, sub, sf, x1 - x0 - 40)
    ty = y0 + 16 + head_size + 12
    for ln in lines[:2]:
        w = draw.textlength(ln, font=sf)
        draw.text((x0 + (x1 - x0 - w) / 2, ty), ln, font=sf, fill="#3a4a5c")
        ty += sub_size + 6


# ---------------------------------------------------------------- 图1 分层架构
def fig_layers():
    W, H = 1800, 1180
    img, d = canvas(W, H)
    title(d, "图 1  NetDPI 分层架构", W)

    left, right = 150, 1180
    rows = [
        ("表现层  web/（HTML + CSS + 原生 JS，无 CDN）",
         "总览仪表盘 · 数据包检测 · 会话流表 · 深度包检测 · 模糊查询 · 安全告警 · 使用说明",
         "#e8f1ff", "#4a7fd0"),
        ("分发层  com.netdpi.web.WebServer",
         "HTTP/1.1 服务（静态资源 + REST API）· RFC6455 WebSocket 广播 · 每连接线程 + 有界队列",
         "#e9f7ef", "#3f9e6a"),
        ("聚合层  Stats / Flows / Alerts",
         "速率与协议分布 · 五元组会话表（LRU 8000）· 规则引擎（扫描/洪泛/隧道/加密流量/关键字）",
         "#fff6e5", "#c8901f"),
        ("DPI 层  com.netdpi.dpi.Inspector",
         "流状态机 · TCP 重组 · HTTP 状态机 · TLS ClientHello（JA3/JA4/ECH）· DNS · 加密流量评分",
         "#f7e9ff", "#8a4fc0"),
        ("解码层  Decoder + PcapReader",
         "Ethernet / VLAN / QinQ / IPv4 / IPv6（扩展头）/ TCP / UDP / ICMP / ARP；pcap 与 pcapng（含纳秒）",
         "#e8f6f8", "#2c8b9b"),
        ("采集层  ProcessCaptureSource / PcapFileSource",
         "dumpcap / tcpdump 子进程实时抓包（-w - 输出到 stdout）· pcap / pcapng 文件回放",
         "#eef0f3", "#5b6b7c"),
    ]
    y = 110
    h = 118
    for head, sub, fill, line in rows:
        two_line_box(d, (left, y, right, y + h), head, sub, fill, line)
        if y > 110:
            arrow(d, ((left + right) / 2, y - 28), ((left + right) / 2, y - 4))
        y += h + 28

    # 右侧旁注
    notes = [
        ("浏览器只做渲染，", "协议解析全部在 Java 侧"),
        ("WS 推送限速 4 次/秒", "客户端慢则丢旧包不阻塞采集"),
        ("所有集合都有上限", "避免随机流量打爆内存"),
        ("单包异常被隔离", "计入 errors 不中断流水线"),
        ("零第三方依赖", "只用 JDK 17 标准库"),
        ("三种数据源同一接口", "CaptureSource.next()"),
    ]
    nf = f(14)
    y = 130
    for a, b in notes:
        d.text((1220, y), a, font=nf, fill="#2b6cb0")
        d.text((1220, y + 22), b, font=nf, fill="#5a6b7d")
        y += 78
    d.line([(1195, 110), (1195, 930)], fill="#cbd5e0", width=2)

    # 底部：双平台
    box(d, (150, 985, 700, 1075), "windows/  build.bat · run.bat · run-live.bat · test.bat → out\\",
        "#f0f4f8", "#7a8b9c", size=15)
    box(d, (740, 985, 1180, 1075), "linux/  build.sh · run.sh · run-live.sh · test.sh → out/",
        "#f0f4f8", "#7a8b9c", size=15)
    d.text((150, 1090), "共享源码 src/ 与前端 web/ 只有一份；平台目录只放脚本与编译产物，避免两份代码漂移。",
           font=f(15), fill="#5a6b7d")
    img.save(os.path.join(OUT, "arch_layers.png"))


# ------------------------------------------------------------ 图2 单包流水线
def fig_pipeline():
    W, H = 1800, 760
    img, d = canvas(W, H)
    title(d, "图 2  单包处理流水线与有界缓冲", W)

    names = [("pcap 帧", "dumpcap / 文件 / 合成"),
             ("Decoder", "链路→网络→传输"),
             ("PacketRecord", "字段 + 载荷副本"),
             ("Inspector", "流状态机 / DPI"),
             ("统计·会话·告警", "Stats / Flows / Alerts"),
             ("环形缓冲", "上限 4000 条"),
             ("浏览器", "WS + REST")]
    bw, gap, y, h = 190, 32, 150, 140
    x = 150
    for i, (n, s) in enumerate(names):
        fill = "#eef4fb" if i < 4 else "#f3f7f0"
        line = "#4a7fd0" if i < 4 else "#3f9e6a"
        two_line_box(d, (x, y, x + bw, y + h), n, s, fill, line, head_size=17, sub_size=13)
        if i:
            arrow(d, (x - gap + 3, y + h / 2), (x - 5, y + h / 2))
        x += bw + gap

    notes = [
        ("① 单包异常：try/catch 隔离，只累加 errors，不中断采集", "#b03a2e"),
        ("② 熵只算一次并缓存（PacketRecord.entropy()），供标签判定与检索复用", "#1f618d"),
        ("③ 环形缓冲满则丢最旧包并计 dropped；WebSocket 队列满则丢弃该客户端积压", "#1f618d"),
        ("④ 采集线程从不等待浏览器：所有下游写入都是非阻塞或有界队列", "#1f618d"),
    ]
    ty = 340
    for t, c in notes:
        d.text((150, ty), t, font=f(16), fill=c)
        ty += 40

    box(d, (150, 530, 1700, 690),
        "内存边界：DPI 流状态最多 6000 条（LRU）· 报文环形缓冲 4000 条 · 每条流 HTTP 头 ≤32KB 且解析后缩容 · "
        "DNS/HTTP/SNI/JA3/JA4 等统计维度每项最多 6000 个键 · 告警规则状态表每 256 包做一次上限保护",
        "#fffaf0", "#c8901f", size=16, max_w=1480)
    img.save(os.path.join(OUT, "pipeline.png"))


# ---------------------------------------------------------------- 图3 线程模型
def fig_threads():
    W, H = 1800, 860
    img, d = canvas(W, H)
    title(d, "图 3  线程模型与共享状态", W)

    box(d, (80, 120, 520, 210), "main 线程：解析参数 / 启动引擎 / 等待退出", "#eef4fb", "#4a7fd0", size=16)
    box(d, (80, 260, 520, 360), "engine-worker（1 个）：\n采集循环 → 解码 → DPI → 聚合 → 入缓冲", "#f7e9ff", "#8a4fc0", size=16)
    box(d, (80, 410, 520, 500), "http-accept（1 个）+ 连接线程池：每连接一请求", "#e9f7ef", "#3f9e6a", size=16)
    box(d, (80, 550, 520, 640), "ws-reader / ws-writer（每客户端各 1 个）", "#fff6e5", "#c8901f", size=16)
    box(d, (80, 690, 520, 780), "broadcast-ticker（1 个）：每秒推送 tick 统计", "#e8f6f8", "#2c8b9b", size=16)

    box(d, (760, 150, 1700, 320),
        "共享状态与同步方式\n"
        "Inspector.states（LinkedHashMap + synchronized）· Flows（LRU + synchronized）\n"
        "Stats（synchronized + ConcurrentHashMap + long[] 计数器）· Alerts（单线程写，快照读）\n"
        "Engine.packets（ArrayDeque + synchronized）· WebServer.clients（ConcurrentHashMap）",
        "#f7f9fb", "#7a8b9c", size=16, max_w=900)

    box(d, (760, 360, 1700, 500),
        "为什么采集只用一个线程\n"
        "· 状态机（重组、HTTP、TLS）按五元组串行访问，避免锁竞争与乱序\n"
        "· 单线程实测 4.3 万包/秒，课程与实验室场景够用；更高吞吐需改为「采集线程 + 分片解析线程池」",
        "#f7f9fb", "#7a8b9c", size=16, max_w=900)

    box(d, (760, 540, 1700, 690),
        "背压与解耦\n"
        "· 引擎 → 浏览器：WebSocket 每客户端有界队列（3000 条），满则丢弃积压，绝不反压采集线程\n"
        "· 引擎 → 环形缓冲：上限 4000 条，满则丢最旧并计 dropped\n"
        "· 停止流程：stopping 标志 + 关闭数据源 + join(1.5s)，关闭期间的 IO 异常按正常结束处理",
        "#f7f9fb", "#7a8b9c", size=16, max_w=900)

    for y in (165, 310, 455, 595, 735):
        arrow(d, (530, y), (740, y))
    img.save(os.path.join(OUT, "threads.png"))


# ---------------------------------------------------------------- 图4 部署视图
def fig_deploy():
    W, H = 1800, 760
    img, d = canvas(W, H)
    title(d, "图 4  双平台部署视图", W)

    box(d, (90, 120, 560, 250), "Windows 10/11\nJDK 17+ · Npcap（Wireshark 自带）", "#eef4fb", "#4a7fd0", size=17)
    box(d, (1240, 120, 1710, 250), "Linux / macOS\nJDK 17+ · tcpdump 或 dumpcap", "#eef4fb", "#4a7fd0", size=17)

    box(d, (90, 320, 560, 470),
        "windows/\nbuild.bat · run.bat\nrun-live.bat · run-file.bat · test.bat\nout\\（class 文件）",
        "#e9f7ef", "#3f9e6a", size=16)
    box(d, (1240, 320, 1710, 470),
        "linux/\nbuild.sh · run.sh\nrun-live.sh · run-file.sh · test.sh\nout/（class 文件）",
        "#e9f7ef", "#3f9e6a", size=16)

    box(d, (620, 300, 1180, 500),
        "共享源码（唯一真源）\nsrc/main/java/com/netdpi/**\nweb/（HTML/CSS/JS）\n"
        "零第三方依赖，仅用 JDK 17 标准库",
        "#f7e9ff", "#8a4fc0", size=18, bold=True)

    box(d, (620, 560, 1180, 690),
        "运行时：java -cp windows\\out com.netdpi.Main --web web\n"
        "默认监听 127.0.0.1:8770（--host 0.0.0.0 开放局域网）\n"
        "浏览器访问 http://127.0.0.1:8770/",
        "#f7f9fb", "#7a8b9c", size=16)

    arrow(d, (560, 390), (610, 390))
    arrow(d, (1190, 390), (1235, 390))
    arrow(d, (900, 505), (900, 555))
    img.save(os.path.join(OUT, "deploy.png"))


if __name__ == "__main__":
    fig_layers()
    fig_pipeline()
    fig_threads()
    fig_deploy()
    print("ok:", os.listdir(OUT))
