package com.netdpi.analysis;

import com.netdpi.core.Alerts;
import com.netdpi.decode.PacketRecord;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 告警与 DPI 结论的“初步预分析”：
 * 把一条规则命中升级成可复核的分析结论 —— 结论、置信度、判定依据、相关报文、时间线、
 * 资产与指标、可能手法（ATT&CK）、建议核查步骤、误报可能。
 *
 * 设计原则：
 *   - 只引用真实抓到的字段（不臆测未观测到的事实），每条依据都能落到某个报文序号；
 *   - 置信度由“规则基线 + 证据强度”计算，并解释为什么；
 *   - 误报可能与建议动作按规则给出，方便事后人工复核。
 */
public final class Analyzer {

    private static final DateTimeFormatter HMS = DateTimeFormatter.ofPattern("HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    /** 规则知识库条目。 */
    private record Kb(String category, String verdict, int conf, String risk, String fp,
                      String[][] mitre, String[] steps) {
    }

    private static final Map<String, Kb> KB = new HashMap<>();

    static {
        KB.put("PORT_SCAN", new Kb("侦察探测",
                "{src} 在 {span} 秒内对 {dst} 的 {n} 个不同端口发起连接（SYN），符合水平/垂直端口扫描",
                88, "攻击者已完成资产探测，下一步可能针对开放端口发起暴力破解或漏洞利用",
                "负载均衡健康检查、监控拨测、某些 P2P 客户端也会短时间连多个端口",
                new String[][]{{"T1046", "Network Service Discovery", "Discovery"},
                        {"T1595", "Active Scanning", "Reconnaissance"}},
                new String[]{"确认 {src} 是否为已知扫描器/资产盘点主机",
                        "在目标机查看是否有对应端口的失败登录或异常请求",
                        "抓包复核：tcpdump -i any -nn 'host {src} and tcp[tcpflags] & tcp-syn != 0'",
                        "若来源为外部，评估在边界封禁该地址的必要性"}));

        KB.put("SYN_FLOOD", new Kb("拒绝服务",
                "{src} 在 5 秒内发出 {n} 个 SYN，明显超过正常建链速率，疑似 SYN 洪泛",
                82, "可耗尽目标半连接队列导致正常用户无法访问",
                "压测、扫描器高速模式、NAT 后大量主机同时建链",
                new String[][]{{"T1498.001", "Direct Network Flood", "Impact"}},
                new String[]{"统计目的端口的半连接数：netstat -an | grep SYN_RECV | wc -l",
                        "检查是否开启 SYN Cookie",
                        "确认是否为压测窗口，必要时在边界限速"}));

        KB.put("ICMP_FLOOD", new Kb("拒绝服务",
                "{src} 5 秒内发出 {n} 个 ICMP 报文，疑似 ICMP 洪泛或大包探测",
                70, "占用链路带宽与设备 CPU",
                "运维批量 ping、网络质量探测工具",
                new String[][]{{"T1498.001", "Direct Network Flood", "Impact"}},
                new String[]{"确认是否为运维巡检窗口", "统计 ICMP 带宽占比", "必要时在边界限速 ICMP"}));

        KB.put("DNS_TUNNEL", new Kb("数据外传 / 隐蔽通道",
                "出现超长域名查询 {qname}（长度 {qlen}，最长标签 {label}），符合 DNS 隧道编码特征",
                78, "若为隧道，攻击者可借 DNS 建立 C2 或外传数据，且通常不受出网策略限制",
                "CDN/云服务商的随机长域名、反垃圾邮件校验域名、某些 SDK 的指纹上报",
                new String[][]{{"T1071.004", "Application Layer Protocol: DNS", "Command and Control"},
                        {"T1048.003", "Exfiltration Over Alternative Protocol", "Exfiltration"}},
                new String[]{"统计该域名下的查询次数与子域随机性（熵 > 3.8 更可疑）",
                        "解析该域名所属 NS/A 记录，看是否为动态域名或陌生 IP",
                        "在 DNS 日志中检索同一父域的全部子域：dig +short {qname}",
                        "如为内网 DNS，检查是否有主机在固定间隔查询"}));

        KB.put("CLEARTEXT_CRED", new Kb("凭据泄露",
                "在明文协议中直接读到凭据：{cred}（{src} → {dst}）",
                95, "凭据一旦被抓包即等同于泄露，可能被用于横向移动",
                "测试环境的固定口令、内网工具自带的默认凭据",
                new String[][]{{"T1040", "Network Sniffing", "Credential Access"},
                        {"T1552", "Unsecured Credentials", "Credential Access"}},
                new String[]{"立即确认该凭据是否为真实账号，必要时强制改密",
                        "检查该协议是否可升级为 TLS（HTTP Basic → HTTPS，FTP → SFTP）",
                        "在认证服务器上检索该账号近期的登录来源"}));

        KB.put("BIG_FLOW", new Kb("异常流量",
                "单条流上行 {bytes} 字节（{src} → {dst}），超出常见交互量级",
                65, "可能是数据外传，也可能是备份/上传业务",
                "网盘同步、日志上传、视频会议、数据库备份",
                new String[][]{{"T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"}},
                new String[]{"确认 {dst} 是否为已知业务服务器", "对比历史同时段流量基线",
                        "如为未知目的地，排查该主机的进程与外联记录"}));

        KB.put("SCAN_UA", new Kb("侦察探测",
                "HTTP 请求头 User-Agent 为自动化工具特征：{ua}",
                72, "说明有人在用脚本批量探测 Web 资产",
                "公司内部的接口巡检脚本、自动化测试",
                new String[][]{{"T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"}},
                new String[]{"在 Web 日志中统计该 UA 的请求量与路径分布",
                        "确认是否为公司内部扫描器，若不是则在 WAF 侧拦截"}));

        KB.put("TELNET", new Kb("明文远程管理",
                "检测到 Telnet（23）交互，口令与命令全程明文",
                80, "同网段即可嗅探管理员口令，风险极高",
                "老式网络设备/交换机仍用 Telnet 维护",
                new String[][]{{"T1021", "Remote Services", "Lateral Movement"},
                        {"T1040", "Network Sniffing", "Credential Access"}},
                new String[]{"推动把设备管理协议换成 SSH/HTTPS",
                        "确认 {dst} 是否为网络设备，限制其管理网段"}));

        KB.put("MAC_CHANGE", new Kb("二层异常",
                "同一 IP 的 MAC 地址发生变化：{src} 由原 MAC 变为新 MAC",
                68, "可能是 ARP 欺骗/中间人，也可能是正常的 DHCP 换机",
                "双网卡切换、虚拟机迁移、无线漫游",
                new String[][]{{"T1557.002", "ARP Cache Poisoning", "Credential Access"}},
                new String[]{"在交换机上核对 MAC 表与端口绑定", "检查是否出现大量 ARP 应答"}));

        KB.put("ENCRYPTED_TUNNEL", new Kb("加密隧道 / 代理",
                "该流加密特征评分 {score}（{labels}），符合代理/隧道工具的流量画像",
                80, "若为隧道，内网数据可能绕过审计外流，且难以用传统 DPI 看清内容",
                "企业 VPN、零信任客户端、某些游戏/会议软件的私有协议",
                new String[][]{{"T1572", "Protocol Tunneling", "Command and Control"},
                        {"T1573", "Encrypted Channel", "Command and Control"}},
                new String[]{"对照 {ja4} 指纹查是否命中已知代理客户端（JA3/JA4 指纹库）",
                        "看该流是否长期保持、是否有固定心跳间隔",
                        "在终端侧确认发起进程，必要时做全流量留存"}));

        KB.put("ENCAPSULATED_TLS", new Kb("加密隧道 / 代理",
                "在非 TLS 载荷中发现内层 ClientHello（{detail}），属封装式 TLS 握手",
                90, "典型的 TLS-in-TLS 隧道，可承载任意协议并规避基于端口的识别",
                "合法的企业代理、部分安全网关也会封装 TLS",
                new String[][]{{"T1572", "Protocol Tunneling", "Command and Control"},
                        {"T1090", "Proxy", "Command and Control"}},
                new String[]{"记录内层 SNI 与外层目的地址，判断是否为已知代理服务",
                        "相同 JA4 的内层握手出现频次可作为指纹聚类",
                        "在终端上定位发起进程与配置"}));

        KB.put("ECH_ESNI", new Kb("加密规避",
                "ClientHello 携带 ECH/ESNI 扩展，SNI 被加密，被动侧看不到访问域名",
                70, "域名不可见会削弱审计与阻断能力；也可能只是浏览器默认开启",
                "新版浏览器在服务端支持时会自动使用 ECH",
                new String[][]{{"T1573", "Encrypted Channel", "Command and Control"},
                        {"T1001", "Data Obfuscation", "Defense Evasion"}},
                new String[]{"以 JA4 指纹 + 目的 IP 反查访问目标",
                        "检查该客户端是否普遍使用 ECH（对比其它流）",
                        "如为自有终端，评估是否需要关闭 ECH 以保留审计能力"}));

        KB.put("HIGH_ENTROPY_TRAFFIC", new Kb("加密隧道",
                "非 TLS/HTTP 载荷平均熵 {entropy} bit/B，接近随机数据，疑似自建加密协议",
                66, "可能是 Shadowsocks/VMess 一类自建隧道",
                "压缩传输、加密的私有 RPC、多媒体流",
                new String[][]{{"T1573", "Encrypted Channel", "Command and Control"},
                        {"T1027", "Obfuscated Files or Information", "Defense Evasion"}},
                new String[]{"确认 {dport} 端口对应的业务", "检查流量是否长期存在固定节拍",
                        "在终端侧确认连接进程"}));

        KB.put("FRAGMENTED_HELLO", new Kb("加密规避",
                "ClientHello 跨多条 TLS 记录（{n} 段），正常客户端少见",
                62, "分片握手常用于让基于单包匹配的 DPI 失效",
                "部分中间件/老版本 TLS 库也会分片",
                new String[][]{{"T1573", "Encrypted Channel", "Command and Control"},
                        {"T1001", "Data Obfuscation", "Defense Evasion"}},
                new String[]{"把该流的 JA4 与常见浏览器指纹对比",
                        "观察是否有多条流都采用同样分片方式（同源同工具）"}));

        KB.put("DOH_TRAFFIC", new Kb("加密 DNS",
                "SNI={sni} 属已知 DoH 服务，DNS 查询被封装在 HTTPS 里",
                58, "本地 DNS 审计会失效，域名解析不可见",
                "浏览器/操作系统的加密 DNS 默认设置",
                new String[][]{{"T1071.004", "Application Layer Protocol: DNS", "Command and Control"}},
                new String[]{"确认是否为终端默认配置",
                        "如需保留可见性，可在网关侧禁用 DoH 端点或改用企业 DNS"}));

        KB.put("KNOWN_TOOL_FINGERPRINT", new Kb("客户端识别",
                "TLS 指纹归属已知客户端：{client}（类别 {kind}），JA4={ja4}",
                70, "若该类客户端不应出现在此网段，说明有人在使用自己的代理/扫描工具",
                "员工自带的命令行工具、运维用代理客户端、CI 里的 curl",
                new String[][]{{"T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"},
                        {"T1090", "Proxy", "Command and Control"}},
                new String[]{"对照 rules/ja4-known.txt 确认该条目的来源与可信度",
                        "统计该指纹在此网段出现的终端数量（只有 1 台更可疑）",
                        "如需版本级确认，用完整 JA4 哈希比对"}));

        KB.put("RECON_FINDING", new Kb("侦察探测",
                "外部侦察模块报告可达目标：{detail}（模块解析自 {src}）",
                70, "暴露的端口/资产通常会成为后续暴力破解或漏洞利用的入口",
                "资产清点、运维巡检、云厂商拨测、CDN 回源探测",
                new String[][]{{"T1595", "Active Scanning", "Reconnaissance"},
                        {"T1046", "Network Service Discovery", "Discovery"}},
                new String[]{"确认 {detail} 对应业务与责任人",
                        "核对外网/跨区暴露面是否与备案一致",
                        "非预期开放时，检查主机防火墙与安全组策略",
                        "对该目标做一次内部复核扫描，避免只依赖外部结果"}));

        KB.put("VULN_FINDING", new Kb("漏洞命中",
                "扫描器报告疑似漏洞：{detail}",
                78, "若模板命中为真，目标可被直接利用，需尽快确认版本与补丁状态",
                "模板基于版本号或单一响应特征，可能出现误报",
                new String[][]{{"T1190", "Exploit Public-Facing Application", "Initial Access"}},
                new String[]{"人工复核命中依据（响应头/版本号/回显）",
                        "抓取一次正常请求作为对照，排除模板误判",
                        "确认受影响版本与补丁，按变更流程升级",
                        "在边界临时收敛该服务的访问来源"}));

        KB.put("CRED_CAPTURE", new Kb("凭据泄露",
                "截获认证材料：{detail}",
                90, "NTLM 响应可被离线破解或用于中继，等同凭据泄露",
                "内网合规探测、故障排查工具也可能触发认证请求",
                new String[][]{{"T1557", "Adversary-in-the-Middle", "Collection"},
                        {"T1040", "Network Sniffing", "Credential Access"}},
                new String[]{"立即更换相关账号口令并排查同口令复用",
                        "检查域内是否已关闭 LLMNR/NBT-NS（组策略）",
                        "定位发起投毒的主机与端口，隔离后取证",
                        "评估是否已发生 NTLM 中继，检查异常登录日志"}));

        KB.put("NEW_DESTINATION", new Kb("基线偏离",
                "基线中首次出现外联目的地 {dst}（应用 {app}）",
                55, "新目的地可能是业务上线，也可能是 C2 首次落地或数据外流起点",
                "新业务上线、软件自动更新、CDN 换 IP",
                new String[][]{{"T1071", "Application Layer Protocol", "Command and Control"},
                        {"T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"}},
                new String[]{"确认 {dst} 归属（whois / 资产清单）",
                        "看该目的地是否被多台主机访问（业务通常不止一台）",
                        "若伴随首次出现的指纹或高熵流量，风险等级上调"}));

        KB.put("NEW_FINGERPRINT", new Kb("基线偏离",
                "基线中首次出现的 TLS 指纹 JA4={ja4}（SNI={sni}）",
                50, "新指纹往往意味着新工具入场；也可能是浏览器升级换了扩展顺序",
                "浏览器/客户端升级、GREASE 值变化",
                new String[][]{{"T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"}},
                new String[]{"对比该指纹的结构段（版本/ALPN/套件数）判断是升级还是新工具",
                        "结合访问的 SNI 与目的地址判断业务归属"}));

        KB.put("KEYWORD_HIT", new Kb("策略命中",
                "报文内容命中关键字规则：{kw}",
                55, "需要人工判断是否为业务需要或策略违规",
                "正常业务文档/商品名也可能包含关键字",
                new String[][]{{"T1071", "Application Layer Protocol", "Command and Control"}},
                new String[]{"核对命中位置（Host/URI/UA/SNI/DNS），确认是否为误命中",
                        "在同类流量中统计该关键字出现频次"}));
    }

    // ------------------------------------------------------------------ 报告

    public static final class Report {
        public String kind = "alert";
        public String rule = "";
        public String title = "";
        public String severity = "low";
        public String category = "";
        public String verdict = "";
        public int confidence;
        public String confidenceWhy = "";
        public String risk = "";
        public String falsePositive = "";
        public final List<String> evidence = new ArrayList<>();
        public final List<Map<String, Object>> related = new ArrayList<>();
        public final List<Map<String, Object>> timeline = new ArrayList<>();
        public final List<String> iocs = new ArrayList<>();
        public final List<String[]> mitre = new ArrayList<>();
        public final List<String> nextSteps = new ArrayList<>();
        public final Map<String, Object> subject = new LinkedHashMap<>();

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("kind", kind);
            m.put("rule", rule);
            m.put("title", title);
            m.put("severity", severity);
            m.put("category", category);
            m.put("verdict", verdict);
            m.put("confidence", confidence);
            m.put("confidenceWhy", confidenceWhy);
            m.put("risk", risk);
            m.put("falsePositive", falsePositive);
            m.put("evidence", evidence);
            m.put("related", related);
            m.put("timeline", timeline);
            m.put("iocs", iocs);
            m.put("mitre", mitre);
            m.put("nextSteps", nextSteps);
            m.put("subject", subject);
            m.put("markdown", markdown());
            return m;
        }

        /** 输出可粘贴到报告的 Markdown。 */
        public String markdown() {
            StringBuilder sb = new StringBuilder();
            sb.append("### ").append(title.isEmpty() ? rule : title).append('\n');
            sb.append("- 规则：`").append(rule).append("` · 级别：").append(severity)
                    .append(" · 置信度：").append(confidence).append("%（").append(confidenceWhy).append("）\n");
            sb.append("- 结论：").append(verdict).append('\n');
            if (!risk.isEmpty()) sb.append("- 影响：").append(risk).append('\n');
            if (!evidence.isEmpty()) {
                sb.append("- 判定依据：\n");
                for (String e : evidence) sb.append("  - ").append(e).append('\n');
            }
            if (!iocs.isEmpty()) sb.append("- 资产/指标：").append(String.join("，", iocs)).append('\n');
            if (!mitre.isEmpty()) {
                sb.append("- 可能手法：");
                for (int i = 0; i < mitre.size(); i++) {
                    String[] t = mitre.get(i);
                    sb.append(i > 0 ? "；" : "").append(t[0]).append(' ').append(t[1])
                            .append("（").append(t[2]).append("）");
                }
                sb.append('\n');
            }
            if (!nextSteps.isEmpty()) {
                sb.append("- 建议核查：\n");
                for (String s : nextSteps) sb.append("  1. ").append(s).append('\n');
            }
            if (!falsePositive.isEmpty()) sb.append("- 误报可能：").append(falsePositive).append('\n');
            if (!related.isEmpty()) {
                sb.append("- 相关报文：");
                for (Map<String, Object> r : related) sb.append('#').append(r.get("no")).append(' ');
                sb.append('\n');
            }
            return sb.toString();
        }
    }

    // ------------------------------------------------------------ 入口（告警）

    /** 预分析的上下文：近期告警（交叉印证）与基线快照（新颖度）。 */
    public record Context(List<Alerts.Alert> recentAlerts, Map<String, Object> baseline) {
        public static final Context EMPTY = new Context(List.of(), Map.of());
    }

    public static Report forAlert(Alerts.Alert a, List<PacketRecord> snapshot) {
        return forAlert(a, snapshot, Context.EMPTY);
    }

    public static Report forAlert(Alerts.Alert a, List<PacketRecord> snapshot, Context ctx) {
        Report r = new Report();
        r.kind = "alert";
        r.rule = a.rule();
        r.title = a.title();
        r.severity = a.severity();
        Kb kb = KB.getOrDefault(a.rule(), new Kb("其它", a.detail(), 50,
                "需要人工判断", "规则通用，可能存在误报",
                new String[][]{{"T1071", "Application Layer Protocol", "Command and Control"}},
                new String[]{"结合该流上下文人工复核"}));

        r.category = kb.category();
        PacketRecord seed = findSeed(a, snapshot);
        List<PacketRecord> rel = related(seed, a, snapshot);
        Map<String, String> vars = variables(a, seed, rel, snapshot);

        r.verdict = fill(kb.verdict(), vars);
        r.risk = kb.risk();
        r.falsePositive = kb.fp();
        for (String[] m : kb.mitre()) r.mitre.add(m);
        for (String s : kb.steps()) r.nextSteps.add(fill(s, vars));

        // 依据：规则本身的证据 + 观测到的报文事实
        r.evidence.add("规则命中：" + a.rule() + "（" + a.detail() + "）");
        if (seed != null) {
            r.evidence.add(String.format("触发报文 #%d %s %s:%d → %s:%d %s",
                    seed.no, seed.proto, seed.src, seed.sport, seed.dst, seed.dport,
                    seed.info.isEmpty() ? "" : "| " + seed.info));
            addDpiEvidence(r, seed);
        }
        if (rel.size() > 1) {
            r.evidence.add("同一特征共关联 " + rel.size() + " 条报文，时间跨度 "
                    + span(rel) + " 秒，说明不是单包偶发");
        }
        Confidence conf = score(kb.conf(), a.rule(), seed, rel, ctx);
        r.confidence = conf.score();
        r.confidenceWhy = conf.why();
        r.evidence.addAll(conf.notes());

        fillSubject(r.subject, a, seed);
        collectIocs(r, seed, rel);
        buildTimeline(r, rel);
        buildRelated(r, rel, seed);
        return r;
    }

    // ------------------------------------------------------ 入口（DPI/报文）

    public static Report forPacket(PacketRecord p, Alerts.Alert alert, List<PacketRecord> snapshot) {
        return forPacket(p, alert, snapshot, Context.EMPTY);
    }

    public static Report forPacket(PacketRecord p, Alerts.Alert alert, List<PacketRecord> snapshot, Context ctx) {
        if (alert != null) {
            Report r = forAlert(alert, snapshot, ctx);
            r.kind = "packet";
            r.subject.put("packetNo", p.no);
            return r;
        }
        Report r = new Report();
        r.kind = "packet";
        r.rule = "DPI";
        r.severity = "suspicious".equals(p.verdict) ? "high" : "low";
        r.title = "报文 #" + p.no + " 的 DPI 预分析";
        r.category = categoryOf(p);
        r.confidence = 55;

        String labels = String.valueOf(p.dpi.getOrDefault("enc.labels", ""));
        int score = toInt(p.dpi.get("enc.score"));

        r.verdict = verdictOf(p, labels, score);
        r.risk = riskOf(p, labels);
        r.falsePositive = "单包结论只反映该时刻的观测，建议结合整条流与终端侧信息复核";

        addDpiEvidence(r, p);
        if (!labels.isEmpty()) {
            for (String l : labels.split(",")) {
                if (l.isBlank() || "GREASE".equals(l)) continue;
                String why = labelExplain(l);
                if (!why.isEmpty()) r.evidence.add("特征 " + l + "：" + why);
            }
            r.mitre.add(new String[]{"T1572", "Protocol Tunneling", "Command and Control"});
            r.mitre.add(new String[]{"T1573", "Encrypted Channel", "Command and Control"});
            r.nextSteps.add("对照 JA4 指纹（" + p.dpi.getOrDefault("tls.ja4", "无") + "）判断客户端类型");
            r.nextSteps.add("在终端侧确认是哪一进程发起了这条连接");
            r.nextSteps.add("观察同类流是否持续存在（长期心跳往往是代理/远控）");
            r.confidence = Math.min(95, 55 + Math.max(0, score) * 2 + (labels.contains("TLS_IN_TLS") ? 15 : 0));
        } else if ("HTTP".equals(p.app)) {
            r.mitre.add(new String[]{"T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"});
            r.nextSteps.add("检查 URI 与参数中是否携带敏感数据");
            r.nextSteps.add("若存在明文凭据，建议强制改密并改用 HTTPS");
        } else if ("DNS".equals(p.app)) {
            r.mitre.add(new String[]{"T1071.004", "Application Layer Protocol: DNS", "Command and Control"});
            r.nextSteps.add("统计该域名解析频次与子域随机性");
        } else {
            r.nextSteps.add("先确认该会话属于哪个业务，再决定是否需要深入");
        }
        r.confidenceWhy = "基于本包可见字段（" + (labels.isEmpty() ? "无强特征" : "命中特征 " + labels) + "）";
        fillSubject(r.subject, null, p);
        List<PacketRecord> rel = new ArrayList<>();
        rel.add(p);
        collectIocs(r, p, rel);
        buildTimeline(r, rel);
        buildRelated(r, rel, p);
        return r;
    }

    // ------------------------------------------------------------ 证据装配

    private static PacketRecord findSeed(Alerts.Alert a, List<PacketRecord> snapshot) {
        if (a.packetNo() > 0) {
            for (int i = snapshot.size() - 1; i >= 0; i--) {
                if (snapshot.get(i).no == a.packetNo()) return snapshot.get(i);
            }
        }
        PacketRecord best = null;
        long bestDelta = Long.MAX_VALUE;
        for (PacketRecord p : snapshot) {
            if (!p.flowKey.equals(a.flowKey())) continue;
            long d = Math.abs(p.tsNanos / 1_000_000L - a.ts());
            if (d < bestDelta) {
                bestDelta = d;
                best = p;
            }
        }
        return best;
    }

    private static List<PacketRecord> related(PacketRecord seed, Alerts.Alert a, List<PacketRecord> snapshot) {
        List<PacketRecord> out = new ArrayList<>();
        if (seed == null) {
            for (int i = snapshot.size() - 1; i >= 0 && out.size() < 12; i--) {
                if (snapshot.get(i).flowKey.equals(a.flowKey())) out.add(snapshot.get(i));
            }
            out.sort((x, y) -> Long.compare(x.no, y.no));
            return out;
        }
        long lo = seed.tsNanos - 30_000_000_000L;
        long hi = seed.tsNanos + 30_000_000_000L;
        for (PacketRecord p : snapshot) {
            if (p.flowKey.equals(seed.flowKey) && p.tsNanos >= lo && p.tsNanos <= hi) out.add(p);
        }
        // 扫描/洪泛类：再补充同一来源的其它目标，体现“一对多”
        boolean multi = "PORT_SCAN".equals(a.rule()) || "SYN_FLOOD".equals(a.rule())
                || "ICMP_FLOOD".equals(a.rule()) || "SCAN_UA".equals(a.rule());
        if (multi) {
            Set<Integer> ports = new LinkedHashSet<>();
            for (PacketRecord p : snapshot) {
                if (!p.src.equals(seed.src) || p.dport == seed.dport) continue;
                if (Math.abs(p.tsNanos - seed.tsNanos) > 20_000_000_000L) continue;
                if (ports.size() >= 8) break;
                if (ports.add(p.dport)) out.add(p);
            }
        }
        out.sort((x, y) -> Long.compare(x.no, y.no));
        if (out.size() > 14) return new ArrayList<>(out.subList(0, 14));
        return out;
    }

    private static Map<String, String> variables(Alerts.Alert a, PacketRecord seed,
                                                 List<PacketRecord> rel, List<PacketRecord> snapshot) {
        Map<String, String> v = new HashMap<>();
        v.put("src", a.src());
        v.put("dst", a.dst());
        v.put("rule", a.rule());
        v.put("detail", a.detail());
        v.put("span", String.valueOf(Math.max(1, span(rel))));
        v.put("n", String.valueOf(Math.max(rel.size(), distinctPorts(seed, snapshot))));
        if (seed != null) {
            v.put("sport", String.valueOf(seed.sport));
            v.put("dport", String.valueOf(seed.dport));
            v.put("host", String.valueOf(seed.dpi.getOrDefault("http.host", "")));
            v.put("sni", String.valueOf(seed.dpi.getOrDefault("tls.sni", "")));
            v.put("ja4", String.valueOf(seed.dpi.getOrDefault("tls.ja4", "无")));
            v.put("labels", String.valueOf(seed.dpi.getOrDefault("enc.labels", "")));
            v.put("score", String.valueOf(seed.dpi.getOrDefault("enc.score", 0)));
            v.put("cred", seed.credential.isEmpty() ? "（见报文详情）" : mask(seed.credential));
            v.put("bytes", String.valueOf(seed.origLen));
            String kw = a.detail();
            int i = kw.indexOf('“');
            int j = kw.indexOf('”');
            v.put("kw", i >= 0 && j > i ? kw.substring(i + 1, j) : kw);
            String qname = String.valueOf(seed.dpi.getOrDefault("dns.qname", ""));
            v.put("qname", qname);
            v.put("qlen", String.valueOf(qname.length()));
            v.put("label", String.valueOf(longestLabel(qname)));
            v.put("entropy", String.format(Locale.ROOT, "%.2f",
                    toDouble(seed.dpi.getOrDefault("entropy", seed.entropy()))));
            v.put("ua", String.valueOf(seed.dpi.getOrDefault("http.ua", "")));
            v.put("client", String.valueOf(seed.dpi.getOrDefault("tls.client",
                    seed.dpi.getOrDefault("tls.ja4Summary", "未知"))));
            v.put("kind", String.valueOf(seed.dpi.getOrDefault("tls.clientKind", "unknown")));
            v.put("app", seed.app.isEmpty() ? seed.proto : seed.app);
        }
        for (String key : new String[]{"sport", "dport", "host", "sni", "ja4", "labels", "score", "cred",
                "bytes", "kw", "qname", "qlen", "label", "entropy", "ua", "client", "kind", "app"}) {
            v.putIfAbsent(key, "-");
        }
        return v;
    }

    private static void addDpiEvidence(Report r, PacketRecord p) {
        if (!p.dpi.isEmpty()) {
            List<String> keys = new ArrayList<>(p.dpi.keySet());
            keys.sort(String::compareTo);
            StringBuilder sb = new StringBuilder("DPI 字段：");
            int shown = 0;
            for (String k : keys) {
                Object v = p.dpi.get(k);
                if (v == null || String.valueOf(v).isEmpty()) continue;
                if (shown++ > 0) sb.append("；");
                sb.append(k).append('=').append(v);
                if (shown >= 8) break;
            }
            if (shown > 0) r.evidence.add(sb.toString());
        }
        if (!p.findings.isEmpty()) r.evidence.add("报文结论：" + String.join("；", p.findings));
        if (!p.credential.isEmpty()) r.evidence.add("检测到明文凭据：" + mask(p.credential));
        Object client = p.dpi.get("tls.client");
        if (client != null) {
            r.evidence.add("JA4 指纹归类：" + client + "（" + p.dpi.getOrDefault("tls.clientKind", "-")
                    + "），结构：" + p.dpi.getOrDefault("tls.ja4Summary", "-"));
        } else if (p.dpi.get("tls.ja4Summary") != null) {
            r.evidence.add("JA4 结构解读：" + p.dpi.get("tls.ja4Summary"));
        }
        Object nd = p.dpi.get("env.newDest");
        if (nd != null) r.evidence.add("基线偏离：目的地 " + nd + " 在本次采集窗口内首次出现");
        Object nj = p.dpi.get("env.newJa4");
        if (nj != null) r.evidence.add("基线偏离：指纹 " + nj + " 在本次采集窗口内首次出现");
    }

    private static void fillSubject(Map<String, Object> m, Alerts.Alert a, PacketRecord p) {
        if (a != null) {
            m.put("rule", a.rule());
            m.put("severity", a.severity());
            m.put("ts", a.ts());
            m.put("src", a.src());
            m.put("dst", a.dst());
            m.put("flowKey", a.flowKey());
        }
        if (p != null) {
            m.put("packetNo", p.no);
            m.put("proto", p.proto);
            m.put("app", p.app);
            m.put("info", p.info);
            m.put("srcPort", p.sport);
            m.put("dstPort", p.dport);
            m.put("len", p.origLen);
            m.put("time", HMS.format(Instant.ofEpochMilli(p.tsNanos / 1_000_000L)));
        }
    }

    private static void collectIocs(Report r, PacketRecord p, List<PacketRecord> rel) {
        Set<String> iocs = new LinkedHashSet<>();
        if (p != null) {
            iocs.add("源 IP " + p.src);
            iocs.add("目的 IP " + p.dst + ":" + p.dport);
            for (String k : new String[]{"http.host", "tls.sni", "dns.qname"}) {
                Object v = p.dpi.get(k);
                if (v != null && !String.valueOf(v).isEmpty()) iocs.add("域名 " + v);
            }
            Object ua = p.dpi.get("http.ua");
            if (ua != null && !String.valueOf(ua).isEmpty()) iocs.add("UA " + ua);
            Object ja4 = p.dpi.get("tls.ja4");
            if (ja4 != null && !String.valueOf(ja4).isEmpty()) iocs.add("JA4 " + ja4);
            if (!p.credential.isEmpty()) iocs.add("凭据 " + mask(p.credential));
        }
        for (PacketRecord x : rel) {
            if (iocs.size() > 12) break;
            if (x.dport != 0 && p != null && x.dport != p.dport) iocs.add("目标端口 " + x.dport);
        }
        r.iocs.addAll(iocs);
    }

    private static void buildTimeline(Report r, List<PacketRecord> rel) {
        Map<Long, Integer> buckets = new LinkedHashMap<>();
        Map<Long, Set<String>> kinds = new LinkedHashMap<>();
        for (PacketRecord p : rel) {
            long sec = p.tsNanos / 1_000_000_000L;
            buckets.merge(sec, 1, Integer::sum);
            kinds.computeIfAbsent(sec, k -> new LinkedHashSet<>()).add(p.app.isEmpty() ? p.proto : p.app);
        }
        for (Map.Entry<Long, Integer> e : buckets.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("t", HMS.format(Instant.ofEpochSecond(e.getKey())));
            row.put("count", e.getValue());
            row.put("kinds", new ArrayList<>(kinds.get(e.getKey())));
            r.timeline.add(row);
        }
    }

    private static void buildRelated(Report r, List<PacketRecord> rel, PacketRecord seed) {
        for (PacketRecord p : rel) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("no", p.no);
            m.put("ts", p.tsNanos / 1_000_000L);
            m.put("time", HMS.format(Instant.ofEpochMilli(p.tsNanos / 1_000_000L)));
            m.put("app", p.app);
            m.put("proto", p.proto);
            m.put("src", p.src + ":" + p.sport);
            m.put("dst", p.dst + ":" + p.dport);
            m.put("len", p.origLen);
            m.put("info", p.info);
            m.put("key", seed != null && p.no == seed.no);
            r.related.add(m);
        }
    }

    // ------------------------------------------------------------ 置信度

    /** 置信度结果：分数 + 一句话解释 + 逐条因子（也进证据列表）。 */
    private record Confidence(int score, String why, List<String> notes) {
    }

    /**
     * 多因子置信度。规则基线只是起点，真正拉开差距的是：
     *   · 证据量（关联报文条数）        · 交叉印证（同一来源命中其它规则）
     *   · 指纹可归因（命中已知客户端）  · 基线新颖度（首次出现的目的地/指纹）
     *   · 重复度（同一规则反复命中）    · 反证（声明是隧道却没有任何加密特征）
     */
    private static Confidence score(int base, String rule, PacketRecord seed,
                                    List<PacketRecord> rel, Context ctx) {
        int c = base;
        List<String> notes = new ArrayList<>();
        StringBuilder why = new StringBuilder("规则基线 ").append(base).append('%');

        int n = rel.size();
        if (n >= 3) {
            int add = n >= 12 ? 6 : n >= 8 ? 5 : 4;
            c += add;
            notes.add("关联报文 " + n + " 条（+" + add + "）");
            why.append("，关联报文 ").append(n).append(" 条（+").append(add).append("）");
        }

        // 交叉印证：同一来源在近期命中过其它规则
        if (ctx != null && ctx.recentAlerts() != null && seed != null) {
            Set<String> others = new LinkedHashSet<>();
            long lo = System.currentTimeMillis() - 10 * 60 * 1000L;
            for (Alerts.Alert o : ctx.recentAlerts()) {
                if (o.ts() < lo) continue;
                if (!seed.src.equals(o.src())) continue;
                if (rule.equals(o.rule())) continue;
                others.add(o.rule());
            }
            if (!others.isEmpty()) {
                int add = Math.min(9, others.size() * 3);
                c += add;
                notes.add("同一来源还命中 " + others + "（交叉印证 +" + add + "）");
                why.append("，交叉印证 +").append(add);
            }
        }

        // 指纹可归因
        if (seed != null) {
            Object client = seed.dpi.get("tls.client");
            Object summary = seed.dpi.get("tls.ja4Summary");
            if (client != null) {
                c += 8;
                notes.add("指纹可归因到 " + client + "（+8）");
                why.append("，指纹可归因 +8");
            } else if (summary != null) {
                c += 2;
                notes.add("仅有结构级指纹（+2）");
            }
            // 基线新颖度
            if (seed.dpi.get("env.newDest") != null || seed.dpi.get("env.newJa4") != null) {
                c += 3;
                notes.add("目的地/指纹在基线中首次出现（+3）");
                why.append("，基线新颖 +3");
            }
            // 重复度
            int same = 0;
            if (ctx != null && ctx.recentAlerts() != null) {
                long lo2 = System.currentTimeMillis() - 5 * 60 * 1000L;
                for (Alerts.Alert o : ctx.recentAlerts()) {
                    if (o.ts() >= lo2 && rule.equals(o.rule()) && seed.src.equals(o.src())) same++;
                }
            }
            if (same >= 5) {
                c += 4;
                notes.add("5 分钟内同规则命中 " + same + " 次（+4）");
            } else if (same >= 2) {
                c += 2;
                notes.add("5 分钟内同规则命中 " + same + " 次（+2）");
            }
        }

        // 反证：声称隧道/加密，却没有任何加密特征
        boolean tunnelRule = "ENCAPSULATED_TLS".equals(rule) || "ENCRYPTED_TUNNEL".equals(rule)
                || "HIGH_ENTROPY_TRAFFIC".equals(rule) || "FRAGMENTED_HELLO".equals(rule)
                || "ECH_ESNI".equals(rule);
        if (tunnelRule && seed != null) {
            Object labels = seed.dpi.get("enc.labels");
            if (labels == null || String.valueOf(labels).isEmpty()) {
                c -= 12;
                notes.add("反证：未观察到任何加密特征（-12）");
                why.append("，反证 -12");
            }
        }
        if ("CLEARTEXT_CRED".equals(rule) && seed != null && seed.credential.isEmpty()) {
            c -= 20;
            notes.add("反证：报文里没有可还原的凭据（-20）");
        }

        c = Math.max(5, Math.min(98, c));
        why.append("，合计 ").append(c).append('%');
        return new Confidence(c, why.toString(), notes);
    }

    // ------------------------------------------------------------ 小工具

    private static int span(List<PacketRecord> rel) {
        if (rel.size() < 2) return 0;
        long a = rel.get(0).tsNanos;
        long b = rel.get(rel.size() - 1).tsNanos;
        return (int) Math.max(0, (b - a) / 1_000_000_000L);
    }

    private static int distinctPorts(PacketRecord seed, List<PacketRecord> snapshot) {
        if (seed == null) return 0;
        Set<Integer> ports = new LinkedHashSet<>();
        for (PacketRecord p : snapshot) {
            if (p.src.equals(seed.src) && Math.abs(p.tsNanos - seed.tsNanos) <= 20_000_000_000L) {
                ports.add(p.dport);
            }
        }
        return ports.size();
    }

    private static int longestLabel(String qname) {
        int max = 0;
        for (String s : qname.split("\\.")) max = Math.max(max, s.length());
        return max;
    }

    /** 脱敏：保留“协议 + 字段名”，只遮住值，便于报告引用又不泄露口令。 */
    private static String mask(String cred) {
        if (cred == null || cred.isEmpty()) return "***";
        int eq = cred.indexOf('=');
        if (eq > 0) {
            String v = cred.substring(eq + 1);
            String head = cred.substring(0, eq + 1);
            String tail = v.length() > 4 ? v.substring(v.length() - 2) : "";
            return head + "***" + tail;
        }
        int sp = cred.indexOf(' ');
        if (sp > 0) return cred.substring(0, sp + 1) + "***";
        return cred.length() <= 4 ? "***" : cred.charAt(0) + "***";
    }

    private static String fill(String tpl, Map<String, String> v) {
        String s = tpl;
        for (Map.Entry<String, String> e : v.entrySet()) {
            s = s.replace("{" + e.getKey() + "}", e.getValue());
        }
        return s;
    }

    private static int toInt(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }

    private static double toDouble(Object o) {
        return o instanceof Number n ? n.doubleValue() : 0;
    }

    private static String categoryOf(PacketRecord p) {
        String labels = String.valueOf(p.dpi.getOrDefault("enc.labels", ""));
        if (labels.contains("TLS_IN_TLS") || labels.contains("HIGH_ENTROPY")) return "加密隧道";
        if (labels.contains("ECH") || labels.contains("FRAG_HELLO")) return "加密规避";
        if ("DNS".equals(p.app)) return "DNS";
        if ("HTTP".equals(p.app)) return "明文应用";
        if ("TLS".equals(p.app)) return "加密应用";
        return "一般流量";
    }

    private static String verdictOf(PacketRecord p, String labels, int score) {
        if (!labels.isEmpty()) {
            return String.format("#%d %s %s:%d → %s:%d 命中加密流量特征 %s（评分 %d）%s",
                    p.no, p.proto, p.src, p.sport, p.dst, p.dport, labels, score,
                    score >= 8 ? "，达到疑似代理/隧道的判定阈值" : "，尚未达到高风险阈值，建议结合整条流观察");
        }
        if ("TLS".equals(p.app)) {
            Object sni = p.dpi.get("tls.sni");
            Object ja4 = p.dpi.get("tls.ja4");
            return String.format("#%d TLS 访问 %s，JA4=%s；未见规避特征", p.no,
                    sni == null || String.valueOf(sni).isEmpty() ? "（无 SNI）" : sni,
                    ja4 == null ? "-" : ja4);
        }
        if ("HTTP".equals(p.app)) {
            return String.format("#%d 明文 HTTP 交互：%s", p.no, p.info);
        }
        if ("DNS".equals(p.app)) {
            return String.format("#%d DNS：%s", p.no, p.info);
        }
        return String.format("#%d %s %s → %s，未识别出应用层协议", p.no, p.proto, p.src, p.dst);
    }

    private static String riskOf(PacketRecord p, String labels) {
        if (labels.contains("TLS_IN_TLS")) return "隧道内可承载任意协议，内容不可审计";
        if (labels.contains("HIGH_ENTROPY")) return "未知加密协议，可能承载外传或远控";
        if (labels.contains("ECH")) return "域名不可见，审计与阻断能力下降";
        if ("HTTP".equals(p.app)) return "明文传输，内容与凭据可被同链路嗅探";
        if ("DNS".equals(p.app)) return "DNS 明文可见，但存在被用于隧道的可能";
        return "暂无明确风险，建议作为基线观察";
    }

    private static String labelExplain(String label) {
        return switch (label) {
            case "ECH" -> "握手含 ECH 扩展，SNI 已被加密";
            case "TLS_IN_TLS" -> "在非 TLS 载荷中发现内层 ClientHello，属封装式握手";
            case "HIGH_ENTROPY" -> "载荷接近随机数据，说明已加密或压缩";
            case "FRAG_HELLO" -> "握手被拆到多条记录，常见于规避型实现";
            case "TINY_RECORDS" -> "TLS 记录普遍很小，带填充/混淆特征";
            case "DOH" -> "目标是已知 DoH 服务，DNS 查询被封装";
            case "NO_SNI" -> "握手未携带 SNI，直连 IP 或刻意隐藏域名";
            case "NONSTD_PORT" -> "TLS 跑在非标准端口";
            case "PROXY_SUSPECT" -> "多项特征叠加，综合评分达到阈值";
            default -> "";
        };
    }
}
