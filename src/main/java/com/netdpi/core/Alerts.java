package com.netdpi.core;

import com.netdpi.decode.PacketRecord;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** 告警模型与规则引擎（简易 IDS）：明文凭据、DNS 隧道、端口扫描、SYN Flood、ARP 欺骗等。 */
public final class Alerts {

    public record Alert(long ts, String severity, String rule, String title, String detail,
                        String src, String dst, String flowKey, int packetNo) {

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ts", ts);
            m.put("severity", severity);
            m.put("rule", rule);
            m.put("title", title);
            m.put("detail", detail);
            m.put("src", src);
            m.put("dst", dst);
            m.put("flowKey", flowKey);
            m.put("packetNo", packetNo);
            return m;
        }
    }

    private Alerts() {
    }

    /** 规则引擎主体。所有状态都在一个锁内更新，抓包线程是单线程调用，开销可控。 */
    public static final class Engine {
        private final Deque<Alert> recent = new ArrayDeque<>();
        private final Map<String, Long> lastFire = new HashMap<>();
        private final Map<String, Deque<long[]>> scanWindow = new HashMap<>();
        private final Map<String, Deque<Long>> synWindow = new HashMap<>();
        private final Map<String, Deque<Long>> icmpWindow = new HashMap<>();
        private final Map<String, String> ipMac = new HashMap<>();
        private final Map<String, Long> macClaimAt = new HashMap<>();
        private final Set<String> notifiedFlows = new HashSet<>();
        private long total;
        private long calls;

        /**
         * 规则状态表都按"来源 IP / 流"做键，遇到随机源地址的扫描会无限增长，
         * 因此定期做一次上限保护（清空代价可接受，规则会重新学习）。
         */
        private void capState() {
            cap(scanWindow, 4096);
            cap(synWindow, 4096);
            cap(icmpWindow, 4096);
            cap(lastFire, 8192);
            cap(ipMac, 4096);
            cap(macClaimAt, 4096);
            if (notifiedFlows.size() > 8192) notifiedFlows.clear();
        }

        private static void cap(Map<?, ?> m, int max) {
            if (m.size() > max) m.clear();
        }

        private static final Set<String> BAD_UA = Set.of(
                "sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster",
                "wpscan", "hydra", "python-requests", "go-http-client", "curl/7", "scan");

        /** 关键字规则：默认只放代理/翻墙工具名（GFW 关键字过滤是公开技术，这里是可配置的演示规则）。 */
        private static final Set<String> KEYWORDS = loadKeywords();

        private static Set<String> loadKeywords() {
            Set<String> s = new java.util.LinkedHashSet<>(List.of(
                    "torproject", "shadowsocks", "v2ray", "trojan", "clash", "psiphon", "freegate", "lantern"));
            try {
                java.nio.file.Path p = java.nio.file.Path.of("rules", "keywords.txt");
                if (java.nio.file.Files.isRegularFile(p)) {
                    for (String line : java.nio.file.Files.readAllLines(p)) {
                        String t = line.trim();
                        if (t.isEmpty() || t.startsWith("#")) continue;
                        s.add(t.toLowerCase(Locale.ROOT));
                    }
                }
            } catch (Exception ignore) {
            }
            return s;
        }

        /** 把一条报文里所有可做关键字匹配的文本拼起来。 */
        private static String keywordHaystack(PacketRecord r) {
            StringBuilder sb = new StringBuilder();
            for (String k : new String[]{"http.host", "http.uri", "http.ua", "tls.sni", "dns.qname"}) {
                Object v = r.dpi.get(k);
                if (v != null) sb.append(v).append(' ');
            }
            return sb.toString().toLowerCase(Locale.ROOT).trim();
        }

        public long total() {
            return total;
        }

        public List<Alert> recent(int limit) {
            List<Alert> out = new ArrayList<>();
            synchronized (recent) {
                int skip = Math.max(0, recent.size() - limit);
                int i = 0;
                for (Alert a : recent) {
                    if (i++ >= skip) out.add(a);
                }
            }
            return out;
        }

        public void clear() {
            synchronized (recent) {
                recent.clear();
                total = 0;
            }
            lastFire.clear();
            scanWindow.clear();
            synWindow.clear();
            icmpWindow.clear();
            ipMac.clear();
            macClaimAt.clear();
            notifiedFlows.clear();
            calls = 0;
        }

        public Alert evaluate(PacketRecord r) {
            long now = System.currentTimeMillis();
            if ((++calls & 0xFF) == 0) capState();
            Alert a = null;

            // 1. 明文凭据
            if (!r.credential.isEmpty()) {
                String sev = r.credential.startsWith("HTTP Basic") || r.credential.startsWith("FTP PASS")
                        ? "high" : "medium";
                a = fire(now, sev, "CLEARTEXT_CRED", "检测到明文凭据传输",
                        r.credential + "（" + r.app + "，" + r.src + " → " + r.dst + "）", r, 15000);
            }

            // 2. DNS 隧道
            if (a == null && "suspicious".equals(r.verdict)) {
                Object q = r.dpi.get("dns.qname");
                a = fire(now, "high", "DNS_TUNNEL", "疑似 DNS 隧道 / 数据外带",
                        "超长域名标签，查询 " + q, r, 20000);
            }

            // 2.1 加密流量特征（参考公开研究中的封装握手 / 指纹 / ECH 思路）
            if (a == null) {
                String labels = String.valueOf(r.dpi.getOrDefault("enc.labels", ""));
                Object score = r.dpi.get("enc.score");
                if (labels.contains("PROXY_SUSPECT")) {
                    a = fire(now, "high", "ENCRYPTED_TUNNEL", "疑似加密代理 / 隧道",
                            "综合评分 " + score + "，标签 " + labels + "（" + r.src + " → " + r.dst + "）", r, 20000);
                } else if (labels.contains("TLS_IN_TLS")) {
                    a = fire(now, "high", "ENCAPSULATED_TLS", "检测到封装式 TLS 握手",
                            String.valueOf(r.dpi.getOrDefault("enc.tlsInTls", "隧道内嵌套 TLS")), r, 30000);
                } else if (labels.contains("ECH")) {
                    a = fire(now, "medium", "ECH_ESNI", "TLS 使用 ECH/ESNI 隐藏域名",
                            "SNI 被加密，DPI 只能依赖 JA4 指纹与流量特征", r, 60000);
                } else if (labels.contains("HIGH_ENTROPY")) {
                    a = fire(now, "medium", "HIGH_ENTROPY_TRAFFIC", "高熵未知协议流量",
                            "载荷平均熵 > 7.5 bit/B，疑似加密隧道（端口 " + r.dport + "）", r, 60000);
                } else if (labels.contains("FRAG_HELLO")) {
                    a = fire(now, "medium", "FRAGMENTED_HELLO", "ClientHello 记录分片",
                            "握手跨多条 TLS 记录，规避型代理常见特征", r, 60000);
                } else if (labels.contains("DOH")) {
                    a = fire(now, "medium", "DOH_TRAFFIC", "DoH 加密 DNS 流量",
                            "SNI=" + r.dpi.getOrDefault("tls.sni", ""), r, 60000);
                }
            }

            // 2.2 关键字命中（HTTP Host/URI/UA、DNS 名、TLS SNI）
            if (a == null) {
                String hay = keywordHaystack(r);
                if (!hay.isEmpty()) {
                    for (String kw : KEYWORDS) {
                        if (hay.contains(kw)) {
                            a = fire(now, "medium", "KEYWORD_HIT", "命中关键字规则",
                                    "关键字 “" + kw + "” 出现在 " + hay, r, 60000);
                            break;
                        }
                    }
                }
            }

            // 3. 明文交互协议（仅在有载荷时告警，避免把裸 SYN 也算进去）
            if (a == null && "Telnet".equals(r.app) && r.payloadLen > 0) {
                a = fire(now, "medium", "CLEARTEXT_PROTO", "Telnet 明文远程登录",
                        "Telnet 交互不加密，口令可被直接嗅探（" + r.src + " → " + r.dst + "）", r, 60000);
            }

            // 4. 可疑 User-Agent（扫描器指纹）
            if (a == null && "HTTP".equals(r.app)) {
                Object ua = r.dpi.get("http.ua");
                if (ua != null) {
                    String low = ua.toString().toLowerCase(Locale.ROOT);
                    for (String bad : BAD_UA) {
                        if (low.contains(bad)) {
                            a = fire(now, "medium", "SCANNER_UA", "扫描器 User-Agent 指纹",
                                    "UA=" + ua + "（可能为自动化扫描）", r, 60000);
                            break;
                        }
                    }
                }
            }

            // 5. 过时 TLS 版本
            if (a == null && "TLS".equals(r.app)) {
                Object v = r.dpi.get("tls.clientVersion");
                if (v != null && (v.toString().contains("TLS1.0") || v.toString().contains("TLS1.1")
                        || v.toString().contains("SSL3"))) {
                    a = fire(now, "low", "TLS_OLD_VERSION", "使用过时 TLS 版本",
                            v + "（" + r.src + " → " + r.dst + "）", r, 60000);
                }
            }

            // 6. 端口扫描：同一源 10 秒内访问 >=8 个不同目的端口
            if ("TCP".equals(r.proto) && r.tcpFlags.contains("SYN") && !r.tcpFlags.contains("ACK")) {
                Deque<long[]> w = scanWindow.computeIfAbsent(r.src, k -> new ArrayDeque<>());
                w.addLast(new long[]{now, r.dport});
                while (!w.isEmpty() && now - w.peekFirst()[0] > 10000) w.pollFirst();
                Set<Integer> ports = new HashSet<>();
                for (long[] e : w) ports.add((int) e[1]);
                if (ports.size() >= 8 && a == null) {
                    a = fire(now, "high", "PORT_SCAN", "端口扫描行为",
                            "10 秒内探测 " + ports.size() + " 个端口（" + r.src + " → " + r.dst + "）", r, 30000);
                    w.clear();
                }
                Deque<Long> sw = synWindow.computeIfAbsent(r.src, k -> new ArrayDeque<>());
                sw.addLast(now);
                while (!sw.isEmpty() && now - sw.peekFirst() > 5000) sw.pollFirst();
                if (sw.size() >= 100 && a == null) {
                    a = fire(now, "high", "SYN_FLOOD", "疑似 SYN Flood",
                            "5 秒内 " + sw.size() + " 个 SYN（" + r.src + "）", r, 30000);
                    sw.clear();
                }
            }

            // 7. ICMP 洪泛
            if ("ICMP".equals(r.proto) || "ICMPv6".equals(r.proto)) {
                Deque<Long> iw = icmpWindow.computeIfAbsent(r.src, k -> new ArrayDeque<>());
                iw.addLast(now);
                while (!iw.isEmpty() && now - iw.peekFirst() > 5000) iw.pollFirst();
                if (iw.size() >= 40 && a == null) {
                    a = fire(now, "medium", "ICMP_FLOOD", "ICMP 洪泛",
                            "5 秒内 " + iw.size() + " 个 ICMP 报文（" + r.src + "）", r, 30000);
                    iw.clear();
                }
            }

            // 8. ARP 欺骗：同一 IP 的 MAC 在短时间内改变
            if ("ARP".equals(r.proto)) {
                Object op = r.dpi.get("arpOp");
                if ("reply".equals(String.valueOf(op))) {
                    String prev = ipMac.put(r.src, r.ethSrc);
                    if (prev != null && !prev.equals(r.ethSrc)) {
                        long last = macClaimAt.getOrDefault(r.src, 0L);
                        if (now - last > 60000 && a == null) {
                            macClaimAt.put(r.src, now);
                            a = fire(now, "medium", "ARP_SPOOF", "疑似 ARP 欺骗",
                                    r.src + " 的 MAC 由 " + prev + " 变为 " + r.ethSrc, r, 60000);
                        }
                    }
                }
            }

            // 9. 大流量外传（单条流 > 5MB）
            if (a == null && "TCP".equals(r.proto) && r.payloadLen > 0) {
                // 交由 Engine 的流表判定，这里只记录标志位
                if (!notifiedFlows.contains(r.flowKey)) {
                    notifiedFlows.add(r.flowKey);
                }
            }

            if (a != null) {
                total++;
                synchronized (recent) {
                    recent.addLast(a);
                    while (recent.size() > 500) recent.pollFirst();
                }
            }
            return a;
        }

        /**
         * 环境基线类告警：命中已知客户端指纹、首次外联的目的地、首次出现的 TLS 指纹。
         * 与其它规则一样受冷却约束，避免基线学习阶段刷屏。
         */
        public Alert evaluateEnv(PacketRecord r, com.netdpi.analysis.Baseline.Result b) {
            long now = System.currentTimeMillis();
            Object client = r.dpi.get("tls.client");
            if (client != null) {
                String kind = String.valueOf(r.dpi.getOrDefault("tls.clientKind", "tool"));
                if (!"browser".equals(kind)) {
                    Alert a = fire(now, "proxy".equals(kind) || "scanner".equals(kind) ? "high" : "medium",
                            "KNOWN_TOOL_FINGERPRINT", "命中已知客户端指纹",
                            "JA4 指纹归属 " + client + "（" + kind + "），SNI="
                                    + r.dpi.getOrDefault("tls.sni", "-"), r, 60_000);
                    if (a != null) return publish(a);
                }
            }
            if (b == null) return null;
            if (b.newDestination()) {
                Alert a = fire(now, "low", "NEW_DESTINATION", "首次外联的目的地",
                        "基线中首次出现 " + b.destination() + "（应用 "
                                + (r.app.isEmpty() ? r.proto : r.app) + "）", r, 60_000);
                if (a != null) return publish(a);
            }
            if (b.newJa4()) {
                return publish(fire(now, "low", "NEW_FINGERPRINT", "首次出现的 TLS 指纹",
                        "JA4=" + b.ja4() + "，SNI=" + (b.sni().isEmpty() ? "-" : b.sni()), r, 120_000));
            }
            return null;
        }

        /** 统一入列：告警计数 + 最近列表（evaluate 与 evaluateEnv 共用）。 */
        private Alert publish(Alert a) {
            if (a == null) return null;
            total++;
            synchronized (recent) {
                recent.addLast(a);
                while (recent.size() > 500) recent.pollFirst();
            }
            return a;
        }

        private Alert fire(long now, String severity, String rule, String title, String detail,
                           PacketRecord r, long minIntervalMs) {            String key = rule + "|" + r.src;
            Long last = lastFire.get(key);
            if (last != null && now - last < minIntervalMs) return null;
            lastFire.put(key, now);
            return new Alert(now, severity, rule, title, detail, r.src, r.dst, r.flowKey, (int) r.no);
        }

        /**
         * 外部模块（侦察/攻击侧）产出的告警入口。
         * 与规则告警同列同表，去重窗口 30 秒；packetNo=0 表示“不是从报文触发”，
         * 预分析会走 subject 为空的模板分支。
         */
        public Alert external(String severity, String rule, String title, String detail,
                              String src, String dst) {
            long now = System.currentTimeMillis();
            String key = "ext|" + rule + "|" + src + "|" + dst;
            Long last = lastFire.get(key);
            if (last != null && now - last < 30_000L) return null;
            lastFire.put(key, now);
            if (lastFire.size() > 4096) {
                lastFire.keySet().removeIf(k -> k.startsWith("ext|"));   // 只清外部告警键，不动规则冷却
            }
            return publish(new Alert(now, severity, rule, title, detail,
                    src == null ? "" : src, dst == null ? "" : dst, "", 0));
        }

        /** 流级别检查：单条流上行数据量异常（数据外传）。 */
        public Alert checkFlowVolume(long now, Flows.Flow f, String srcIp, String dstIp) {
            if (f.upBytes > 5 * 1024 * 1024 && !notifiedFlows.contains(f.key)) {
                notifiedFlows.add(f.key);
                Alert a = new Alert(now, "medium", "LARGE_UPLOAD", "疑似大流量外传",
                        "单条流上行 " + f.upBytes + " 字节（" + f.host + "）", srcIp, dstIp, f.key, 0);
                total++;
                synchronized (recent) {
                    recent.addLast(a);
                    while (recent.size() > 500) recent.pollFirst();
                }
                return a;
            }
            return null;
        }
    }
}
