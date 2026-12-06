package com.netdpi.offense;

import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 攻击侧输出 → 安全告警 的桥。
 *
 * 设计要点：
 *   · 模块只管往 stdout 吐行，本类负责“这行算不算一条发现”；
 *   · 解析用固定正则，纯文本工具（gobuster/whatweb）与 JSON 工具（naabu/httpx/nuclei）都能覆盖；
 *   · 去重按「规则 + 主机 + 端口 + 细节」做集合，容量到顶直接清空，避免长期跑无限增长；
 *   · 真正的告警入列由 {@link Sink} 交给 Alerts.Engine，未装 sink 时本类什么都不做。
 */
public final class FindingsBridge {

    /** 一条“发现”：来自某个模块的输出行。 */
    public record Finding(String module, String severity, String rule,
                          String title, String detail, String host, int port) {
    }

    /** 告警出口（由 WebServer 在构造时接到 Alerts.Engine）。 */
    public interface Sink {
        void onFinding(Finding f);
    }

    private static final int MAX_SEEN = 8000;
    /** 每分钟每个规则最多逐条入列多少条，超出的聚合成一条 BURST 提示。 */
    private static final int BURST_LIMIT = Math.max(5,
            Integer.getInteger("netdpi.offense.burstLimit", 20));
    private static final long WINDOW_MS = 60_000L;
    private static final java.util.Map<String, Integer> WINDOW = new ConcurrentHashMap<>();
    private static volatile long windowStart;
    private static final Set<String> SEEN = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static volatile Sink sink;

    private static final Pattern P_OPEN = Pattern.compile("(?i)\\bopen\\W+([0-9a-z.\\-]+):(\\d{1,5})");
    private static final Pattern P_IPPORT = Pattern.compile("\\b((?:\\d{1,3}\\.){3}\\d{1,3}):(\\d{1,5})\\b");
    private static final Pattern P_JSON_HOST = Pattern.compile("\"host\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern P_JSON_PORT = Pattern.compile("\"port\"\\s*:\\s*(\\d{1,5})");
    private static final Pattern P_URL = Pattern.compile("https?://([0-9a-z.\\-]+)(?::(\\d{1,5}))?");
    private static final Pattern P_SEV = Pattern.compile("\\[(critical|high|medium|low|info)\\]", Pattern.CASE_INSENSITIVE);

    /** 端口 → 风险级别：管理口/数据库/缓存默认抬高一级。 */
    private static final Set<Integer> RISKY_PORTS = Set.of(
            21, 22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017);

    private FindingsBridge() {
    }

    public static void install(Sink s) {
        sink = s;
    }

    public static void clear() {
        sink = null;
    }

    /** 模块每输出一行调用一次；不构成发现的行走不到告警。 */
    public static void offer(String module, String line) {
        Finding f = classify(module, line);
        if (f == null) return;
        if (SEEN.size() > MAX_SEEN) SEEN.clear();
        if (!SEEN.add(f.rule() + '|' + f.host() + ':' + f.port() + '|' + f.detail())) return;
        Sink s = sink;
        if (s == null) return;

        long now = System.currentTimeMillis();
        if (now - windowStart > WINDOW_MS) {        // 滚动窗口，避免长期跑无限增长
            windowStart = now;
            WINDOW.clear();
        }
        int n = WINDOW.merge(f.rule(), 1, Integer::sum);
        if (n <= BURST_LIMIT) {
            s.onFinding(f);
        } else if (n == BURST_LIMIT + 1) {
            // 只发一次“聚合提示”，后续同类不在本窗口内再逐条入列
            s.onFinding(new Finding(module, "low", f.rule() + "_BURST",
                    "同类发现量过大，已聚合", "本分钟 " + f.rule() + " 超过 " + BURST_LIMIT
                    + " 条（示例 " + f.detail() + "），后续同类不再逐条入列", f.host(), 0));
        }
    }

    /**
     * 把一行输出解析成发现；解析不出返回 null。
     * 纯函数（无状态），SelfTest 直接对固定样本断言。
     */
    public static Finding classify(String module, String line) {
        if (line == null) return null;
        String s = line.trim();
        if (s.isEmpty() || s.length() > 4000) return null;
        // 快速过滤：没有“主机:端口”“URL”“[severity]”“open”的行不可能构成发现
        if (s.length() < 6 || !(s.indexOf(':') > 0 || s.indexOf('[') >= 0
                || s.regionMatches(true, 0, "open", 0, 4) || s.indexOf("://") > 0)) {
            return null;
        }
        String lower = s.toLowerCase(Locale.ROOT);

        // 1) 凭据类：Responder 的 NTLMv2-SSP / 明文口令行
        if (lower.contains("ntlmv2") || lower.contains("ntlmssp")) {
            return new Finding(module, "high", "CRED_CAPTURE", "截获 NTLM 认证材料",
                    clip(s), "", 0);
        }

        // 2) 漏洞类：nuclei 等模板扫描的严重级别标记
        Matcher sev = P_SEV.matcher(s);
        if (sev.find()) {
            String level = sev.group(1).toLowerCase(Locale.ROOT);
            String map = switch (level) {
                case "critical", "high" -> "high";
                case "medium" -> "medium";
                default -> "low";
            };
            return new Finding(module, map, "VULN_FINDING", "扫描器命中疑似漏洞", clip(s), hostOf(s), portOf(s));
        }

        // 3) 端口/URL 类：open host:port、naabu JSON、httpx URL
        String host = null;
        int port = 0;
        Matcher m = P_OPEN.matcher(s);
        if (m.find()) {
            host = m.group(1);
            port = parseInt(m.group(2));
        } else {
            Matcher jh = P_JSON_HOST.matcher(s);
            Matcher jp = P_JSON_PORT.matcher(s);
            if (jh.find() && jp.find()) {
                host = jh.group(1);
                port = parseInt(jp.group(1));
            } else {
                Matcher u = P_URL.matcher(s);
                if (u.find()) {
                    host = u.group(1);
                    port = u.group(2) == null ? 0 : parseInt(u.group(2));
                } else {
                    Matcher ip = P_IPPORT.matcher(s);
                    if (ip.find()) {
                        host = ip.group(1);
                        port = parseInt(ip.group(2));
                    }
                }
            }
        }
        if (host == null) return null;
        String sevLevel = RISKY_PORTS.contains(port) ? "medium" : "low";
        String detail = host + (port > 0 ? ":" + port : "");
        return new Finding(module, sevLevel, "RECON_FINDING", "侦察发现可达目标", detail, host, port);
    }

    private static String hostOf(String s) {
        Matcher u = P_URL.matcher(s);
        if (u.find()) return u.group(1);
        Matcher ip = P_IPPORT.matcher(s);
        return ip.find() ? ip.group(1) : "";
    }

    private static int portOf(String s) {
        Matcher u = P_URL.matcher(s);
        if (u.find() && u.group(2) != null) return parseInt(u.group(2));
        Matcher ip = P_IPPORT.matcher(s);
        return ip.find() ? parseInt(ip.group(2)) : 0;
    }

    private static int parseInt(String s) {
        try {
            int v = Integer.parseInt(s);
            return v > 0 && v <= 65535 ? v : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String clip(String s) {
        return s.length() > 300 ? s.substring(0, 300) + "…" : s;
    }
}
