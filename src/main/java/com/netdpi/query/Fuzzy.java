package com.netdpi.query;

import com.netdpi.decode.PacketRecord;
import com.netdpi.util.Bytes;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 报文模糊查询引擎（类似 Wireshark 显示过滤器，但支持"模糊/相似"匹配）。
 *
 * 支持的表达式：
 *   keyword            忽略大小写的子串匹配（载荷 ASCII、摘要、域名、UA、凭据）
 *   "hello world"      带空格的字面串
 *   ~"GET /admin"      相似度匹配（三元组 Jaccard ≥ 0.35），用于找"长得像"的报文
 *   re:GET\s+/api      正则（载荷 ASCII 与摘要）
 *   hex:16 03 ?? 01    十六进制掩码匹配，?? 为任意字节
 *   ip:10.0.0.0/24     CIDR / ip:10.0.0.5 / ip:10.0.0.*
 *   host:*.demo-lab.test   域名通配（HTTP Host / TLS SNI / DNS 名）
 *   port:443  proto:tcp  app:TLS  flags:SYN
 *   len>1000  len<100  entropy>7.2
 *   -token             取反；or / | 分隔"或"分组；空格分隔为"与"
 */
public final class Fuzzy {

    public record Hit(PacketRecord packet, double score, String why) {
    }

    public static final class Query {
        public String text = "";
        public String error = "";
        public final List<List<Term>> groups = new ArrayList<>();
        public final List<String> describe = new ArrayList<>();

        public boolean valid() {
            return error.isEmpty() && !groups.isEmpty();
        }
    }

    public static final class Term {
        public String kind = "text";
        public String value = "";
        public String op = "=";
        public boolean negate;
        public Pattern pattern;
        public byte[] hex;
        public byte[] mask;
        public double num;
        public int prefix;
        public boolean hasPrefix;
    }

    private static final Set<String> KEYS = Set.of(
            "ip", "host", "port", "proto", "app", "len", "entropy", "flags", "cred", "sni", "qname");

    private Fuzzy() {
    }

    // ------------------------------------------------------------ 解析

    public static Query parse(String text) {
        Query q = new Query();
        q.text = text == null ? "" : text.trim();
        List<String> tokens = tokenize(q.text);
        List<Term> group = new ArrayList<>();
        for (int i = 0; i < tokens.size(); i++) {
            String token = tokens.get(i);
            if (token.equalsIgnoreCase("or") || token.equals("|")) {
                if (!group.isEmpty()) {
                    q.groups.add(group);
                    group = new ArrayList<>();
                }
                continue;
            }
            if (token.equalsIgnoreCase("and")) continue;   // 显式 and 只是可读性修饰
            // hex: 后面若跟着纯十六进制片段，贪婪合并（hex:16 03 ?? 01）
            if (token.toLowerCase(Locale.ROOT).startsWith("hex:")) {
                StringBuilder sb = new StringBuilder(token);
                while (i + 1 < tokens.size() && isHexFragment(tokens.get(i + 1))) {
                    sb.append(' ').append(tokens.get(++i));
                }
                token = sb.toString();
            }
            Term t = term(token, q);
            if (t != null) group.add(t);
        }
        if (!group.isEmpty()) q.groups.add(group);
        if (q.groups.isEmpty() && q.error.isEmpty()) q.error = "表达式为空";
        return q;
    }

    private static boolean isHexFragment(String token) {
        return token.matches("(?:[0-9a-fA-F]{2}|\\?\\?)");
    }

    private static List<String> tokenize(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quote = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                quote = !quote;
                cur.append(c);
                continue;
            }
            if (!quote && Character.isWhitespace(c)) {
                if (cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
                continue;
            }
            cur.append(c);
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }

    private static Term term(String raw, Query q) {
        Term t = new Term();
        String s = raw;
        if (s.startsWith("-") && s.length() > 1) {
            t.negate = true;
            s = s.substring(1);
        }
        t.value = s;
        String lower = s.toLowerCase(Locale.ROOT);

        if (lower.startsWith("re:")) {
            t.kind = "re";
            t.value = unquote(s.substring(3));
            if (t.value.length() > 256) {
                q.error = "正则过长（上限 256 字符）";
                return t;
            }
            try {
                t.pattern = Pattern.compile(t.value, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException e) {
                q.error = "正则错误: " + e.getDescription();
            }
            q.describe.add((t.negate ? "非 " : "") + "正则 /" + t.value + "/");
            return t;
        }
        if (lower.startsWith("hex:")) {
            t.kind = "hex";
            if (!parseHex(unquote(s.substring(4)), t)) {
                q.error = "hex 模式非法（示例: hex:16 03 ?? 01）";
            }
            q.describe.add((t.negate ? "非 " : "") + "十六进制 " + s.substring(4));
            return t;
        }
        if (s.startsWith("~")) {
            t.kind = "sim";
            t.value = unquote(s.substring(1));
            q.describe.add((t.negate ? "非 " : "") + "相似于 “" + t.value + "”");
            return t;
        }
        int colon = lower.indexOf(':');
        int gt = lower.indexOf('>');
        int lt = lower.indexOf('<');
        if (colon > 0 && KEYS.contains(lower.substring(0, colon))) {
            t.kind = lower.substring(0, colon);
            t.value = unquote(s.substring(colon + 1));
            if ("ip".equals(t.kind)) {
                String v = t.value;
                int slash = v.indexOf('/');
                if (slash > 0) {
                    try {
                        t.prefix = Integer.parseInt(v.substring(slash + 1));
                        if (t.prefix < 0 || t.prefix > 32) {
                            q.error = "CIDR 前缀必须在 0..32：" + t.value;
                        }
                        t.hasPrefix = true;
                        v = v.substring(0, slash);
                    } catch (NumberFormatException e) {
                        q.error = "CIDR 前缀非法: " + t.value;
                    }
                }
                t.value = v;
            }
            q.describe.add((t.negate ? "非 " : "") + t.kind + " = " + t.value);
            return t;
        }
        int opIdx = gt > 0 ? gt : lt;
        if (opIdx > 0 && KEYS.contains(lower.substring(0, opIdx))) {
            t.kind = lower.substring(0, opIdx);
            t.op = gt > 0 ? ">" : "<";
            try {
                t.num = Double.parseDouble(unquote(s.substring(opIdx + 1)));
            } catch (NumberFormatException e) {
                q.error = "数值非法: " + s;
            }
            q.describe.add((t.negate ? "非 " : "") + t.kind + " " + t.op + " " + t.num);
            return t;
        }
        t.kind = "text";
        t.value = unquote(s);
        if (t.value.isEmpty()) return null;
        q.describe.add((t.negate ? "非 " : "") + "包含 “" + t.value + "”");
        return t;
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) return s.substring(1, s.length() - 1);
        return s;
    }

    private static boolean parseHex(String s, Term t) {
        String[] parts = s.trim().split("\\s+");
        List<Byte> bytes = new ArrayList<>();
        List<Byte> masks = new ArrayList<>();
        for (String p : parts) {
            if (p.isEmpty()) continue;
            if (p.equals("??") || p.equals("**")) {
                bytes.add((byte) 0);
                masks.add((byte) 0);
            } else if (p.length() == 2) {
                try {
                    bytes.add((byte) Integer.parseInt(p, 16));
                    masks.add((byte) 0xff);
                } catch (NumberFormatException e) {
                    return false;
                }
            } else {
                return false;
            }
        }
        if (bytes.isEmpty()) return false;
        t.hex = new byte[bytes.size()];
        t.mask = new byte[bytes.size()];
        for (int i = 0; i < bytes.size(); i++) {
            t.hex[i] = bytes.get(i);
            t.mask[i] = masks.get(i);
        }
        return true;
    }

    // ------------------------------------------------------------ 执行

    public static List<Hit> run(Query q, List<PacketRecord> packets, int limit) {
        List<Hit> hits = new ArrayList<>();
        if (!q.valid()) return hits;
        for (PacketRecord r : packets) {
            Ctx ctx = new Ctx(r);
            double[] acc = {1.0};
            String why = matchGroup(q, ctx, acc);
            if (why != null) {
                hits.add(new Hit(r, Math.max(0.05, acc[0]), why));
            }
        }
        hits.sort((a, b) -> {
            int c = Double.compare(b.score(), a.score());
            return c != 0 ? c : Long.compare(b.packet().no, a.packet().no);
        });
        if (hits.size() > limit) return new ArrayList<>(hits.subList(0, limit));
        return hits;
    }

    /** 单条报文的解析上下文：载荷 ASCII / 检索大字符串只构建一次，供同一查询的多个条件复用。 */
    private static final class Ctx {
        final PacketRecord r;
        private String hayLower;
        private String asciiLower;

        Ctx(PacketRecord r) {
            this.r = r;
        }

        String hay() {
            if (hayLower == null) hayLower = haystack(r);
            return hayLower;
        }

        String ascii() {
            if (asciiLower == null) asciiLower = asciiOf(r);
            return asciiLower;
        }
    }

    private static String matchGroup(Query q, Ctx ctx, double[] acc) {
        for (List<Term> group : q.groups) {
            double score = 1.0;
            boolean ok = true;
            StringBuilder why = new StringBuilder();
            for (Term t : group) {
                double[] local = {1.0};
                boolean m = test(t, ctx, local);
                if (t.negate) {
                    m = !m;
                    local[0] = 1.0;
                }
                if (!m) {
                    ok = false;
                    break;
                }
                score *= local[0];
                if (why.length() > 0) why.append(" & ");
                why.append(describeMatch(t));
            }
            if (ok) {
                acc[0] = score;
                return why.toString();
            }
        }
        return null;
    }

    private static String describeMatch(Term t) {
        return (t.negate ? "非 " : "") + switch (t.kind) {
            case "text" -> "包含“" + t.value + "”";
            case "sim" -> "相似“" + t.value + "”";
            case "re" -> "正则/" + t.value + "/";
            case "hex" -> "十六进制";
            case "ip" -> "ip=" + t.value;
            case "host" -> "host=" + t.value;
            case "entropy" -> "entropy" + t.op + t.num;
            case "len" -> "len" + t.op + (long) t.num;
            default -> t.kind + "=" + t.value;
        };
    }

    private static boolean test(Term t, Ctx ctx, double[] score) {
        PacketRecord r = ctx.r;
        switch (t.kind) {
            case "text" -> {
                return ctx.hay().contains(t.value.toLowerCase(Locale.ROOT));
            }
            case "sim" -> {
                double sim = similarity(t.value.toLowerCase(Locale.ROOT), ctx.ascii());
                score[0] = sim;
                return sim >= 0.6;
            }
            case "re" -> {
                if (t.pattern == null) return false;
                return t.pattern.matcher(ctx.ascii()).find() || t.pattern.matcher(r.info).find();
            }
            case "hex" -> {
                return maskedContains(r.payload, t.hex, t.mask);
            }
            case "ip" -> {
                return ipMatch(r.src, t.value, t.prefix, t.hasPrefix) || ipMatch(r.dst, t.value, t.prefix, t.hasPrefix);
            }
            case "host" -> {
                for (String k : new String[]{"http.host", "tls.sni", "dns.qname"}) {
                    Object v = r.dpi.get(k);
                    if (v != null && wildcardMatch(v.toString().toLowerCase(Locale.ROOT), t.value.toLowerCase(Locale.ROOT))) {
                        return true;
                    }
                }
                return false;
            }
            case "sni", "qname" -> {
                Object v = r.dpi.get("sni".equals(t.kind) ? "tls.sni" : "dns.qname");
                return v != null && wildcardMatch(v.toString().toLowerCase(Locale.ROOT), t.value.toLowerCase(Locale.ROOT));
            }
            case "port" -> {
                try {
                    int p = Integer.parseInt(t.value.trim());
                    return r.sport == p || r.dport == p;
                } catch (NumberFormatException e) {
                    return false;
                }
            }
            case "proto" -> {
                return r.proto.equalsIgnoreCase(t.value);
            }
            case "app" -> {
                return r.app.equalsIgnoreCase(t.value);
            }
            case "flags" -> {
                return r.tcpFlags.toLowerCase(Locale.ROOT).contains(t.value.toLowerCase(Locale.ROOT));
            }
            case "cred" -> {
                return !r.credential.isEmpty()
                        && r.credential.toLowerCase(Locale.ROOT).contains(t.value.toLowerCase(Locale.ROOT));
            }
            case "len" -> {
                return cmp(r.origLen, t.op, t.num);
            }
            case "entropy" -> {
                return cmp(r.entropy(), t.op, t.num);
            }
            default -> {
                return false;
            }
        }
    }

    private static boolean cmp(double v, String op, double n) {
        return switch (op) {
            case ">" -> v > n;
            case "<" -> v < n;
            default -> Math.abs(v - n) < 0.0001;
        };
    }

    private static String haystack(PacketRecord r) {
        StringBuilder sb = new StringBuilder(160);
        sb.append(r.info).append(' ').append(r.proto).append(' ').append(r.app).append(' ')
                .append(r.src).append(' ').append(r.dst).append(' ')
                .append(r.sport).append(' ').append(r.dport).append(' ')
                .append(r.credential).append(' ');
        for (String k : new String[]{"http.host", "http.uri", "http.ua", "tls.sni", "dns.qname"}) {
            Object v = r.dpi.get(k);
            if (v != null) sb.append(v).append(' ');
        }
        sb.append(asciiOf(r));
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    private static String asciiOf(PacketRecord r) {
        int n = Math.min(r.payload.length, 512);
        return Bytes.ascii(r.payload, 0, n).toLowerCase(Locale.ROOT);
    }

    private static boolean maskedContains(byte[] data, byte[] pat, byte[] mask) {
        if (pat == null || data.length < pat.length) return false;
        outer:
        for (int i = 0; i + pat.length <= data.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if ((data[i + j] & mask[j]) != (pat[j] & mask[j])) continue outer;
            }
            return true;
        }
        return false;
    }

    private static boolean ipMatch(String ip, String want, int prefix, boolean hasPrefix) {
        if (ip == null || ip.isEmpty()) return false;
        if (hasPrefix) {
            long a = ipv4(ip), b = ipv4(want);
            if (a < 0 || b < 0) return false;
            long m = prefix <= 0 ? 0L : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
            return (a & m) == (b & m);
        }
        if (want.contains("*")) return wildcardMatch(ip, want);
        return ip.equals(want);
    }

    private static long ipv4(String s) {
        String[] p = s.split("\\.");
        if (p.length != 4) return -1;
        long v = 0;
        try {
            for (String x : p) {
                int b = Integer.parseInt(x);
                if (b < 0 || b > 255) return -1;
                v = (v << 8) | b;
            }
        } catch (NumberFormatException e) {
            return -1;
        }
        return v;
    }

    /**
     * 通配匹配：支持 * 任意串；不带 * 时除完全相等外还接受"域名后缀"（host:example.com 命中 a.example.com）。
     * 正则元字符全部转义，避免用户输入被当成正则执行。
     */
    private static boolean wildcardMatch(String text, String pattern) {
        if (!pattern.contains("*")) {
            return text.equals(pattern) || text.endsWith("." + pattern);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < pattern.length(); i++) {
            char ch = pattern.charAt(i);
            if (ch == '*') {
                sb.append(".*");
            } else if ("\\.[]{}()+-^$|?".indexOf(ch) >= 0) {
                sb.append('\\').append(ch);
            } else {
                sb.append(ch);
            }
        }
        return text.matches(sb.toString());
    }

    /** 相似度：三元组"重叠系数"（|A∩B| / min(|A|,|B|)），对长载荷不会被稀释。 */
    public static double similarity(String a, String b) {
        Set<String> sa = trigrams(a);
        Set<String> sb = trigrams(b);
        if (sa.isEmpty() || sb.isEmpty()) return 0;
        int inter = 0;
        for (String t : sa) {
            if (sb.contains(t)) inter++;
        }
        return (double) inter / Math.min(sa.size(), sb.size());
    }

    private static Set<String> trigrams(String s) {
        Set<String> out = new HashSet<>();
        String t = s.replaceAll("\\s+", " ").trim();
        if (t.length() < 3) {
            if (!t.isEmpty()) out.add(t);
            return out;
        }
        for (int i = 0; i + 3 <= t.length(); i++) out.add(t.substring(i, i + 3));
        return out;
    }

    public static String help() {
        return "keyword | \"a b\" | ~\"相似文本\" | re:正则 | hex:16 03 ?? 01 | ip:10.0.0.0/24 | "
                + "host:*.example.com | port:443 | proto:tcp | app:TLS | flags:SYN | len>1000 | entropy>7.2 | -排除 | or";
    }
}
