package com.netdpi.analysis;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * JA4 指纹解读与已知客户端比对。
 *
 * 两点说明（避免过度声称）：
 *  1) JA4_a 段（如 t13d1516h2）是**结构特征**：协议/版本/是否带 SNI/套件数/扩展数/ALPN，
 *     只能说明“这类客户端长什么样”，不能唯一定位到某个产品；
 *  2) 要精确到产品，需要**完整哈希**（后两段），而哈希与具体版本、扩展顺序有关，
 *     因此内置表只给结构解读，产品名来自 rules/ja4-known.txt（可自行用真实抓包补充）。
 */
public final class Ja4Db {

    /** 一条已知指纹记录；pattern 支持 * 通配，hash 为 * 表示只按结构匹配。 */
    public record Entry(String pattern, String hash, String product, String kind, String note) {
    }

    /** 匹配结果。product 为空表示只做了结构解读。 */
    public record Match(String product, String kind, int confidence, String summary, String how) {
        public boolean exactProduct() {
            return !product.isEmpty();
        }
    }

    private static final String DEFAULT_FILE = "rules/ja4-known.txt";
    private static final List<Entry> ENTRIES = new ArrayList<>();
    /** 通配模式缓存：每个 ClientHello 都会查表，避免重复编译正则。 */
    private static final Map<String, Pattern> PATTERN_CACHE = new ConcurrentHashMap<>();

    static {
        reload();
    }

    private Ja4Db() {
    }

    /** 重新读取 rules/ja4-known.txt（不存在则只用内置结构解读）。 */
    public static synchronized void reload() {
        ENTRIES.clear();
        PATTERN_CACHE.clear();
        Path p = Path.of(DEFAULT_FILE);
        if (Files.isRegularFile(p)) {
            try {
                for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) {
                    String s = line.trim();
                    if (s.isEmpty() || s.startsWith("#")) continue;
                    String[] f = s.split("\\|");
                    if (f.length < 4) continue;
                    ENTRIES.add(new Entry(f[0].trim(), f[1].trim(), f[2].trim(), f[3].trim(),
                            f.length > 4 ? f[4].trim() : ""));
                }
            } catch (IOException ignore) {
                // 读不到就退回纯结构解读
            }
        }
    }

    public static int entryCount() {
        return ENTRIES.size();
    }

    /**
     * 解读一个 JA4 指纹：先查已知表（完整哈希 > 精确 a 段 > 通配 a 段），
     * 都未命中时只返回结构摘要。
     */
    public static Match match(String ja4) {
        if (ja4 == null || ja4.isBlank()) return null;
        String[] parts = ja4.split("_");
        String a = parts.length > 0 ? parts[0] : ja4;
        String hash = parts.length > 2 ? parts[1] + "_" + parts[2] : "";

        for (Entry e : ENTRIES) {
            if (!e.hash().isEmpty() && !"*".equals(e.hash()) && hash.equalsIgnoreCase(e.hash())
                    && wildcard(e.pattern(), a)) {
                return new Match(e.product(), e.kind(), 92, structural(a), "完整哈希匹配");
            }
        }
        for (Entry e : ENTRIES) {
            if (("*".equals(e.hash()) || e.hash().isEmpty()) && e.pattern().equalsIgnoreCase(a)) {
                return new Match(e.product(), e.kind(), 72, structural(a), "JA4_a 精确匹配");
            }
        }
        for (Entry e : ENTRIES) {
            if (("*".equals(e.hash()) || e.hash().isEmpty()) && e.pattern().contains("*")
                    && wildcard(e.pattern(), a)) {
                return new Match(e.product(), e.kind(), 48, structural(a), "JA4_a 通配匹配");
            }
        }
        return new Match("", "unknown", 0, structural(a), "未命中已知库");
    }

    /** 把 JA4_a 拆成可读结构：t13d1516h2 → TLS1.3 / 有SNI / 15 套件 / 16 扩展 / h2。 */
    public static String structural(String a) {
        if (a == null || a.length() < 8) return "结构无法解析";
        String proto = a.substring(0, 1).toLowerCase(Locale.ROOT);
        String ver = a.substring(1, 3);
        String sni = a.substring(3, 4);
        String ciphers = a.substring(4, 6);
        String exts = a.substring(6, 8);
        String alpn = a.length() >= 10 ? a.substring(8, 10) : a.substring(8);
        String v = switch (ver) {
            case "13" -> "TLS1.3";
            case "12" -> "TLS1.2";
            case "11" -> "TLS1.1";
            case "10" -> "TLS1.0";
            default -> "版本 " + ver;
        };
        String s = "d".equals(sni) ? "有SNI" : "i".equals(sni) ? "无SNI" : "SNI?" ;
        String p = "t".equals(proto) ? "TCP" : "q".equals(proto) ? "QUIC" : proto.toUpperCase(Locale.ROOT);
        String al = switch (alpn) {
            case "h2" -> "h2";
            case "h1" -> "http/1.1";
            case "00" -> "无ALPN";
            default -> "ALPN " + alpn;
        };
        return String.format(Locale.ROOT, "%s %s · %s · %s 套件 · %s 扩展 · %s", p, v, s, ciphers, exts, al);
    }

    /** 简单通配匹配（只支持 *）。 */
    private static boolean wildcard(String pattern, String text) {
        if (pattern == null || text == null) return false;
        if (!pattern.contains("*")) return pattern.equalsIgnoreCase(text);
        Pattern p = PATTERN_CACHE.computeIfAbsent(pattern, k ->
                Pattern.compile("(?i)" + k.replace(".", "\\.").replace("*", ".*")));
        return p.matcher(text).matches();
    }

}
