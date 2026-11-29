package com.netdpi.analysis;

import com.netdpi.decode.PacketRecord;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 环境基线：记住“这台机器平时连哪些目的地、访问哪些域名后缀、用哪些 TLS 指纹”。
 *
 * 两个关键设计：
 *  1) **时间衰减**：每个条目记 firstSeen / lastSeen / hits，权重 w = exp(-(now-lastSeen)/tau)。
 *     常用目的地权重接近 1；半年没见过的目的地权重趋近 0，于是“重新出现”也能被判为新——
 *     这正是“旧 C2 复活”最典型的形态。
 *  2) **持久化**：落盘到 data/baseline.tsv（tab 分隔、带表头注释），重启后基线不丢，
 *     否则每重启一次就要重新学习，实战里等于没有基线。
 */
public final class Baseline {

    /** 单条基线记录。 */
    private static final class Entry {
        final long first;
        volatile long last;      // 采集线程写、落盘/接口线程读，需可见性
        volatile int hits;

        Entry(long first, long last, int hits) {
            this.first = first;
            this.last = last;
            this.hits = hits;
        }
    }

    /**
     * 一次观测的结果。
     *
     * @param resurfaced 该键历史上出现过，但按衰减权重已“淡出”，本次重新出现
     */
    public record Result(boolean newDestination, boolean newSni, boolean newJa4,
                         String destination, String sni, String ja4,
                         int knownDestinations, boolean resurfaced) {
    }

    private static final int MAX_KEYS = 20_000;
    /** 应答包等无信息量报文复用的空结果，减少分配。 */
    private static final Result NONE = new Result(false, false, false, "", "", "", 0, false);
    private static final String DEFAULT_FILE = "data/baseline.tsv";
    /** 权重低于此值视为“已淡出”，再次出现按新处理。 */
    private static final double FADE = 0.05;
    /** 权重低于此值在保存时被清理。 */
    private static final double PRUNE = 0.01;
    /** 需要多取一段的常见公共后缀（够用即可，不做完整 PSL）。 */
    private static final Set<String> TWO_LEVEL = Set.of(
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
            "com.hk", "com.tw", "com.sg", "com.au", "co.jp", "co.kr", "com.br", "co.in");

    private final Map<String, Entry> destinations = new ConcurrentHashMap<>();
    private final Map<String, Entry> sniSuffixes = new ConcurrentHashMap<>();
    private final Map<String, Entry> ja4s = new ConcurrentHashMap<>();

    private final long startedAt = System.currentTimeMillis();
    private volatile long warmupMs = 1_500;
    private volatile int warmupPackets = 40;
    private volatile long tauMs = 7L * 24 * 3600 * 1000;
    /** 与 weight()<FADE 等价的时间阈值，热路径只做减法比较。 */
    private volatile long fadeAgeMs = (long) (7L * 24 * 3600 * 1000 * Math.log(1 / FADE));
    private int seen;
    private volatile long loadedEntries;
    private volatile long lastSaveAt;
    private volatile boolean dirty;
    private volatile String lastSaveError = "";

    public Baseline() {
        String tau = System.getProperty("netdpi.baseline.tauMs");
        if (tau != null) {
            try {
                tauMs = Math.max(60_000L, Long.parseLong(tau));
                fadeAgeMs = (long) (tauMs * Math.log(1 / FADE));
            } catch (NumberFormatException ignore) {
            }
        }
        load();
    }

    // ------------------------------------------------------------ 配置

    public void setWarmupMs(long ms) {
        this.warmupMs = Math.max(0, ms);
    }

    public void setWarmupPackets(int n) {
        this.warmupPackets = Math.max(0, n);
    }

    /** 衰减时间常数（毫秒）：越大越“念旧”。 */
    public void setTauMs(long ms) {
        this.tauMs = Math.max(60_000L, ms);
        this.fadeAgeMs = (long) (this.tauMs * Math.log(1 / FADE));
    }

    public long tauMs() {
        return tauMs;
    }

    /** 预热：报文数达标且时间够，或已过 60 秒。 */
    public boolean warmedUp() {
        long elapsed = System.currentTimeMillis() - startedAt;
        return (seen >= warmupPackets && elapsed >= warmupMs) || elapsed >= 60_000;
    }

    public void clear() {
        destinations.clear();
        sniSuffixes.clear();
        ja4s.clear();
        seen = 0;
        loadedEntries = 0;
        save();
    }

    // ------------------------------------------------------------ 观测

    public Result observe(PacketRecord r) {
        seen++;
        long now = System.currentTimeMillis();
        Object sniObj = r.dpi.get("tls.sni");
        Object ja4Obj = r.dpi.get("tls.ja4");
        // 快路径：应答包（本机临时端口）且没有 SNI/JA4 → 无可记录信息，直接返回
        boolean server = r.dport > 0 && r.dport < 32768 && !r.dst.isEmpty();
        if (!server && sniObj == null && ja4Obj == null) return NONE;

        String dest = server ? r.dst + ":" + r.dport : "";
        String sni = sniObj == null ? "" : suffix(sniObj.toString());
        String ja4 = ja4Obj == null ? "" : ja4Obj.toString();

        boolean first = warmedUp();
        boolean resurfaced = false;
        boolean newDest = false;
        boolean newSni = false;
        boolean newJa4 = false;

        if (first && !dest.isEmpty()) {
            Look l = look(destinations, dest, now);
            newDest = l.isNew;
            resurfaced |= l.resurfaced;
        }
        if (first && !sni.isEmpty()) {
            Look l = look(sniSuffixes, sni, now);
            newSni = l.isNew;
            resurfaced |= l.resurfaced;
        }
        if (first && !ja4.isEmpty()) {
            Look l = look(ja4s, ja4, now);
            newJa4 = l.isNew;
            resurfaced |= l.resurfaced;
        }
        if (!newDest && !newSni && !newJa4) return NONE;   // 绝大多数包走这里，零分配
        return new Result(newDest, newSni, newJa4, dest, sni, ja4, destinations.size(), resurfaced);
    }

    private record Look(boolean isNew, boolean resurfaced) {
    }

    /** 查表并按衰减规则判断“是否算新”。 */
    private Look look(Map<String, Entry> map, String key, long now) {
        Entry e = map.get(key);
        if (e == null) {
            if (map.size() >= MAX_KEYS) return new Look(false, false);
            map.put(key, new Entry(now, now, 1));
            dirty = true;
            return new Look(true, false);
        }
        long age = now - e.last;
        e.last = now;
        e.hits++;
        dirty = true;
        if (age >= fadeAgeMs) return new Look(true, true);   // 等价于 weight < FADE：淡出后重现
        return new Look(false, false);
    }

    private double weight(Entry e, long now) {
        double age = Math.max(0, now - e.last);
        return Math.exp(-age / (double) tauMs);
    }

    /** 取域名后缀（最后两段），把 www.a.example.com 归并到 example.com。 */
    public static String suffix(String host) {
        if (host == null || host.isEmpty() || "null".equals(host)) return "";
        String h = host.toLowerCase(Locale.ROOT).trim();
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.isEmpty()) return "";
        if (h.indexOf(':') >= 0 || isDigitsAndDots(h)) return "";   // IP 字面量不进 SNI 表
        String[] parts = h.split("\\.");
        if (parts.length <= 2) return h;
        String last2 = parts[parts.length - 2] + "." + parts[parts.length - 1];
        // 常见二级后缀：BBC.co.uk 应归并到 bbc.co.uk 而不是 co.uk
        if (TWO_LEVEL.contains(last2) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + last2;
        }
        return last2;
    }

    /** 手写判断，避免每包编译正则。 */
    private static boolean isDigitsAndDots(String h) {
        boolean any = false;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (c == '.') continue;
            if (c < '0' || c > '9') return false;
            any = true;
        }
        return any;
    }

    // ------------------------------------------------------------ 持久化

    private Path file() {
        String p = System.getProperty("netdpi.baseline.file");
        return Path.of(p == null || p.isBlank() ? DEFAULT_FILE : p);
    }

    /** 从 data/baseline.tsv 载入（不存在则空基线）。 */
    public synchronized void load() {
        Path p = file();
        if (!Files.isRegularFile(p)) return;
        long n = 0;
        try {
            List<String> lines = Files.readAllLines(p, StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] f = line.split("\t");
                if (f.length < 5) continue;
                Map<String, Entry> target = switch (f[0]) {
                    case "dest" -> destinations;
                    case "sni" -> sniSuffixes;
                    case "ja4" -> ja4s;
                    default -> null;
                };
                if (target == null) continue;
                try {
                    long first = Long.parseLong(f[2]);
                    long last = Long.parseLong(f[3]);
                    int hits = Integer.parseInt(f[4]);
                    target.put(f[1], new Entry(first, last, hits));
                    n++;
                } catch (NumberFormatException ignore) {
                }
            }
            loadedEntries = n;
            pruneAtLoad(System.currentTimeMillis());
        } catch (IOException e) {
            lastSaveError = "载入失败: " + e.getMessage();
        }
    }

    /** 载入后按衰减权重清掉早已失效的条目，并限制条目上限。 */
    private void pruneAtLoad(long now) {
        for (Map<String, Entry> map : List.of(destinations, sniSuffixes, ja4s)) {
            map.entrySet().removeIf(e -> weight(e.getValue(), now) < PRUNE);
            if (map.size() > MAX_KEYS) {
                List<Map.Entry<String, Entry>> list = new ArrayList<>(map.entrySet());
                list.sort((a, b) -> Long.compare(b.getValue().last, a.getValue().last));
                for (int i = MAX_KEYS; i < list.size(); i++) map.remove(list.get(i).getKey());
            }
        }
    }

    /** 写回磁盘；衰减到 PRUNE 以下的条目顺手清理。 */
    public synchronized boolean save() {
        boolean missing = !Files.isRegularFile(file());
        if (!dirty && !missing) return true;          // 无变化不重写
        long now = System.currentTimeMillis();
        StringBuilder sb = new StringBuilder();
        sb.append("# NetDPI baseline v1 — 每行: kind\\tkey\\tfirstSeen\\tlastSeen\\thits\n");
        int kept = 0;
        kept += dump(sb, "dest", destinations, now);
        kept += dump(sb, "sni", sniSuffixes, now);
        kept += dump(sb, "ja4", ja4s, now);
        Path p = file();
        try {
            Path parent = p.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.writeString(p, sb.toString(), StandardCharsets.UTF_8);
            lastSaveAt = now;
            lastSaveError = "";
            dirty = false;
            return true;
        } catch (IOException e) {
            lastSaveError = e.getClass().getSimpleName() + ": " + e.getMessage();
            return false;
        }
    }

    private int dump(StringBuilder sb, String kind, Map<String, Entry> map, long now) {
        int kept = 0;
        for (Map.Entry<String, Entry> e : map.entrySet()) {
            if (weight(e.getValue(), now) < PRUNE) continue;
            sb.append(kind).append('\t').append(e.getKey()).append('\t')
                    .append(e.getValue().first).append('\t').append(e.getValue().last).append('\t')
                    .append(e.getValue().hits).append('\n');
            kept++;
        }
        return kept;
    }

    /** 上次落盘时间（供引擎做定时保存）。 */
    public long lastSaveAt() {
        return lastSaveAt;
    }

    // ------------------------------------------------------------ 视图

    public Map<String, Object> snapshot() {
        long now = System.currentTimeMillis();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("warmedUp", warmedUp());
        m.put("warmupMs", warmupMs);
        m.put("warmupPackets", warmupPackets);
        m.put("seen", seen);
        m.put("tauDays", Math.round(tauMs / 86_400_000.0 * 10) / 10.0);
        m.put("destinations", destinations.size());
        m.put("sniSuffixes", sniSuffixes.size());
        m.put("ja4", ja4s.size());
        m.put("loadedEntries", loadedEntries);
        m.put("persistFile", file().toString());
        m.put("lastSaveAt", lastSaveAt);
        m.put("lastSaveError", lastSaveError);
        m.put("newest", recentKeys(destinations, now, 6));
        m.put("fading", fadingKeys(now, 6));
        return m;
    }

    /** 最近出现的目的地（带权重）。 */
    private List<Map<String, Object>> recentKeys(Map<String, Entry> map, long now, int n) {
        List<Map.Entry<String, Entry>> list = new ArrayList<>(map.entrySet());
        list.sort((a, b) -> Long.compare(b.getValue().last, a.getValue().last));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<String, Entry> e : list) {
            if (out.size() >= n) break;
            out.add(row(e.getKey(), e.getValue(), now));
        }
        return out;
    }

    /** 权重最低（快被遗忘）的目的地，便于观察衰减效果。 */
    private List<Map<String, Object>> fadingKeys(long now, int n) {
        List<Map.Entry<String, Entry>> list = new ArrayList<>(destinations.entrySet());
        list.sort((a, b) -> Double.compare(weight(a.getValue(), now), weight(b.getValue(), now)));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<String, Entry> e : list) {
            if (out.size() >= n) break;
            out.add(row(e.getKey(), e.getValue(), now));
        }
        return out;
    }

    private Map<String, Object> row(String key, Entry e, long now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("key", key);
        m.put("hits", e.hits);
        m.put("weight", Math.round(weight(e, now) * 1000) / 1000.0);
        m.put("lastSeen", e.last);
        return m;
    }
}
