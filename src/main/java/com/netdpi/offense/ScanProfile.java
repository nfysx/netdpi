package com.netdpi.offense;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 扫描画像：把一次端口扫描的结果固化下来，回答「谁、扫了多大范围、结果像什么」。
 *
 * <p>判定（verdict）只看本次扫描的相对关系，不做外部推测：
 * <ul>
 *   <li>{@code proxy-intercepted}：所有端口都「连上但无响应」——多半是代理/中间设备接管，扫描结论不可信</li>
 *   <li>{@code all-filtered}：一个都没连上（open=open?=0）</li>
 *   <li>{@code service-discovery}：少量端口开放（open 占总数的 20% 以下）</li>
 *   <li>{@code open-heavy}：开放比例超过 50%，像是服务主机而不是扫描</li>
 *   <li>{@code broad-scan}：端口数 ≥ 100 且开放比例不高，典型端口扫描</li>
 * </ul>
 *
 * <p>存储：{@code data/scan-profiles.tsv}，一行一次扫描（追加写，超过 500 行自动只留最近 300 行）。
 */
public final class ScanProfile {

    public record Result(String ts, String target, String ports, int total, int open,
                         int uncertain, int closed, int timeout, String verdict,
                         long elapsedMs, String openList) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ts", ts);
            m.put("target", target);
            m.put("ports", ports);
            m.put("total", total);
            m.put("open", open);
            m.put("uncertain", uncertain);
            m.put("closed", closed);
            m.put("timeout", timeout);
            m.put("verdict", verdict);
            m.put("elapsedMs", elapsedMs);
            m.put("openList", openList);
            return m;
        }
    }

    private static final Path FILE = Paths.get("data", "scan-profiles.tsv");
    private static final int MAX_LINES = 500;
    private static final int KEEP_LINES = 300;

    private ScanProfile() {
    }

    /** 判定这次扫描像什么。 */
    public static String verdict(int total, int open, int uncertain, int closed, int timeout) {
        if (total <= 0) return "empty";
        if (uncertain == total) return "proxy-intercepted";
        if (open == 0 && uncertain == 0) return "all-filtered";
        double ratio = (double) open / total;
        if (ratio > 0.5) return "open-heavy";
        if (total >= 100) return "broad-scan";
        return "service-discovery";
    }

    public static String verdictText(String verdict) {
        return switch (verdict) {
            case "proxy-intercepted" -> "全部端口可连但无响应（疑似代理接管，结论不可信）";
            case "all-filtered" -> "全部未连上（过滤或防火墙拦截）";
            case "service-discovery" -> "少量端口开放（像服务探测）";
            case "open-heavy" -> "大量端口开放（像服务主机，不像扫描）";
            case "broad-scan" -> "大范围扫描且开放很少（典型端口扫描）";
            default -> "无结果";
        };
    }

    /** 记录一次扫描；返回生成的行（供模块日志直接复用）。 */
    public static synchronized Result record(String target, String ports, int total, int open,
                                             int uncertain, int closed, int timeout,
                                             long elapsedMs, List<Integer> openPorts) {
        String ts = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        String list = openPorts == null ? "" : String.join(",", openPorts.stream()
                .limit(10).map(String::valueOf).toArray(String[]::new));
        Result r = new Result(ts, target, ports, total, open, uncertain, closed, timeout,
                verdict(total, open, uncertain, closed, timeout), elapsedMs, list);
        append(r);
        return r;
    }

    public static synchronized List<Result> recent(int limit) {
        List<Result> out = new ArrayList<>();
        if (!Files.exists(FILE)) return out;
        try {
            List<String> lines = Files.readAllLines(FILE, StandardCharsets.UTF_8);
            for (int i = lines.size() - 1; i >= 0 && out.size() < limit; i--) {
                Result r = parse(lines.get(i));
                if (r != null) out.add(r);
            }
        } catch (IOException ignore) {
        }
        return out;
    }

    private static Result parse(String line) {
        String[] f = line.split("\t", -1);
        if (f.length < 10) return null;
        try {
            return new Result(f[0], f[1], f[2], Integer.parseInt(f[3]), Integer.parseInt(f[4]),
                    Integer.parseInt(f[5]), Integer.parseInt(f[6]), Integer.parseInt(f[7]),
                    f[8], Long.parseLong(f[9]), f.length > 10 ? f[10] : "");
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static void append(Result r) {
        try {
            Files.createDirectories(FILE.getParent());
            List<String> lines = Files.exists(FILE)
                    ? new ArrayList<>(Files.readAllLines(FILE, StandardCharsets.UTF_8))
                    : new ArrayList<>();
            lines.add(String.join("\t", r.ts(), r.target(), r.ports(), String.valueOf(r.total()),
                    String.valueOf(r.open()), String.valueOf(r.uncertain()), String.valueOf(r.closed()),
                    String.valueOf(r.timeout()), r.verdict(), String.valueOf(r.elapsedMs()), r.openList()));
            if (lines.size() > MAX_LINES) {
                lines = new ArrayList<>(lines.subList(lines.size() - KEEP_LINES, lines.size()));
            }
            Files.write(FILE, lines, StandardCharsets.UTF_8);
        } catch (IOException ignore) {
        }
    }
}
