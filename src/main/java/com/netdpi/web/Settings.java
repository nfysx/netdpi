package com.netdpi.web;

import com.netdpi.util.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 运行期设置（目前只有 ECHConfig），存到 {@code data/settings.json}。
 *
 * <p>放在服务端而不是 localStorage：ECH 探测由后端发起，配置必须在后端能读到；
 * 同时避免把可能带隐私含义的配置写进浏览器存储。
 */
public final class Settings {

    private static final Path FILE = Paths.get("data", "settings.json");
    private static volatile Map<String, String> cache;

    private Settings() {
    }

    public static synchronized Map<String, String> load() {
        if (cache != null) return cache;
        Map<String, String> m = new LinkedHashMap<>();
        try {
            if (Files.exists(FILE)) {
                String txt = Files.readString(FILE, StandardCharsets.UTF_8);
                Map<String, String> parsed = Json.flatParse(txt);
                m.putAll(parsed);
            }
        } catch (IOException | RuntimeException ignore) {
        }
        cache = m;
        return cache;
    }

    public static synchronized void save(Map<String, String> patch) {
        Map<String, String> m = new LinkedHashMap<>(load());
        m.putAll(patch);
        cache = m;
        try {
            Files.createDirectories(FILE.getParent());
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, String> e : m.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                sb.append(Json.write(e.getKey())).append(':').append(Json.write(e.getValue()));
            }
            sb.append('}');
            Files.writeString(FILE, sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException ignore) {
        }
    }

    public static String echConfig() {
        return load().getOrDefault("echConfig", "");
    }

    /** 定向「端口扫描」时，除报文自身端口外一起扫的常见端口。 */
    public static String scanExtraPorts() {
        return load().getOrDefault("scanExtraPorts",
                "21,22,23,80,443,445,3306,3389,8080,8443");
    }

    public static String dnsSpoofIp() {
        return load().getOrDefault("dnsSpoofIp", "10.0.0.1");
    }

    /** 终端口令；首次访问自动生成并落盘，之后保持不变。 */
    public static synchronized String terminalToken() {
        String t = load().get("terminalToken");
        if (t == null || t.length() < 16) {
            t = randomToken();
            save(Map.of("terminalToken", t));
        }
        return t;
    }

    public static String terminalAllow() {
        return load().getOrDefault("terminalAllow", "127.0.0.1/32,::1/128");
    }

    /** 认证窗口秒数（默认 30：允许输错后重试，连续错 5 次才锁）。 */
    public static int terminalAuthSec() {
        try {
            return Math.max(5, Math.min(300,
                    Integer.parseInt(load().getOrDefault("terminalAuthSec", "30"))));
        } catch (NumberFormatException e) {
            return 30;
        }
    }

    public static int terminalIdleSec() {
        try {
            return Math.max(30, Math.min(7200,
                    Integer.parseInt(load().getOrDefault("terminalIdleSec", "600"))));
        } catch (NumberFormatException e) {
            return 600;
        }
    }

    private static String randomToken() {
        byte[] b = new byte[24];
        new java.security.SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
