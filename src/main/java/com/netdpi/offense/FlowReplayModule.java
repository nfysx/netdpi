package com.netdpi.offense;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 定向 HTTP 重放：把检测侧选中那条报文里的请求原样发给目标（默认取该报文的目的 IP:端口）。
 *
 * <p>与 {@link HttpReplayModule} 的区别：那个从 pcap 里"找一批"请求再发，这个只发"你点中的这一条"，
 * 用于验证某条可疑请求能不能触发检测规则/告警。
 */
public final class FlowReplayModule extends JavaModule {

    @Override
    public String id() {
        return "flow-http";
    }

    @Override
    public String name() {
        return "定向 HTTP 重放（对选中的报文）";
    }

    @Override
    public String risk() {
        return "low";
    }

    @Override
    public String requires() {
        return "无（纯 Java）；由检测侧「对该流量发起攻击」按钮传入报文内容";
    }

    @Override
    protected void run(Map<String, String> args) throws Exception {
        String host = args.getOrDefault("host", "127.0.0.1");
        int port = parseInt(args.getOrDefault("port", "80"), 80);
        String listB64 = args.getOrDefault("b64list", "");
        if (!listB64.isBlank()) {
            session(host, port, Base64.getDecoder().decode(listB64));
            return;
        }
        String b64 = args.getOrDefault("b64", "");
        if (b64.isBlank()) {
            log("[跳过] 没有拿到报文内容（请在报文详情里点「HTTP 重放」）");
            return;
        }
        byte[] payload = Base64.getDecoder().decode(b64);
        String firstLine = new String(payload, StandardCharsets.ISO_8859_1).split("\r\n", 2)[0];
        log("重放 " + host + ":" + port + " · " + payload.length + " 字节 · " + firstLine);
        progress(0, 1);
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 2000);
            s.setSoTimeout(2500);
            OutputStream out = s.getOutputStream();
            out.write(payload);
            out.flush();
            byte[] buf = new byte[512];
            int n = s.getInputStream().read(buf);
            if (n > 0) {
                String resp = new String(buf, 0, n, StandardCharsets.ISO_8859_1);
                log("← " + resp.split("\r\n", 2)[0]);
            } else {
                log("← 无响应（对端关闭）");
            }
        } catch (Exception e) {
            log("[失败] " + e.getClass().getSimpleName() + "：" + e.getMessage());
        }
        progress(1, 1);
        log("[done] 定向重放结束");
    }

    /**
     * 会话级重放：同一个 TCP 连接里按顺序发多条请求，维护 Cookie 罐（Set-Cookie → 后续 Cookie）。
     * 请求之间用 \0 分隔（WebServer 从同一条流里按报文号取出来）。
     */
    private void session(String host, int port, byte[] joined) {
        String[] parts = new String(joined, StandardCharsets.ISO_8859_1).split("\u0000");
        java.util.Map<String, String> cookies = new java.util.LinkedHashMap<>();
        log("会话重放 " + host + ":" + port + " · " + parts.length + " 条请求（Cookie 罐开启）");
        progress(0, parts.length);
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 2500);
            s.setSoTimeout(3000);
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            for (int i = 0; i < parts.length && !stopping(); i++) {
                String req = parts[i];
                if (req.isBlank()) continue;
                String withCookie = addCookie(req, cookies);
                out.write(withCookie.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                Resp resp = readResponse(in);
                String head = resp.head();
                String status = head.isEmpty() ? "（无响应）" : head.split("\r\n", 2)[0];
                collectCookies(head, cookies);
                if (resp.closed()) {
                    log((i + 1) + "/" + parts.length + " " + withCookie.split("\r\n", 2)[0] + "  →  " + status);
                    progress(i + 1, parts.length);
                    log("（服务端关闭连接，剩余请求未发送）");
                    break;
                }
                String firstLine = withCookie.split("\r\n", 2)[0];
                log((i + 1) + "/" + parts.length + " " + firstLine + "  →  " + status);
                progress(i + 1, parts.length);
            }
        } catch (Exception e) {
            log("[失败] " + e.getClass().getSimpleName() + "：" + e.getMessage());
        }
        log("[done] 会话重放结束（Cookie 数 " + cookies.size() + "）");
    }

    private static String addCookie(String req, java.util.Map<String, String> cookies) {
        if (cookies.isEmpty() || req.toLowerCase().contains("\r\ncookie:")) return req;
        StringBuilder jar = new StringBuilder();
        cookies.forEach((k, v) -> jar.append(k).append('=').append(v).append("; "));
        int idx = req.indexOf("\r\n\r\n");
        if (idx < 0) return req;
        return req.substring(0, idx) + "\r\nCookie: " + jar.toString().trim() + req.substring(idx);
    }

    private static void collectCookies(String head, java.util.Map<String, String> cookies) {
        for (String line : head.split("\r\n")) {
            if (!line.toLowerCase().startsWith("set-cookie:")) continue;
            String kv = line.substring("set-cookie:".length()).trim();
            int semi = kv.indexOf(';');
            if (semi > 0) kv = kv.substring(0, semi);
            int eq = kv.indexOf('=');
            if (eq > 0) cookies.put(kv.substring(0, eq).trim(), kv.substring(eq + 1).trim());
        }
    }

    /** 一条响应：原始头 + 服务端是否已关闭连接（关闭后不能再发下一条）。 */
    private record Resp(String head, boolean closed) {
    }

    /**
     * 读一条完整响应：先把头读完，再按 Transfer-Encoding / Content-Length 把正文吞掉，
     * 否则下一条响应会从上一段的正文中间开始读，日志里的状态行全是错的。
     */
    private static Resp readResponse(InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        int state = 0;
        while (buf.size() < 64 * 1024) {
            int b = in.read();
            if (b < 0) break;
            buf.write(b);
            if (b == '\r' && (state == 0 || state == 2)) state++;
            else if (b == '\n' && (state == 1 || state == 3)) state++;
            else state = 0;
            if (state == 4) break;
        }
        String head = buf.toString(StandardCharsets.ISO_8859_1);
        if (head.isEmpty()) return new Resp("", true);

        boolean chunked = false;
        int contentLength = -1;
        for (String line : head.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim().toLowerCase();
            String value = line.substring(colon + 1).trim();
            if (name.equals("transfer-encoding") && value.toLowerCase().contains("chunked")) {
                chunked = true;
            } else if (name.equals("content-length")) {
                try {
                    contentLength = Integer.parseInt(value);
                } catch (NumberFormatException ignore) {
                }
            }
        }
        if (chunked) {
            skipChunked(in);
            return new Resp(head, false);
        }
        if (contentLength >= 0) {
            skipN(in, Math.min(contentLength, 4 * 1024 * 1024));
            return new Resp(head, false);
        }
        // HTTP/1.0 或 Connection: close：没有长度信息，只能读到 EOF
        drain(in);
        return new Resp(head, true);
    }

    private static void skipChunked(InputStream in) throws java.io.IOException {
        for (int guard = 0; guard < 100_000; guard++) {
            String line = readLine(in);
            if (line == null) return;
            int semi = line.indexOf(';');
            String hex = (semi >= 0 ? line.substring(0, semi) : line).trim();
            int size;
            try {
                size = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                return;
            }
            if (size == 0) {
                // 吃掉 trailer 直到空行
                for (int i = 0; i < 1000; i++) {
                    String t = readLine(in);
                    if (t == null || t.isEmpty()) return;
                }
                return;
            }
            skipN(in, size + 2);             // 数据 + CRLF
        }
    }

    private static String readLine(InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') break;
            if (b != '\r') buf.write(b);
            if (buf.size() > 8192) break;
        }
        if (b < 0 && buf.size() == 0) return null;
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    private static void skipN(InputStream in, long n) throws java.io.IOException {
        long left = n;
        while (left > 0) {
            long skipped = in.skip(left);
            if (skipped > 0) {
                left -= skipped;
                continue;
            }
            if (in.read() < 0) return;
            left--;
        }
    }

    private static void drain(InputStream in) throws java.io.IOException {
        byte[] buf = new byte[4096];
        long total = 0;
        while (total < 4 * 1024 * 1024) {
            int n = in.read(buf);
            if (n < 0) return;
            total += n;
        }
    }

    @Override
    protected List<String> describe(Map<String, String> args) {
        Map<String, String> a = new LinkedHashMap<>(args);
        return List.of(
                "目标：" + a.getOrDefault("host", "127.0.0.1") + ":" + a.getOrDefault("port", "80"),
                "内容：检测侧选中报文的原始请求字节（base64 传入）",
                "只发一次、只读首行响应，用来验证规则是否会被这条请求触发");
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
