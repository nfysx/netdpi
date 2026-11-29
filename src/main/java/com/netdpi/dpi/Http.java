package com.netdpi.dpi;

import com.netdpi.util.Bytes;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 单向 HTTP 报文解析器（有状态、支持 keep-alive 上的多条消息）。
 *
 * 实现要点：
 *  - 用字节缓冲累积报文头，只在找到空行时才做一次 String 解码（避免每字节 toString 的 O(n²)）；
 *  - 头部扫描从上次位置继续，畸形长头不会退化成平方复杂度；
 *  - 按 Content-Length 消费报文体，消费完回到"等下一条消息"，因此同一连接上的多个请求都能逐条识别。
 */
public final class Http {

    private static final List<String> METHODS =
            List.of("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND");

    private static final int MAX_HEAD = 32768;

    public static final class Msg {
        public boolean request;
        public String method = "";
        public String uri = "";
        public String version = "";
        public String status = "";
        public String firstLine = "";
        public final Map<String, String> headers = new LinkedHashMap<>();
        public int bodyLength;
        public int bodyBytes;
        public String bodyHint = "";

        public String header(String name) {
            return headers.getOrDefault(name.toLowerCase(Locale.ROOT), "");
        }

        public String host() {
            return header("host");
        }

        public String userAgent() {
            return header("user-agent");
        }

        public String contentType() {
            return header("content-type");
        }
    }

    private byte[] head = new byte[512];
    private int headLen;
    private int scanFrom = 3;
    private boolean inBody;
    private int remaining;
    private boolean blocked;

    /** 已解析出的消息条数，供 DPI 判断"本包是否带来新消息"。 */
    public long msgCount;
    public Msg current;

    public boolean valid() {
        return current != null && !current.firstLine.isEmpty();
    }

    public void feed(byte[] b, int off, int len) {
        int i = off;
        int end = off + len;
        while (i < end) {
            if (blocked) return;
            if (inBody) {
                int take = Math.min(end - i, remaining);
                if (current != null) {
                    if (current.bodyHint.isEmpty() && take > 0) {
                        current.bodyHint = Bytes.ascii(b, i, Math.min(take, 96));
                    }
                    current.bodyBytes += take;
                }
                i += take;
                remaining -= take;
                if (remaining <= 0) inBody = false;
                continue;
            }
            if (headLen == head.length) {
                if (headLen >= MAX_HEAD) {
                    headLen = 0;
                    scanFrom = 3;
                    blocked = true;
                    return;
                }
                head = Arrays.copyOf(head, Math.min(MAX_HEAD + 16, head.length * 2));
            }
            head[headLen++] = b[i++];
            int idx = headerEnd();
            if (idx >= 0) {
                Msg m = parseHead(head, idx);
                headLen = 0;
                scanFrom = 3;
                if (head.length > 4096) head = new byte[512];   // 长头解析完就缩容，避免按流占用大缓冲
                if (m != null) {
                    current = m;
                    msgCount++;
                    if (m.bodyLength > 0) {
                        inBody = true;
                        remaining = m.bodyLength;
                    }
                } else {
                    blocked = true;                 // 不是 HTTP 报文头，停止解析该方向
                    return;
                }
            }
        }
    }

    /** 返回头部结束位置（空行之前），找不到返回 -1；只扫描新增字节。 */
    private int headerEnd() {
        for (int i = Math.max(3, scanFrom); i < headLen; i++) {
            if (i >= 4 && head[i] == '\n' && head[i - 1] == '\r' && head[i - 2] == '\n' && head[i - 3] == '\r') {
                return i - 3;
            }
            if (head[i] == '\n' && head[i - 1] == '\n') {
                return i - 1;
            }
        }
        scanFrom = Math.max(3, headLen - 3);
        return -1;
    }

    private Msg parseHead(byte[] buf, int len) {
        String block = new String(buf, 0, len, StandardCharsets.ISO_8859_1);
        String[] lines = block.split("\r?\n");
        if (lines.length == 0 || lines[0].isBlank()) return null;
        Msg m = new Msg();
        m.firstLine = lines[0].trim();
        String[] p = m.firstLine.split(" +");
        if (m.firstLine.startsWith("HTTP/")) {
            m.request = false;
            if (p.length >= 2) {
                m.version = p[0];
                m.status = p[1];
            }
            if (m.status.isEmpty() || !Character.isDigit(m.status.charAt(0))) return null;
        } else if (p.length >= 3 && METHODS.contains(p[0])) {
            m.request = true;
            m.method = p[0];
            m.uri = p[1];
            m.version = p[2];
        } else {
            return null;
        }
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c > 0) {
                m.headers.put(lines[i].substring(0, c).trim().toLowerCase(Locale.ROOT),
                        lines[i].substring(c + 1).trim());
            }
        }
        String te = m.header("transfer-encoding").toLowerCase(Locale.ROOT);
        if (te.contains("chunked")) {
            // 分块编码长度不定，到此为止（避免把分块体误判成后续报文）
            blocked = true;
            m.bodyLength = 0;
        } else {
            try {
                m.bodyLength = Math.max(0, Integer.parseInt(m.header("content-length").trim()));
            } catch (NumberFormatException e) {
                m.bodyLength = 0;
            }
        }
        if (!m.request) {
            int code = 0;
            try {
                code = Integer.parseInt(m.status);
            } catch (NumberFormatException ignore) {
            }
            if (code == 204 || code == 304 || (code >= 100 && code < 200)) m.bodyLength = 0;
        }
        return m;
    }

    // ------------------------------------------------------ 便捷访问器

    public String host() {
        return current == null ? "" : current.host();
    }

    public String userAgent() {
        return current == null ? "" : current.userAgent();
    }

    public String contentType() {
        return current == null ? "" : current.contentType();
    }

    public String method() {
        return current == null ? "" : current.method;
    }

    public String uri() {
        return current == null ? "" : current.uri;
    }

    public String status() {
        return current == null ? "" : current.status;
    }

    public int bodyBytes() {
        return current == null ? 0 : current.bodyBytes;
    }

    /** 新的 TCP 连接开始：清空报文状态，但保留累计消息计数。 */
    public void reset() {
        headLen = 0;
        scanFrom = 3;
        if (head.length > 4096) head = new byte[512];
        inBody = false;
        remaining = 0;
        blocked = false;
        current = null;
    }

    /** 从 URI / 头部里提取疑似明文凭据，返回可读描述或空串。 */
    public String credentialHint() {
        if (current == null) return "";
        String auth = current.header("authorization");
        if (!auth.isEmpty()) {
            if (auth.toLowerCase(Locale.ROOT).startsWith("basic ")) {
                try {
                    byte[] raw = java.util.Base64.getDecoder().decode(auth.substring(6).trim());
                    return "HTTP Basic " + new String(raw, StandardCharsets.ISO_8859_1);
                } catch (RuntimeException e) {
                    return "HTTP Basic (base64)";
                }
            }
            if (auth.toLowerCase(Locale.ROOT).startsWith("digest ")) return "HTTP Digest";
        }
        for (String key : new String[]{"password", "passwd", "pwd", "token", "access_token", "apikey", "api_key"}) {
            for (String src : new String[]{current.uri, current.firstLine}) {
                int i = src.toLowerCase(Locale.ROOT).indexOf(key + "=");
                if (i >= 0) {
                    int start = i + key.length() + 1;
                    int e2 = start;
                    while (e2 < src.length() && e2 - start < 40 && "& #".indexOf(src.charAt(e2)) < 0) e2++;
                    String v = src.substring(start, e2);
                    if (!v.isEmpty()) return "HTTP " + key + "=" + v;
                }
            }
        }
        return "";
    }
}
