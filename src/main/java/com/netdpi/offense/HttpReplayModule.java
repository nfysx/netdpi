package com.netdpi.offense;

import com.netdpi.pcap.PcapReader;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * HTTP 请求重放（纯 Java）：从 pcap 里提取明文 HTTP 请求，按原 Host 重新发一遍。
 * 用途：验证 CLEARTEXT_CRED / KEYWORD_HIT 等规则；只重放 GET/POST 的请求头+体，不碰 TLS。
 */
final class HttpReplayModule extends JavaModule {

    @Override
    public String id() {
        return "http-replay";
    }

    @Override
    public String name() {
        return "HTTP 请求重放（验证明文规则）";
    }

    @Override
    public String risk() {
        return "medium";
    }

    @Override
    public String requires() {
        return "无（纯 Java）；需要一个含明文 HTTP 的 pcap";
    }

    @Override
    public List<String> describe(Map<String, String> args) {
        String file = args.getOrDefault("file", "samples/demo.pcap");
        String limit = args.getOrDefault("limit", "20");
        List<String> out = new ArrayList<>();
        out.add("从 " + file + " 中提取最多 " + limit + " 条明文 HTTP 请求");
        out.add("按 Host 头重新建连并写入请求（超时 2 s），只读原包不改写");
        return out;
    }

    @Override
    protected void run(Map<String, String> args) throws Exception {
        remember(args);
        Path file = Path.of(args.getOrDefault("file", "samples/demo.pcap"));
        int limit = Integer.parseInt(args.getOrDefault("limit", "20"));
        if (!Files.isRegularFile(file)) {
            log("[error] 找不到文件 " + file);
            return;
        }
        List<byte[]> requests = new ArrayList<>();
        try (InputStream in = Files.newInputStream(file)) {
            PcapReader reader = new PcapReader(in);
            PcapReader.RawFrame f;
            while ((f = reader.next()) != null && requests.size() < limit && !stopping()) {
                byte[] payload = payloadOf(f.data());
                if (payload == null) continue;
                if (looksLikeHttpRequest(payload)) requests.add(payload);
            }
        }
        progress(0, requests.size());
        log("提取到 " + requests.size() + " 条 HTTP 请求");
        int ok = 0;
        int done = 0;
        for (byte[] req : requests) {
            if (stopping()) break;
            done++;
            try {
                String text = new String(req, StandardCharsets.ISO_8859_1);
                String host = header(text, "Host");
                if (host.isBlank()) {
                    log("skip：没有 Host 头");
                    continue;
                }
                int contentLength = intHeader(text, "Content-Length");
                if (contentLength > 0 && !text.contains("\r\n\r\n")) {
                    log("提示：请求头未在单个分片中结束，本次只重放已捕获部分");
                }
                int port = 80;
                if (host.contains(":")) {
                    String[] hp = host.split(":", 2);
                    host = hp[0];
                    port = Integer.parseInt(hp[1].trim());
                }
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(host, port), 2000);
                    s.setSoTimeout(2000);
                    OutputStream os = s.getOutputStream();
                    os.write(req);
                    os.flush();
                    ok++;
                    log("replay " + host + ":" + port + " " + firstLine(text));
                }
            } catch (Exception e) {
                log("fail：" + e.getClass().getSimpleName() + " " + e.getMessage());
            }
            progress(done, requests.size());
        }
        log("完成：成功 " + ok + "/" + requests.size());
    }

    /** 取以太网/IP/TCP 之后的载荷；不认识的链路直接放弃。 */
    private static byte[] payloadOf(byte[] frame) {
        if (frame == null || frame.length < 54) return null;
        int off = 14;
        int etherType = ((frame[12] & 0xff) << 8) | (frame[13] & 0xff);
        if (etherType == 0x8100 && frame.length > 18) {         // VLAN
            off += 4;
            etherType = ((frame[16] & 0xff) << 8) | (frame[17] & 0xff);
        }
        if (etherType != 0x0800) return null;
        int ihl = (frame[off] & 0x0f) * 4;
        if (ihl < 20) return null;
        int proto = frame[off + 9] & 0xff;
        if (proto != 6) return null;
        int tcp = off + ihl;
        if (frame.length <= tcp + 20) return null;
        int dataOff = ((frame[tcp + 12] >> 4) & 0x0f) * 4;   // TCP 数据偏移在高 4 位
        if (dataOff < 20) return null;
        int payloadOff = tcp + dataOff;
        if (payloadOff >= frame.length) return null;
        byte[] out = new byte[frame.length - payloadOff];
        System.arraycopy(frame, payloadOff, out, 0, out.length);
        return out;
    }

    private static boolean looksLikeHttpRequest(byte[] p) {
        if (p.length < 16) return false;
        String head = new String(p, 0, Math.min(16, p.length), StandardCharsets.ISO_8859_1)
                .toUpperCase(Locale.ROOT);
        return head.startsWith("GET ") || head.startsWith("POST ") || head.startsWith("HEAD ")
                || head.startsWith("PUT ") || head.startsWith("DELETE ");
    }

    private static String header(String text, String name) {
        for (String line : text.split("\r\n")) {
            int c = line.indexOf(':');
            if (c > 0 && line.substring(0, c).trim().equalsIgnoreCase(name)) {
                return line.substring(c + 1).trim();
            }
        }
        return "";
    }

    private static int intHeader(String text, String name) {
        try {
            String v = header(text, name);
            return v.isEmpty() ? 0 : Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String firstLine(String text) {
        int i = text.indexOf("\r\n");
        return i > 0 ? text.substring(0, i) : text;
    }
}
