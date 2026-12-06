package com.netdpi.web;

import com.netdpi.fixtures.TrafficFixture;
import com.netdpi.capture.Interfaces;
import com.netdpi.capture.ProcessCaptureSource;
import com.netdpi.analysis.Analyzer;
import com.netdpi.core.Alerts;
import com.netdpi.core.Engine;
import com.netdpi.decode.PacketRecord;
import com.netdpi.query.Fuzzy;
import com.netdpi.util.Json;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.StandardCopyOption;
import java.io.RandomAccessFile;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * 内置 HTTP + WebSocket 服务器（零依赖）：
 *  - HTTP 提供静态页面（类网页前端）与 REST 控制接口
 *  - WebSocket 把抓到的报文、告警、统计实时推给前端
 * 全部基于 ServerSocket 手写，因此不需要 Tomcat / Spring / Jetty。
 */
public final class WebServer implements Closeable {

    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private static final java.util.concurrent.ExecutorService CONN_POOL =
            java.util.concurrent.Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "http-conn");
                t.setDaemon(true);
                return t;
            });

    private static final ExecutorService STARTER = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "engine-starter");
        t.setDaemon(true);
        return t;
    });

    /** 上传上限：256 MB（pcap 常见几十兆，超过就不再接受）。 */
    private static final long MAX_UPLOAD_BYTES = 256L * 1024 * 1024;
    /** 上传文件保留数量（超出按时间清理最旧的）。 */
    private static final int MAX_UPLOADS = 20;

    private final Engine engine;
    private final String host;
    private final int port;
    private final Path webRoot;
    private final Set<Ws> clients = ConcurrentHashMap.newKeySet();
    private final Deque<String> packetQueue = new ArrayDeque<>();
    private ServerSocket server;
    private volatile boolean running;
    private Thread acceptor;
    /** 终端认证失败计数与锁定截止时间（按来源 IP）。 */
    private static final java.util.Map<String, long[]> TERM_FAILS = new java.util.concurrent.ConcurrentHashMap<>();
    private static final int TERM_MAX_FAILS = 5;
    private static final long TERM_LOCK_MS = 5 * 60_000L;
    private Thread broadcaster;

    public WebServer(Engine engine, String host, int port, String webDir) {
        this.engine = engine;
        this.host = host == null || host.isBlank() ? "127.0.0.1" : host;
        this.port = port;
        this.webRoot = Paths.get(webDir == null ? "web" : webDir).toAbsolutePath().normalize();
        // 攻击侧输出 → 告警：模块每吐一行，FindingsBridge 解析成发现后进同一条告警流水
        com.netdpi.offense.FindingsBridge.install(f ->
                engine.alerts().external(f.severity(), f.rule(), f.title(), f.detail(),
                        f.host(), f.port() > 0 ? ("port/" + f.port()) : ""));
    }

    public int port() {
        return port;
    }

    public Path webRoot() {
        return webRoot;
    }

    public int clientCount() {
        return clients.size();
    }

    // ------------------------------------------------------------- 启动 / 关闭

    public void start() throws IOException {
        server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(host, port), 128);
        running = true;

        engine.setPacketSink(this::onPacket);
        engine.setAlertSink(this::onAlert);

        acceptor = new Thread(() -> {
            while (running) {
                try {
                    Socket s = server.accept();
                    CONN_POOL.execute(() -> handleConnection(s));
                } catch (IOException e) {
                    if (running) {
                        // 端口被占用等致命错误由上层捕获；这里只记录
                        System.err.println("[web] accept 失败: " + e.getMessage());
                    }
                    break;
                }
            }
        }, "http-acceptor");
        acceptor.setDaemon(true);
        acceptor.start();

        broadcaster = new Thread(this::broadcastLoop, "ws-broadcaster");
        broadcaster.setDaemon(true);
        broadcaster.start();
    }

    @Override
    public void close() {
        running = false;
        try {
            if (server != null) server.close();
        } catch (IOException ignore) {
        }
        for (Ws c : new ArrayList<>(clients)) c.close();
        clients.clear();
        if (acceptor != null) acceptor.interrupt();
        if (broadcaster != null) broadcaster.interrupt();
    }

    // ------------------------------------------------------------- 推送

    private void onPacket(PacketRecord r) {
        if (clients.isEmpty()) return;
        String json = Json.write(r.toMap(false));
        synchronized (packetQueue) {
            packetQueue.addLast(json);
            while (packetQueue.size() > 4000) packetQueue.removeFirst();
        }
    }

    private void onAlert(Alerts.Alert a) {
        String msg = "{\"t\":\"alert\",\"d\":" + Json.write(a.toMap()) + "}";
        for (Ws c : clients) c.send(msg);
    }

    private void broadcastLoop() {
        long lastStats = 0;
        while (running) {
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                return;
            }
            if (!clients.isEmpty()) {
                List<String> batch = new ArrayList<>(120);
                synchronized (packetQueue) {
                    while (!packetQueue.isEmpty() && batch.size() < 120) batch.add(packetQueue.pollFirst());
                }
                if (!batch.isEmpty()) {
                    StringBuilder sb = new StringBuilder(1024);
                    sb.append("{\"t\":\"packets\",\"d\":[");
                    for (int i = 0; i < batch.size(); i++) {
                        if (i > 0) sb.append(',');
                        sb.append(batch.get(i));
                    }
                    sb.append("]}");
                    String msg = sb.toString();
                    for (Ws c : clients) c.send(msg);
                }
            } else {
                synchronized (packetQueue) {
                    packetQueue.clear();
                }
            }
            long now = System.currentTimeMillis();
            if (now - lastStats >= 1000) {
                lastStats = now;
                if (!clients.isEmpty()) {
                    Map<String, Object> tick = new LinkedHashMap<>();
                    tick.put("status", engine.status());
                    tick.put("stats", engine.statsSnapshot());
                    String msg = "{\"t\":\"tick\",\"d\":" + Json.write(tick) + "}";
                    for (Ws c : clients) c.send(msg);
                }
            }
        }
    }

    // ------------------------------------------------------------- HTTP 处理

    private void handleConnection(Socket socket) {
        boolean keepOpen = false;
        try {
            socket.setSoTimeout(30000);
            socket.setTcpNoDelay(true);
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = socket.getOutputStream();

            Req req = readRequest(in);
            if (req == null) return;

            if ("/ws".equals(req.path)) {
                // WebSocket 升级后这条连接必须保持打开，不能被 try/finally 关掉
                keepOpen = true;
                upgrade(req, socket, in, out);
                return;
            }
            if ("/ws/term".equals(req.path)) {
                keepOpen = true;
                upgradeTerm(req, socket, in, out);
                return;
            }
            Resp resp = route(req);
            writeResponse(out, resp);
        } catch (IOException ignore) {
            // 客户端提前断开属正常现象
        } catch (RuntimeException e) {
            // 单个请求的处理异常不应该污染连接线程
            try {
                writeResponse(socket.getOutputStream(), Resp.error(500,
                        e.getClass().getSimpleName() + ": " + e.getMessage()));
            } catch (IOException ignore) {
            }
        } finally {
            if (!keepOpen) {
                try {
                    socket.close();
                } catch (IOException ignore) {
                }
            }
        }
    }

    private static final class Req {
        String method;
        String path;
        String rawQuery = "";
        Map<String, String> headers = new LinkedHashMap<>();
        byte[] body = new byte[0];
        Map<String, String> query = new LinkedHashMap<>();
        /** 上传请求落盘后的临时文件（仅 /api/upload 使用）。 */
        java.nio.file.Path upload;
    }

    private static final class Resp {
        int status = 200;
        String contentType = "application/json; charset=utf-8";
        byte[] body = new byte[0];

        static Resp json(Object o) {
            Resp r = new Resp();
            r.body = Json.write(o).getBytes(StandardCharsets.UTF_8);
            return r;
        }

        static Resp text(String s, String ct) {
            Resp r = new Resp();
            r.contentType = ct;
            r.body = s.getBytes(StandardCharsets.UTF_8);
            return r;
        }

        static Resp error(int code, String msg) {
            Resp r = new Resp();
            r.status = code;
            r.body = ("{\"error\":" + Json.write(msg) + "}").getBytes(StandardCharsets.UTF_8);
            return r;
        }
    }

    /**
     * 接收上传的 pcap / pcapng。
     *
     * <p>请求体已由 readRequest 落到临时文件，这里同时兼容两种形态：
     * <ul>
     *   <li>裸 body（前端用 XHR 直传文件字节，带 ?name=）</li>
     *   <li>multipart/form-data（curl -F、普通表单提交）——取第一个文件的正文区间</li>
     * </ul>
     * 校验「扩展名 + 文件头」，再落到 data/uploads 下并返回路径。
     */
    /** 设置视图：带上派生字段（首次访问自动生成终端口令）。 */
    private static Map<String, String> settingsView() {
        Map<String, String> out = new LinkedHashMap<>(Settings.load());
        out.put("terminalToken", Settings.terminalToken());
        out.putIfAbsent("terminalAllow", "127.0.0.1/32,::1/128");
        out.putIfAbsent("terminalIdleSec", "600");
        return out;
    }

    /** 取同一条流里所有 HTTP 请求的原始字节，按报文号排序，用 \0 连接（供会话级重放）。 */
    private byte[] sessionPayload(String flowKey) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        if (flowKey == null || flowKey.isEmpty()) return out.toByteArray();
        int count = 0;
        for (PacketRecord p : engine.packetsSnapshot()) {
            if (!flowKey.equals(p.flowKey)) continue;
            if (p.payload == null || p.payload.length == 0) continue;
            String head = new String(p.payload, 0, Math.min(p.payload.length, 8), StandardCharsets.ISO_8859_1);
            if (!head.matches("(?s)^[A-Z]{3,7} .*")) continue;   // 只取请求行开头的报文
            if (count++ > 0) out.write(0);
            out.writeBytes(p.payload);
        }
        return out.toByteArray();
    }

    /** 取该报文的主机名：优先 SNI / HTTP Host，其次目的 IP。 */
    private static String hostOf(PacketRecord p) {
        Object sni = p.dpi.get("tls.sni");
        if (sni != null && !String.valueOf(sni).isEmpty()) return String.valueOf(sni);
        Object h = p.dpi.get("http.host");
        if (h != null && !String.valueOf(h).isEmpty()) return String.valueOf(h);
        return p.dst;
    }

    private Resp handleUpload(Req req) {
        if (!"POST".equals(req.method)) return Resp.error(405, "上传需要 POST 请求");
        if (req.upload == null) {
            return Resp.error(400, "没有收到文件内容（可能超过 256 MB 限制）");
        }
        String raw = req.query.getOrDefault("name", "upload.pcap");
        String name = raw.replaceAll("[\\\\/:*?\"<>|\\r\\n\\t]", "_").trim();
        if (name.isEmpty()) name = "upload.pcap";
        String lower = name.toLowerCase(Locale.ROOT);
        boolean pcapngWanted = lower.endsWith(".pcapng");
        if (!lower.endsWith(".pcap") && !pcapngWanted) {
            // 表单上传时文件名可能只在 Content-Disposition 里，放宽为按内容识别
            if (req.query.containsKey("name")) {
                deleteQuietly(req.upload);
                return Resp.error(400, "只支持 .pcap / .pcapng 文件");
            }
            name = "upload.pcap";
        }

        long size;
        long start = 0;
        long end;
        boolean multipart = false;
        try {
            size = Files.size(req.upload);
            byte[] head = readRange(req.upload, 0, (int) Math.min(4096, size));
            if (head.length >= 2 && head[0] == '-' && head[1] == '-') {
                multipart = true;
                int hdr = indexOf(head, CRLF2, 0);
                if (hdr < 0) {
                    deleteQuietly(req.upload);
                    return Resp.error(400, "multipart 头部不完整");
                }
                start = hdr + CRLF2.length;
                int tailLen = (int) Math.min(4096, size);
                byte[] tail = readRange(req.upload, size - tailLen, tailLen);
                int cut = lastIndexOf(tail, CRLF_DASH);
                end = cut >= 0 ? size - tailLen + cut : size;
            } else {
                end = size;
            }
            if (end - start < 4) {
                deleteQuietly(req.upload);
                return Resp.error(400, "文件太小，不是有效的抓包文件");
            }
            byte[] magicBytes = readRange(req.upload, start, 4);
            if (magicBytes.length < 4) {
                deleteQuietly(req.upload);
                return Resp.error(400, "文件太小，不是有效的抓包文件");
            }
            int magic = ((magicBytes[0] & 0xff) << 24) | ((magicBytes[1] & 0xff) << 16)
                    | ((magicBytes[2] & 0xff) << 8) | (magicBytes[3] & 0xff);
            String format;
            if (magic == 0x0a0d0d0a) {
                format = "pcapng";
            } else if (magic == 0xa1b2c3d4 || magic == 0xd4c3b2a1
                    || magic == 0xa1b23c4d || magic == 0x4d3cb2a1) {
                format = "pcap";
            } else {
                deleteQuietly(req.upload);
                return Resp.error(400, "文件头不是 pcap/pcapng，请确认选择的是抓包文件");
            }

            Path dir = Paths.get("data", "uploads");
            Files.createDirectories(dir);
            Path target = dir.resolve(System.currentTimeMillis() + "-" + name).normalize();
            if (!target.startsWith(dir.normalize())) {
                deleteQuietly(req.upload);
                return Resp.error(400, "文件名不合法");
            }
            if (!multipart && start == 0 && end == size) {
                Files.move(req.upload, target, StandardCopyOption.REPLACE_EXISTING);
            } else {
                copyRange(req.upload, target, start, end);
                deleteQuietly(req.upload);
            }
            pruneUploads(dir);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("file", target.toString().replace('\\', '/'));
            out.put("name", name);
            out.put("size", Files.size(target));
            out.put("format", format);
            return Resp.json(out);
        } catch (IOException e) {
            deleteQuietly(req.upload);
            return Resp.error(500, "读取上传文件失败：" + e.getMessage());
        }
    }

    private static final byte[] CRLF2 = {'\r', '\n', '\r', '\n'};
    private static final byte[] CRLF_DASH = {'\r', '\n', '-', '-'};

    /** 读取文件 [offset, offset+len) 的字节（用于解析文件头/尾）。 */
    private static byte[] readRange(Path p, long offset, int len) throws IOException {
        byte[] buf = new byte[len];
        try (RandomAccessFile raf = new RandomAccessFile(p.toFile(), "r")) {
            if (offset > 0) raf.seek(offset);
            int n = raf.read(buf);
            return n == len ? buf : java.util.Arrays.copyOf(buf, Math.max(0, n));
        }
    }

    /** 把 [start, end) 区间复制到目标文件（大文件流式拷贝，不读进堆）。 */
    private static void copyRange(Path src, Path dst, long start, long end) throws IOException {
        try (InputStream in = Files.newInputStream(src);
             OutputStream os = Files.newOutputStream(dst)) {
            long skip = start;
            while (skip > 0) {
                long s = in.skip(skip);
                if (s <= 0) { in.read(); s = 1; }
                skip -= s;
            }
            byte[] buf = new byte[64 * 1024];
            long left = end - start;
            while (left > 0) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, left));
                if (n < 0) break;
                os.write(buf, 0, n);
                left -= n;
            }
        }
    }

    private static int indexOf(byte[] data, byte[] pat, int from) {
        outer:
        for (int i = Math.max(0, from); i <= data.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if (data[i + j] != pat[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static int lastIndexOf(byte[] data, byte[] pat) {
        outer:
        for (int i = data.length - pat.length; i >= 0; i--) {
            for (int j = 0; j < pat.length; j++) {
                if (data[i + j] != pat[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static void deleteQuietly(Path p) {
        try {
            if (p != null) Files.deleteIfExists(p);
        } catch (IOException ignore) {
        }
    }

    /** 只保留最近 MAX_UPLOADS 个上传文件，避免 data/uploads 无限增长。 */
    private static void pruneUploads(Path dir) {
        try (var stream = Files.list(dir)) {
            List<Path> files = new ArrayList<>();
            stream.filter(Files::isRegularFile).forEach(files::add);
            if (files.size() <= MAX_UPLOADS) return;
            files.sort((a, b) -> {
                try {
                    return Long.compare(Files.getLastModifiedTime(a).toMillis(),
                            Files.getLastModifiedTime(b).toMillis());
                } catch (IOException e) {
                    return 0;
                }
            });
            for (int i = 0; i < files.size() - MAX_UPLOADS; i++) deleteQuietly(files.get(i));
        } catch (IOException ignore) {
        }
    }

    private Req readRequest(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int prev = -1, prev2 = -1, prev3 = -1;
        int b;
        int guard = 0;
        while ((b = in.read()) >= 0) {
            head.write(b);
            if (++guard > 65536) break;
            if (prev3 == '\r' && prev2 == '\n' && prev == '\r' && b == '\n') break;
            prev3 = prev2;
            prev2 = prev;
            prev = b;
        }
        if (head.size() == 0) return null;
        String text = head.toString(StandardCharsets.ISO_8859_1);
        String[] lines = text.split("\r?\n");
        if (lines.length == 0) return null;
        String[] first = lines[0].split(" ");
        if (first.length < 2) return null;
        Req r = new Req();
        r.method = first[0].toUpperCase(Locale.ROOT);
        String target = first[1];
        int qi = target.indexOf('?');
        if (qi >= 0) {
            r.path = target.substring(0, qi);
            r.rawQuery = target.substring(qi + 1);
        } else {
            r.path = target;
        }
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c > 0) {
                r.headers.put(lines[i].substring(0, c).trim().toLowerCase(Locale.ROOT),
                        lines[i].substring(c + 1).trim());
            }
        }
        int len = 0;
        try {
            len = Integer.parseInt(r.headers.getOrDefault("content-length", "0").trim());
        } catch (NumberFormatException ignore) {
        }
        if (len > 0) {
            if ("/api/upload".equals(r.path) && len <= MAX_UPLOAD_BYTES) {
                // 上传直接落盘，避免把几十兆的 pcap 读进堆
                r.upload = Files.createTempFile("netdpi-upload-", ".bin");
                try (OutputStream os = Files.newOutputStream(r.upload)) {
                    byte[] buf = new byte[64 * 1024];
                    long left = len;
                    while (left > 0) {
                        int n = in.read(buf, 0, (int) Math.min(buf.length, left));
                        if (n < 0) break;
                        os.write(buf, 0, n);
                        left -= n;
                    }
                    if (left > 0) throw new IOException("上传数据被截断");
                }
            } else if (len < 1_000_000) {
                byte[] body = new byte[len];
                int off = 0;
                while (off < len) {
                    int n = in.read(body, off, len - off);
                    if (n < 0) break;
                    off += n;
                }
                r.body = body;
            }
        }
        if (!r.rawQuery.isEmpty()) {
            for (String kv : r.rawQuery.split("&")) {
                int eq = kv.indexOf('=');
                if (eq < 0) {
                    r.query.put(dec(kv), "");
                } else {
                    r.query.put(dec(kv.substring(0, eq)), dec(kv.substring(eq + 1)));
                }
            }
        }
        return r;
    }

    private static String dec(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return s;
        }
    }

    private void writeResponse(OutputStream out, Resp resp) throws IOException {
        StringBuilder h = new StringBuilder();
        h.append("HTTP/1.1 ").append(resp.status).append(' ').append(statusText(resp.status)).append("\r\n");
        h.append("Content-Type: ").append(resp.contentType).append("\r\n");
        h.append("Content-Length: ").append(resp.body.length).append("\r\n");
        h.append("Cache-Control: no-store\r\n");
        h.append("Connection: close\r\n\r\n");
        out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.write(resp.body);
        out.flush();
    }

    private static String statusText(int status) {
        return switch (status) {
            case 200 -> "OK";
            case 204 -> "No Content";
            case 400 -> "Bad Request";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            default -> "Internal Server Error";
        };
    }

    // ------------------------------------------------------------- 路由

    private Resp route(Req req) {
        String path = req.path;
        if (requiresPost(path) && !"POST".equals(req.method)) {
            return Resp.error(405, "该接口需要 POST 请求");
        }
        try {
            switch (path) {
                case "/", "/index.html" -> {
                    return staticFile("index.html");
                }
                case "/api/health" -> {
                    return Resp.json(Map.of("ok", true, "clients", clients.size()));
                }
                case "/favicon.ico" -> {
                    Resp r = new Resp();
                    r.status = 204;
                    r.contentType = "image/x-icon";
                    r.body = new byte[0];
                    return r;
                }
                case "/api/status" -> {
                    return Resp.json(engine.status());
                }
                case "/api/overview" -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("status", engine.status());
                    m.put("stats", engine.statsSnapshot());
                    m.put("packets", engine.packetList(120, null, null));
                    m.put("flows", engine.flowList(80));
                    m.put("alerts", engine.alertList(60));
                    m.put("interfaces", interfaceList());
                    m.put("captureTool", ProcessCaptureSource.findTool());
                    return Resp.json(m);
                }
                case "/api/packets" -> {
                    int limit = intParam(req, "limit", 200, 1, 2000);
                    return Resp.json(engine.packetList(limit, req.query.get("q"), req.query.get("proto")));
                }
                case "/api/packet" -> {
                    long no = Long.parseLong(req.query.getOrDefault("no", "0"));
                    Map<String, Object> d = engine.packetDetail(no);
                    if (d == null) return Resp.error(404, "报文已从缓冲区淘汰");
                    return Resp.json(d);
                }
                case "/api/flows" -> {
                    int limit = intParam(req, "limit", 200, 1, 2000);
                    return Resp.json(engine.flowList(limit));
                }
                case "/api/stats" -> {
                    return Resp.json(engine.statsSnapshot());
                }
                case "/api/query" -> {
                    return runQuery(req);
                }
                case "/api/offense/start" -> {
                    if ("GET".equals(req.method)) {
                        return Resp.error(405, "该接口需要 POST 请求");
                    }
                    Map<String, String> body = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    com.netdpi.offense.OffenseModule mod =
                            com.netdpi.offense.OffenseRegistry.find(body.getOrDefault("module", ""));
                    if (mod == null) return Resp.error(404, "未知模块");
                    return Resp.json(mod.start(body));
                }
                case "/api/offense/stop" -> {
                    if ("GET".equals(req.method)) {
                        return Resp.error(405, "该接口需要 POST 请求");
                    }
                    Map<String, String> body = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    com.netdpi.offense.OffenseModule mod =
                            com.netdpi.offense.OffenseRegistry.find(body.getOrDefault("module", ""));
                    if (mod == null) return Resp.error(404, "未知模块");
                    return Resp.json(mod.stop());
                }
                case "/api/settings/terminal-token" -> {
                    if ("GET".equals(req.method)) return Resp.error(405, "该接口需要 POST 请求");
                    Settings.save(Map.of("terminalToken", java.util.UUID.randomUUID().toString()
                            .replace("-", "") + java.util.UUID.randomUUID().toString().replace("-", "")));
                    Terminal.auditEvent("local", "token-rotate", "口令已重新生成");
                    return Resp.json(Map.of("ok", true, "terminalToken", Settings.terminalToken()));
                }
                case "/api/scan-profiles" -> {
                    int limit = 20;
                    String q = req.path.contains("?") ? req.path.substring(req.path.indexOf('?') + 1) : "";
                    for (String kv : q.split("&")) {
                        if (kv.startsWith("limit=")) {
                            try {
                                limit = Math.max(1, Math.min(200, Integer.parseInt(kv.substring(6))));
                            } catch (NumberFormatException ignore) {
                            }
                        }
                    }
                    java.util.List<Object> rows = new java.util.ArrayList<>();
                    for (com.netdpi.offense.ScanProfile.Result r
                            : com.netdpi.offense.ScanProfile.recent(limit)) {
                        rows.add(r.toMap());
                    }
                    return Resp.json(rows);
                }
                case "/api/settings" -> {
                    if ("GET".equals(req.method)) return Resp.json(settingsView());
                    Map<String, String> patch = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    Settings.save(patch);
                    Map<String, Object> ok = new LinkedHashMap<>();
                    ok.put("ok", true);
                    ok.put("settings", settingsView());
                    return Resp.json(ok);
                }
                case "/api/targeted" -> {
                    if ("GET".equals(req.method)) {
                        return Resp.error(405, "该接口需要 POST 请求");
                    }
                    Map<String, String> body = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    long no;
                    try {
                        no = Long.parseLong(body.getOrDefault("no", "0"));
                    } catch (NumberFormatException e) {
                        return Resp.error(400, "报文号格式错误");
                    }
                    PacketRecord p = engine.findPacket(no);
                    if (p == null) return Resp.error(404, "报文已从缓冲区淘汰，换个报文再试");
                    String action = body.getOrDefault("action", "scan");
                    Map<String, String> args = new LinkedHashMap<>();
                    String module;
                    switch (action) {
                        case "scan" -> {
                            module = "tcp-scan";
                            args.put("target", p.dst);
                            String extra = Settings.scanExtraPorts();
                            args.put("ports", extra.isBlank()
                                    ? String.valueOf(p.dport)
                                    : p.dport + "," + extra);
                            args.put("timeoutMs", "150");
                        }
                        case "http" -> {
                            module = "flow-http";
                            args.put("host", p.dst);
                            args.put("port", String.valueOf(p.dport));
                            args.put("b64", java.util.Base64.getEncoder()
                                    .encodeToString(p.payload == null ? new byte[0] : p.payload));
                        }
                        case "http-session" -> {
                            module = "flow-http";
                            args.put("host", p.dst);
                            args.put("port", String.valueOf(p.dport));
                            args.put("b64list", java.util.Base64.getEncoder()
                                    .encodeToString(sessionPayload(p.flowKey)));
                            int n = sessionPayload(p.flowKey).length;
                            if (n == 0) return Resp.error(400, "这条流里没有可重放的 HTTP 请求");
                        }
                        case "arp" -> {
                            module = "arp-mitm";
                            args.put("target", p.src);
                            args.put("gateway", p.dst);
                        }
                        case "dns" -> {
                            module = "dns-spoof";
                            args.put("domain", hostOf(p));
                            args.put("ip", Settings.load().getOrDefault("dnsSpoofIp", "10.0.0.1"));
                        }
                        case "ech" -> {
                            module = "ech-probe";
                            args.put("host", p.dst);
                            args.put("port", String.valueOf(p.dport));
                            args.put("sni", hostOf(p));
                        }
                        default -> {
                            return Resp.error(400, "未知动作：" + action);
                        }
                    }
                    com.netdpi.offense.OffenseModule mod = com.netdpi.offense.OffenseRegistry.find(module);
                    if (mod == null) return Resp.error(404, "模块不存在：" + module);
                    Map<String, Object> r = mod.start(args);
                    r.put("module", module);
                    r.put("target", p.src + " → " + p.dst + ":" + p.dport);
                    r.put("action", action);
                    return Resp.json(r);
                }
                case "/api/offense" -> {
                    return Resp.json(com.netdpi.offense.OffenseRegistry.describe());
                }
                case "/api/offense/plan" -> {
                    if ("GET".equals(req.method)) {
                        return Resp.error(405, "该接口需要 POST 请求");
                    }
                    Map<String, String> body = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    String id = body.getOrDefault("module", "");
                    com.netdpi.offense.OffenseModule mod = com.netdpi.offense.OffenseRegistry.find(id);
                    if (mod == null) return Resp.error(404, "未知模块：" + id);
                    Map<String, Object> out = new java.util.LinkedHashMap<>();
                    out.put("module", mod.id());
                    out.put("status", mod.status());
                    out.put("reason", mod.reason());
                    out.put("plan", mod.plan(body));
                    out.put("note", "只生成命令清单，不会执行；执行入口按设计保留");
                    return Resp.json(out);
                }
                case "/api/analysis" -> {
                    int no = intParam(req, "no", 0, 0, Integer.MAX_VALUE);
                    String flow = req.query.getOrDefault("flow", "");
                    String rule = req.query.getOrDefault("rule", "");
                    long ts = longParam(req, "ts", 0);
                    Alerts.Alert alert = rule.isEmpty()
                            ? engine.findAlert(no, flow)
                            : engine.findAlertByRule(rule, ts);
                    PacketRecord subject = no > 0 ? engine.findPacket(no) : engine.lastPacketOfFlow(flow);
                    if (alert == null && subject == null) {
                        return Resp.error(404, "找不到对应的告警或报文（可能已被环形缓冲淘汰）");
                    }
                    Analyzer.Context ctx = new Analyzer.Context(engine.recentAlerts(),
                            engine.baselineSnapshot());
                    Analyzer.Report rep = subject != null
                            ? Analyzer.forPacket(subject, alert, engine.packetsSnapshot(), ctx)
                            : Analyzer.forAlert(alert, engine.packetsSnapshot(), ctx);
                    return Resp.json(rep.toMap());
                }
                case "/api/alerts" -> {
                    int limit = intParam(req, "limit", 200, 1, 1000);
                    return Resp.json(engine.alertList(limit));
                }
                case "/api/upload" -> {
                    return handleUpload(req);
                }
                case "/api/interfaces" -> {
                    return Resp.json(interfaceList());
                }
                case "/api/start" -> {
                    Map<String, String> body = Json.flatParse(new String(req.body, StandardCharsets.UTF_8));
                    Engine.Config cfg = new Engine.Config();
                    cfg.mode = body.getOrDefault("mode", "live");
                    cfg.iface = body.getOrDefault("iface", "");
                    cfg.filter = body.getOrDefault("filter", "");
                    cfg.file = body.getOrDefault("file", "");
                    try {
                        cfg.buffer = Integer.parseInt(body.getOrDefault("buffer", "4000"));
                    } catch (NumberFormatException ignore) {
                    }
                    if ("file".equals(cfg.mode) && (cfg.file == null || cfg.file.isBlank())) {
                        return Resp.error(400, "文件模式需要提供 pcap 文件路径");
                    }
                    if (!"live".equals(cfg.mode) && !"file".equals(cfg.mode)) {
                        return Resp.error(400, "mode 只能是 live 或 file（内置演示流量已移除）");
                    }
                    if ("live".equals(cfg.mode) && cfg.iface.isBlank()) {
                        List<Interfaces.Iface> list = Interfaces.list();
                        if (list.isEmpty()) {
                            return Resp.error(400, "没有可用的抓包接口，请确认已安装 Npcap/Wireshark 或以管理员运行");
                        }
                        cfg.iface = list.get(0).device();
                    }
                    // 启动放在工作线程里并设超时：即使抓包驱动卡住，接口也要给出明确结果，
                    // 不能让浏览器一直转圈（这是“点抓包没反应”的另一半原因）。
                    Future<?> task = STARTER.submit(() -> {
                        engine.start(cfg);
                        return null;
                    });
                    try {
                        task.get(8, TimeUnit.SECONDS);
                    } catch (TimeoutException te) {
                        task.cancel(true);
                        return Resp.error(504, "启动超时（8 秒）：请确认抓包工具可用、网卡接口正确，或先点“停止”再试");
                    } catch (ExecutionException ee) {
                        Throwable cause = ee.getCause();
                        return Resp.error(500, cause == null ? "启动失败" : String.valueOf(cause.getMessage()));
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return Resp.error(500, "启动被中断");
                    }
                    return Resp.json(engine.status());
                }
                case "/api/stop" -> {
                    engine.stop();
                    return Resp.json(engine.status());
                }
                case "/api/clear" -> {
                    engine.clear();
                    return Resp.json(Map.of("ok", true, "status", engine.status()));
                }
                case "/api/sample" -> {
                    Path out = Paths.get("samples").toAbsolutePath();
                    Files.createDirectories(out);
                    Path p = out.resolve("demo.pcap");
                    TrafficFixture.writeSample(p, 4);
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("ok", true);
                    m.put("path", p.toString());
                    m.put("size", Files.size(p));
                    return Resp.json(m);
                }
                default -> {
                    if (path.startsWith("/api/")) return Resp.error(404, "未知接口 " + path);
                    return staticFile(path.startsWith("/") ? path.substring(1) : path);
                }
            }
        } catch (NumberFormatException e) {
            return Resp.error(400, "参数格式错误: " + e.getMessage());
        } catch (Exception e) {
            return Resp.error(500, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    /** 模糊查询：把表达式跑在报文环形缓冲上，返回命中列表（含相似度得分）。 */
    private Resp runQuery(Req req) {
        String expr = req.query.getOrDefault("q", "");
        int limit = intParam(req, "limit", 300, 1, 2000);
        Fuzzy.Query q = Fuzzy.parse(expr);
        if (!q.valid()) {
            Map<String, Object> err = new LinkedHashMap<>();
            err.put("error", q.error.isEmpty() ? "表达式为空" : q.error);
            err.put("help", Fuzzy.help());
            return Resp.json(err);
        }
        List<Fuzzy.Hit> hits = Fuzzy.run(q, engine.packetsSnapshot(), limit);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("query", q.text);
        out.put("tokens", q.describe);
        out.put("help", Fuzzy.help());
        out.put("total", hits.size());
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Fuzzy.Hit h : hits) {
            Map<String, Object> m = new LinkedHashMap<>(h.packet().toMap(false));
            m.put("score", h.score());
            m.put("why", h.why());
            rows.add(m);
        }
        out.put("hits", rows);
        return Resp.json(out);
    }

    /** 网卡列表要调用 dumpcap -D，开销不小，因此缓存 10 秒。 */
    private volatile List<Map<String, Object>> ifaceCache = List.of();
    private volatile long ifaceCacheAt;

    private List<Map<String, Object>> interfaceList() {
        long now = System.currentTimeMillis();
        if (ifaceCache.isEmpty() || now - ifaceCacheAt > 10_000) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Interfaces.Iface it : Interfaces.list()) out.add(it.toMap());
            ifaceCache = out;
            ifaceCacheAt = now;
        }
        return ifaceCache;
    }

    private static boolean requiresPost(String path) {
        return "/api/start".equals(path) || "/api/stop".equals(path) || "/api/clear".equals(path);
    }

    private long longParam(Req req, String name, long def) {
        try {
            String v = req.query.get(name);
            return v == null || v.isBlank() ? def : Long.parseLong(v.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private int intParam(Req req, String name, int def, int min, int max) {
        try {
            int v = Integer.parseInt(req.query.getOrDefault(name, String.valueOf(def)));
            return Math.max(min, Math.min(max, v));
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private Resp staticFile(String name) {
        if (name.isEmpty()) name = "index.html";
        String clean = name.replace('\\', '/');
        if (clean.contains("..")) return Resp.error(400, "非法路径");
        byte[] data = null;
        Path p = webRoot.resolve(clean).normalize();
        if (p.startsWith(webRoot) && Files.isRegularFile(p)) {
            try {
                data = Files.readAllBytes(p);
            } catch (IOException ignore) {
            }
        }
        if (data == null) {
            try (InputStream is = WebServer.class.getResourceAsStream("/web/" + clean)) {
                if (is != null) data = is.readAllBytes();
            } catch (IOException ignore) {
            }
        }
        if (data == null) return Resp.text("404 未找到 " + clean, "text/plain; charset=utf-8");
        Resp r = new Resp();
        r.contentType = contentType(clean);
        r.body = data;
        return r;
    }

    private static String contentType(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.endsWith(".html") || n.endsWith(".htm")) return "text/html; charset=utf-8";
        if (n.endsWith(".css")) return "text/css; charset=utf-8";
        if (n.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (n.endsWith(".json")) return "application/json; charset=utf-8";
        if (n.endsWith(".svg")) return "image/svg+xml";
        if (n.endsWith(".png")) return "image/png";
        if (n.endsWith(".ico")) return "image/x-icon";
        return "application/octet-stream";
    }

    // ------------------------------------------------------------- WebSocket

    private void upgrade(Req req, Socket socket, InputStream in, OutputStream out) throws IOException {
        String key = req.headers.getOrDefault("sec-websocket-key", "");
        if (key.isEmpty()) {
            writeResponse(out, Resp.error(400, "缺少 Sec-WebSocket-Key"));
            return;
        }
        String accept;
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            accept = Base64.getEncoder().encodeToString(
                    sha1.digest((key + WS_GUID).getBytes(StandardCharsets.ISO_8859_1)));
        } catch (Exception e) {
            writeResponse(out, Resp.error(500, "SHA-1 不可用"));
            return;
        }
        String resp = "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        socket.setSoTimeout(0);
        Ws ws = new Ws(socket, in, out);
        clients.add(ws);
        ws.start();
    }

    /** 终端通道：白名单 → 口令 → 认证超时 → shell；空闲超过配置时间自动回收。 */
    private void upgradeTerm(Req req, Socket socket, InputStream in, OutputStream out) throws IOException {
        String ip = socket.getInetAddress() == null ? "?" : socket.getInetAddress().getHostAddress();
        var allow = AllowList.parse(Settings.terminalAllow());
        if (!AllowList.contains(allow, socket.getInetAddress())) {
            Terminal.auditEvent(ip, "denied", "不在白名单：" + Settings.terminalAllow());
            writeResponse(out, Resp.error(403, "终端未对该地址开放（可在设置里加白名单）"));
            return;
        }
        long[] fail = TERM_FAILS.get(ip);
        if (fail != null && fail[1] > System.currentTimeMillis()) {
            long left = (fail[1] - System.currentTimeMillis()) / 1000;
            Terminal.auditEvent(ip, "locked", "尝试连接，锁定剩余 " + left + "s");
            writeResponse(out, Resp.error(429, "认证失败次数过多，请 " + left + " 秒后再试"));
            return;
        }

        Ws ws = upgradeFrames(req, socket, in, out);
        if (ws == null) return;
        String token = Settings.terminalToken();

        // 认证阶段：3 秒内必须发来正确的 {t:"auth"}，否则断开
        java.util.concurrent.atomic.AtomicBoolean authed = new java.util.concurrent.atomic.AtomicBoolean(false);
        java.util.concurrent.atomic.AtomicReference<Terminal> termRef = new java.util.concurrent.atomic.AtomicReference<>();
        ws.onText = text -> {
            java.util.Map<String, String> m;
            try {
                m = Json.flatParse(text);
            } catch (RuntimeException e) {
                m = new java.util.HashMap<>();
            }
            if (!authed.get()) {
                String given = m.getOrDefault("d", "");
                if ("auth".equals(m.getOrDefault("t", "")) && constantEquals(given, token)) {
                    authed.set(true);
                    long[] f = TERM_FAILS.get(ip);
                    if (f != null) f[0] = 0;
                    Terminal.auditEvent(ip, "auth-ok", "口令正确，会话开始");
                    try {
                        Terminal t = Terminal.start(line -> ws.send("{\"t\":\"out\",\"d\":" + Json.write(line) + "}"));
                        termRef.set(t);
                        ws.send("{\"t\":\"auth\",\"ok\":true,\"d\":\"认证通过\"}");
                        ws.send("{\"t\":\"out\",\"d\":" + Json.write("[NetDPI 终端] 工作目录 "
                                + java.nio.file.Paths.get("").toAbsolutePath() + "，输入命令回车执行；exit 结束") + "}");
                        startIdleWatch(ws, t, ip);
                    } catch (IOException e) {
                        ws.send("{\"t\":\"out\",\"d\":" + Json.write("[启动 shell 失败] " + e.getMessage()) + "}");
                        ws.close();
                    }
                } else {
                    long[] f = TERM_FAILS.computeIfAbsent(ip, k -> new long[2]);
                    f[0]++;
                    if (f[0] >= TERM_MAX_FAILS) f[1] = System.currentTimeMillis() + TERM_LOCK_MS;
                    Terminal.auditEvent(ip, "auth-fail", "第 " + f[0] + " 次口令错误");
                    ws.send("{\"t\":\"auth\",\"ok\":false,\"d\":\"口令错误（第 " + f[0] + " 次）\"}");
                    if (f[0] >= TERM_MAX_FAILS) ws.close();
                }
                return;
            }
            Terminal term = termRef.get();
            if (term == null) return;
            switch (m.getOrDefault("t", "in")) {
                case "in" -> term.input(m.getOrDefault("d", "").replace("\r", "").replace("\n", ""));
                case "ctrl" -> {
                    String d = m.getOrDefault("d", "");
                    if (!d.isEmpty()) term.control(d.charAt(0));
                }
                case "kill" -> {
                    term.close();
                    Terminal.auditEvent(ip, "lock", "用户主动锁定");
                    ws.close();
                }
                default -> { }
            }
        };
        ws.setOnClose(() -> {
            Terminal t = termRef.get();
            if (t != null) t.close();
            Terminal.auditEvent(ip, "close", authed.get() ? "会话结束" : "未认证断开");
        });
        ws.send("{\"t\":\"need-auth\",\"d\":" + Json.write("请输入终端口令（"
                + Settings.terminalAuthSec() + " 秒内有效，可重试）") + "}");
        // 认证超时：超过窗口就断开
        Thread timeout = new Thread(() -> {
            try {
                Thread.sleep(Settings.terminalAuthSec() * 1000L);
            } catch (InterruptedException ignore) {
                return;
            }
            if (!authed.get()) {
                Terminal.auditEvent(ip, "auth-timeout", Settings.terminalAuthSec() + " 秒内未认证");
                ws.close();
            }
        }, "term-auth-timeout");
        timeout.setDaemon(true);
        timeout.start();
    }

    /** 空闲回收：每 30 秒检查一次，超过配置秒数就关会话。 */
    private void startIdleWatch(Ws ws, Terminal term, String ip) {
        int idleSec = Settings.terminalIdleSec();
        Thread t = new Thread(() -> {
            try {
                while (ws.isOpen() && term.alive()) {
                    Thread.sleep(30_000);
                    if (term.idleMs() > idleSec * 1000L) {
                        ws.send("{\"t\":\"out\",\"d\":" + Json.write("[空闲 " + idleSec + "s，会话已回收]") + "}");
                        Terminal.auditEvent(ip, "idle-close", "空闲超过 " + idleSec + "s");
                        term.close();
                        ws.close();
                        return;
                    }
                }
            } catch (InterruptedException ignore) {
            }
        }, "term-idle");
        t.setDaemon(true);
        t.start();
    }

    private static boolean constantEquals(String a, String b) {
        if (a == null || b == null) return false;
        return java.security.MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /** 完成 WebSocket 握手并返回 Ws（/ws 与 /ws/term 共用）。 */
    private Ws upgradeFrames(Req req, Socket socket, InputStream in, OutputStream out) throws IOException {
        String key = req.headers.getOrDefault("sec-websocket-key", "");
        if (key.isEmpty()) {
            writeResponse(out, Resp.error(400, "缺少 Sec-WebSocket-Key"));
            return null;
        }
        String accept;
        try {
            java.security.MessageDigest sha1 = java.security.MessageDigest.getInstance("SHA-1");
            accept = java.util.Base64.getEncoder().encodeToString(
                    sha1.digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                            .getBytes(StandardCharsets.ISO_8859_1)));
        } catch (Exception e) {
            writeResponse(out, Resp.error(500, "握手失败"));
            return null;
        }
        String resp = "HTTP/1.1 101 Switching Protocols\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        socket.setSoTimeout(0);
        Ws ws = new Ws(socket, in, out);
        ws.start();
        return ws;
    }

    /** 一个 WebSocket 连接：写线程负责串行发送，读线程处理 ping / close。 */
    private final class Ws implements Closeable {
        private final Socket socket;
        private final InputStream in;
        private final OutputStream out;
        private final LinkedBlockingQueue<String> queue = new LinkedBlockingQueue<>(3000);
        private volatile boolean open = true;
        volatile java.util.function.Consumer<String> onText;
        private volatile Runnable onClose;

        Ws(Socket socket, InputStream in, OutputStream out) {
            this.socket = socket;
            this.in = in;
            this.out = out;
        }

        void start() {
            Thread writer = new Thread(() -> {
                try {
                    while (open) {
                        String msg = queue.poll(500, TimeUnit.MILLISECONDS);
                        if (msg == null) continue;
                        writeFrame(0x1, msg.getBytes(StandardCharsets.UTF_8));
                    }
                } catch (InterruptedException ignore) {
                } catch (IOException e) {
                    close();
                }
            }, "ws-writer");
            writer.setDaemon(true);
            writer.start();
            Thread reader = new Thread(this::readLoop, "ws-reader");
            reader.setDaemon(true);
            reader.start();
        }

        void send(String json) {
            if (!open) return;
            if (!queue.offer(json)) {
                queue.poll();
                queue.offer(json);
            }
        }

        boolean isOpen() {
            return open;
        }

        void setOnClose(Runnable r) {
            this.onClose = r;
        }

        private void readLoop() {
            try {
                while (open) {
                    int b0 = in.read();
                    if (b0 < 0) break;
                    int b1 = in.read();
                    if (b1 < 0) break;
                    int opcode = b0 & 0x0f;
                    boolean masked = (b1 & 0x80) != 0;
                    long len = b1 & 0x7f;
                    if (len == 126) {
                        len = ((long) in.read() << 8) | (in.read() & 0xff);
                    } else if (len == 127) {
                        len = 0;
                        for (int i = 0; i < 8; i++) len = (len << 8) | (in.read() & 0xff);
                    }
                    byte[] mask = new byte[4];
                    if (masked) {
                        int r = in.readNBytes(mask, 0, 4);
                        if (r < 4) break;
                    }
                    if (len > 1_000_000) break;
                    byte[] payload = new byte[(int) len];
                    int off = 0;
                    while (off < len) {
                        int n = in.read(payload, off, (int) len - off);
                        if (n < 0) break;
                        off += n;
                    }
                    if (masked) {
                        for (int i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
                    }
                    if (opcode == 0x1 && onText != null) {
                        onText.accept(new String(payload, StandardCharsets.UTF_8));
                    } else if (opcode == 0x8) {
                        writeFrame(0x8, new byte[0]);
                        break;
                    } else if (opcode == 0x9) {
                        writeFrame(0xA, payload);
                    }
                }
            } catch (IOException ignore) {
            } finally {
                close();
                Runnable r = onClose;
                if (r != null) {
                    try {
                        r.run();
                    } catch (RuntimeException ignore) {
                    }
                }
            }
        }

        private void writeFrame(int opcode, byte[] payload) throws IOException {
            synchronized (out) {
                out.write(0x80 | opcode);
                int len = payload.length;
                if (len < 126) {
                    out.write(len);
                } else if (len < 65536) {
                    out.write(126);
                    out.write((len >> 8) & 0xff);
                    out.write(len & 0xff);
                } else {
                    out.write(127);
                    for (int i = 7; i >= 0; i--) out.write((int) (((long) len >> (8 * i)) & 0xff));
                }
                out.write(payload);
                out.flush();
            }
        }

        @Override
        public void close() {
            open = false;
            clients.remove(this);
            try {
                socket.close();
            } catch (IOException ignore) {
            }
        }
    }
}
