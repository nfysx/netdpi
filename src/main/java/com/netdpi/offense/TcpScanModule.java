package com.netdpi.offense;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * TCP 连接扫描（纯 Java）：验证本项目的 PORT_SCAN 检测，同时给出每个端口的结果。
 *
 * <p>参数：
 * <ul>
 *   <li>{@code target} 目标地址，默认 127.0.0.1（默认只打本机）</li>
 *   <li>{@code ports} 端口表达式：{@code 1-1024}、{@code 22,80,443}、{@code 1-100,8000-8100}</li>
 *   <li>{@code timeoutMs} 单端口连接超时，默认 80ms</li>
 *   <li>{@code threads} 并发线程数，默认 32（也可 -Dnetdpi.scan.threads）</li>
 *   <li>{@code banner} 是否对 open 端口读一小段指纹（默认 true）</li>
 * </ul>
 *
 * <p>输出：每个端口一行（open / closed / timeout，open 带指纹），结束时给汇总与耗时；
 * 单个任务最多 20000 个端口，超过自动截断并提示。
 */
final class TcpScanModule extends JavaModule {

    private static final int MAX_PORTS = 20000;
    private static final int MAX_PORT_LINES = 500;

    @Override
    public String id() {
        return "tcp-scan";
    }

    @Override
    public String name() {
        return "TCP 连接扫描（验证端口扫描告警）";
    }

    @Override
    public String risk() {
        return "medium";
    }

    @Override
    public String requires() {
        return "无（纯 Java）；默认 127.0.0.1 的 1-200 端口、80ms 超时、32 线程";
    }

    @Override
    public List<String> describe(Map<String, String> args) {
        String host = args.getOrDefault("target", "127.0.0.1");
        String ports = args.getOrDefault("ports", "1-200");
        String timeout = args.getOrDefault("timeoutMs", "80");
        String threads = args.getOrDefault("threads", String.valueOf(defaultThreads()));
        List<String> out = new ArrayList<>();
        out.add("对 " + host + " 的 " + ports + " 发起 TCP connect（" + threads + " 线程，超时 " + timeout + " ms）");
        out.add("每个端口输出 open / closed / timeout；open 端口尝试读 96 字节指纹（SSH、HTTP、SMTP 等）");
        out.add("结束时汇总 open/closed/timeout 与耗时；单次上限 " + MAX_PORTS + " 个端口");
        return out;
    }

    @Override
    protected void run(Map<String, String> args) {
        remember(args);
        String host = args.getOrDefault("target", "127.0.0.1");
        int timeout = parseInt(args.getOrDefault("timeoutMs", "80"), 80);
        int threads = Math.max(1, Math.min(256,
                parseInt(args.getOrDefault("threads", String.valueOf(defaultThreads())), defaultThreads())));
        boolean banner = !"false".equalsIgnoreCase(args.getOrDefault("banner", "true"));
        boolean verbose = "true".equalsIgnoreCase(args.getOrDefault("verbose", "false"));

        List<Integer> ports = parsePorts(args.getOrDefault("ports", "1-200"));
        if (ports.isEmpty()) {
            log("[跳过] 端口表达式无法解析：" + args.getOrDefault("ports", ""));
            return;
        }
        if (ports.size() > MAX_PORTS) {
            log("端口过多，已截断为前 " + MAX_PORTS + " 个（共 " + ports.size() + " 个）");
            ports = ports.subList(0, MAX_PORTS);
        }
        if (!isLoopback(host)) {
            log("提示：目标 " + host + " 不是回环地址，请确认该扫描已获授权");
        }

        int total = ports.size();
        log("扫描 " + host + " 端口 " + brief(ports) + "（" + total + " 个，"
                + threads + " 线程，超时 " + timeout + "ms）");
        progress(0, total);

        ConcurrentLinkedQueue<Integer> queue = new ConcurrentLinkedQueue<>(ports);
        AtomicInteger open = new AtomicInteger();
        AtomicInteger closed = new AtomicInteger();
        AtomicInteger timeouts = new AtomicInteger();
        AtomicInteger uncertain = new AtomicInteger();
        java.util.concurrent.ConcurrentLinkedQueue<Integer> openPorts =
                new java.util.concurrent.ConcurrentLinkedQueue<>();
        AtomicInteger done = new AtomicInteger();
        int logLimit = Math.min(total, MAX_PORT_LINES);
        AtomicInteger logged = new AtomicInteger();
        long startedAt = System.currentTimeMillis();

        int workers = Math.min(threads, total);
        List<Thread> pool = new ArrayList<>(workers);
        for (int i = 0; i < workers; i++) {
            Thread t = new Thread(() -> {
                while (!stopping()) {
                    Integer port = queue.poll();
                    if (port == null) return;
                    String line = probe(host, port, timeout, banner);
                    boolean isUncertain = line.startsWith("open?");
                    boolean isOpen = line.startsWith("open") && !isUncertain;
                    if (isOpen) {
                        open.incrementAndGet();
                        openPorts.add(port);
                    } else if (isUncertain) uncertain.incrementAndGet();
                    else if (line.startsWith("timeout")) timeouts.incrementAndGet();
                    else closed.incrementAndGet();
                    if (isOpen || isUncertain || (verbose && logged.get() < logLimit)) {
                        if (isOpen || isUncertain || logged.getAndIncrement() < logLimit) log(line);
                    }
                    int d = done.incrementAndGet();
                    if (d % 20 == 0 || d == total) progress(d, total);
                }
            }, "scan-" + i);
            t.setDaemon(true);
            pool.add(t);
            t.start();
        }
        for (Thread t : pool) {
            try {
                t.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        long elapsed = System.currentTimeMillis() - startedAt;
        for (int p : ports) {
            if (stopping()) break;
        }
        log("完成：扫描 " + done.get() + "/" + total + " 个端口，open=" + open.get()
                + (uncertain.get() > 0 ? "，open?=" + uncertain.get() : "")
                + "，closed=" + closed.get() + "，timeout=" + timeouts.get()
                + "，耗时 " + elapsed + "ms");
        if (uncertain.get() == total && total > 0) {
            log("警告：所有端口都返回「可连接但无响应」，通常是本机网络被代理/中间设备接管，"
                    + "connect 成功不代表目标真的开放；换到同一二层或直连网络再看更可信");
        }
        if (!verbose && closed.get() + timeouts.get() > 0) {
            log("（closed/timeout 共 " + (closed.get() + timeouts.get())
                    + " 个未逐条打印；需要全量明细可传 verbose=true）");
        }
        java.util.List<Integer> openList = new java.util.ArrayList<>(openPorts);
        java.util.Collections.sort(openList);
        ScanProfile.Result profile = ScanProfile.record(host, brief(ports), total, open.get(),
                uncertain.get(), closed.get(), timeouts.get(), elapsed, openList);
        log("画像：" + profile.verdict() + " — " + ScanProfile.verdictText(profile.verdict())
                + "（已存 data/scan-profiles.tsv，" + profile.ts() + "）");
        if (open.get() == 0 && uncertain.get() == 0) {
            log("（没有开放端口：目标可能全过滤、或本机防火墙拦截了 SYN 响应）");
        }
    }

    /** 探测单个端口，返回一行结果。 */
    private static String probe(String host, int port, int timeout, boolean banner) {
        long t0 = System.currentTimeMillis();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeout);
            s.setSoTimeout(Math.max(120, Math.min(600, timeout * 3)));
            String fp = banner ? fingerprint(s) : "";
            if (banner && (fp.isEmpty() || fp.equals("无欢迎串"))) {
                fp = httpProbe(s, host);
            }
            long ms = System.currentTimeMillis() - t0;
            boolean noAnswer = fp.isEmpty() || fp.equals("无欢迎串");
            String tag = noAnswer ? "open?   " : "open    ";
            String tail = noAnswer ? "  已连接但无响应（可能被过滤或代理接管）" : "  " + fp;
            return tag + host + ":" + port + tail + "  (" + ms + "ms)";
        } catch (java.net.SocketTimeoutException e) {
            return "timeout " + host + ":" + port + "  (" + timeout + "ms 无响应)";
        } catch (IOException e) {
            String reason = e instanceof java.net.ConnectException ? "refused" : e.getClass().getSimpleName();
            return "closed  " + host + ":" + port + "  (" + reason + ")";
        }
    }

    /** 读一小段服务端主动发的字节，做成可读指纹（HTTP / SSH / SMTP / FTP / MySQL 常见）。 */
    private static String fingerprint(Socket s) {
        try {
            InputStream in = s.getInputStream();
            byte[] buf = new byte[96];
            int n = in.read(buf);
            if (n <= 0) return "";
            StringBuilder sb = new StringBuilder();
            boolean printable = true;
            for (int i = 0; i < n && sb.length() < 48; i++) {
                int c = buf[i] & 0xff;
                if (c >= 0x20 && c < 0x7f) {
                    sb.append((char) c);
                } else {
                    printable = false;
                    break;
                }
            }
            if (!printable) return "binary(" + n + "B)";
            String text = sb.toString().replace("\r", " ").replace("\n", " ").trim();
            if (text.isEmpty()) return "";
            return text.length() > 44 ? text.substring(0, 44) + "…" : text;
        } catch (java.net.SocketTimeoutException e) {
            return "无欢迎串";
        } catch (IOException e) {
            return "";
        }
    }

    /** 服务不主动发 banner 时，发一个极简 HEAD 看是不是 HTTP，取状态行与 Server 头。 */
    private static String httpProbe(Socket s, String host) {
        try {
            s.getOutputStream().write(("HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            InputStream in = s.getInputStream();
            byte[] buf = new byte[512];
            int n = in.read(buf);
            if (n <= 0) return "";
            String text = new String(buf, 0, n, StandardCharsets.ISO_8859_1);
            String[] lines = text.split("\r\n");
            String status = lines.length > 0 ? lines[0].trim() : "";
            if (!status.startsWith("HTTP/")) return "";
            String server = "";
            for (String l : lines) {
                if (l.toLowerCase().startsWith("server:")) {
                    server = " " + l.substring(7).trim();
                    break;
                }
            }
            return (status.length() > 32 ? status.substring(0, 32) : status) + server;
        } catch (IOException e) {
            return "";
        }
    }

    /** 解析 "1-1024"、"22,80,443"、"1-100,8000-8100" 成有序去重端口表。 */
    static List<Integer> parsePorts(String spec) {
        LinkedHashSet<Integer> set = new LinkedHashSet<>();
        if (spec == null || spec.isBlank()) return new ArrayList<>();
        for (String part : spec.split("[,;\\s]+")) {
            if (part.isBlank()) continue;
            try {
                int dash = part.indexOf('-');
                if (dash > 0) {
                    int a = clamp(Integer.parseInt(part.substring(0, dash).trim()));
                    int b = clamp(Integer.parseInt(part.substring(dash + 1).trim()));
                    for (int p = Math.min(a, b); p <= Math.max(a, b) && set.size() < MAX_PORTS; p++) set.add(p);
                } else {
                    set.add(clamp(Integer.parseInt(part.trim())));
                }
            } catch (NumberFormatException ignore) {
                // 跳过非法片段
            }
            if (set.size() >= MAX_PORTS) break;
        }
        return new ArrayList<>(set);
    }

    private static String brief(List<Integer> ports) {
        if (ports.isEmpty()) return "-";
        StringBuilder sb = new StringBuilder();
        int first = ports.get(0);
        int prev = first;
        for (int i = 1; i <= ports.size(); i++) {
            int cur = i < ports.size() ? ports.get(i) : -1;
            if (cur == prev + 1) {
                prev = cur;
                continue;
            }
            if (sb.length() > 0) sb.append(',');
            sb.append(first == prev ? String.valueOf(first) : first + "-" + prev);
            if (cur < 0) break;
            first = cur;
            prev = cur;
        }
        return sb.toString();
    }

    private static int defaultThreads() {
        return Math.max(4, Math.min(128, Runtime.getRuntime().availableProcessors() * 4));
    }

    private static boolean isLoopback(String host) {
        return "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host) || "::1".equals(host);
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static int clamp(int v) {
        return Math.max(1, Math.min(65535, v));
    }
}
