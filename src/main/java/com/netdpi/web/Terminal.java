package com.netdpi.web;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Consumer;

/**
 * 网页里的交互式终端：把浏览器的输入行写进本地 shell 的 stdin，把 stdout/stderr 按行回传。
 *
 * <p>用途是让"攻击侧"不必回到命令行：模组命令、审计日志、临时排障都能在页面里完成。
 * 每条执行过的命令行都会追加到 {@code data/terminal-audit.log}，与攻击侧审计分开存放。
 */
public final class Terminal {

    private final Process process;
    private final Consumer<String> sink;
    private final Deque<String> recent = new ArrayDeque<>();
    private static final boolean WINDOWS =
            System.getProperty("os.name", "").toLowerCase().contains("win");
    /** Windows 控制台默认 936(GBK)；Linux 用 UTF-8。写 stdin 用这个，读 stdout 也先按它解。 */
    private static final java.nio.charset.Charset CONSOLE;
    private static final java.nio.charset.Charset FALLBACK;

    static {
        java.nio.charset.Charset cs;
        try {
            cs = java.nio.charset.Charset.forName(WINDOWS ? "GBK" : "UTF-8");
        } catch (RuntimeException e) {
            cs = StandardCharsets.UTF_8;
        }
        CONSOLE = cs;
        FALLBACK = WINDOWS ? StandardCharsets.UTF_8 : cs;
    }

    private volatile boolean open = true;

    private volatile long lastActiveMs = System.currentTimeMillis();

    private Terminal(Process process, Consumer<String> sink) {
        this.process = process;
        this.sink = sink;
    }

    /** 审计一行事件（认证失败、拒绝、空闲回收等），与命令日志同一文件、不同前缀。 */
    public static void auditEvent(String ip, String event, String detail) {
        try {
            Path dir = Paths.get("data");
            Files.createDirectories(dir);
            String ts = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            Files.writeString(dir.resolve("terminal-audit.log"),
                    ts + "\t[" + event + "]\tip=" + ip + "\t" + detail + System.lineSeparator(),
                    StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException ignore) {
        }
    }

    public long idleMs() {
        return System.currentTimeMillis() - lastActiveMs;
    }

    /** 启动一个终端；sink 收到的是要发给浏览器的整行文本。 */
    public static Terminal start(Consumer<String> sink) throws IOException {
        String os = System.getProperty("os.name", "").toLowerCase();
        ProcessBuilder pb;
        if (os.contains("win")) {
            pb = new ProcessBuilder("cmd.exe", "/Q", "/K");
        } else {
            pb = new ProcessBuilder("/bin/sh", "-i");
        }
        pb.directory(Paths.get("").toAbsolutePath().toFile());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        Terminal t = new Terminal(p, sink);
        t.pump();
        return t;
    }

    private void pump() {
        Thread t = new Thread(() -> {
            java.io.ByteArrayOutputStream line = new java.io.ByteArrayOutputStream();
            try (InputStream in = new BufferedInputStream(process.getInputStream())) {
                int b;
                while (open) {
                    b = in.read();
                    if (b < 0) break;
                    if (b == '\n') {
                        sink.accept(decode(line.toByteArray()));
                        line.reset();
                    } else if (b != '\r') {
                        line.write(b);
                        if (line.size() > 8000) {          // 防止无换行的长输出把缓冲撑爆
                            sink.accept(decode(line.toByteArray()));
                            line.reset();
                        }
                    }
                }
            } catch (IOException ignore) {
            } finally {
                if (line.size() > 0) sink.accept(decode(line.toByteArray()));
                sink.accept("[session closed]");
                open = false;
            }
        }, "term-pump");
        t.setDaemon(true);
        t.start();
    }

    /** 先按 UTF-8 解；出现替换字符再试 GBK（老代码页的 cmd 输出）。 */
    private static String decode(byte[] raw) {
        String primary = new String(raw, CONSOLE);
        if (primary.indexOf('\uFFFD') < 0) return primary;
        String secondary = new String(raw, FALLBACK);
        return secondary.indexOf('\uFFFD') < 0 ? secondary : primary;
    }

    /** 浏览器发来的一行（已去掉结尾换行）。 */
    public void input(String line) {
        if (!open) return;
        lastActiveMs = System.currentTimeMillis();
        String cmd = line.endsWith("\n") ? line : line + "\r\n";
        try {
            OutputStream os = process.getOutputStream();
            os.write(cmd.getBytes(CONSOLE));
            os.flush();
            if (!line.isBlank()) audit(line);
        } catch (IOException e) {
            sink.accept("[write failed] " + e.getMessage());
        }
    }

    /** 发送控制字节（例如 Ctrl+C 的 0x03）。 */
    public void control(char c) {
        lastActiveMs = System.currentTimeMillis();
        try {
            OutputStream os = process.getOutputStream();
            os.write(c);
            os.flush();
        } catch (IOException ignore) {
        }
    }

    public boolean alive() {
        return open && process.isAlive();
    }

    public void close() {
        lastActiveMs = System.currentTimeMillis();
        open = false;
        try {
            // cmd 会拉起子进程（如 java/python），只 destroy 父进程会留下孤儿
            process.descendants().forEach(ProcessHandle::destroy);
        } catch (RuntimeException ignore) {
        }
        try {
            process.destroy();
        } catch (RuntimeException ignore) {
        }
    }

    private void audit(String line) {
        recent.addLast(line);
        while (recent.size() > 200) recent.removeFirst();
        try {
            Path dir = Paths.get("data");
            Files.createDirectories(dir);
            String ts = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            Files.writeString(dir.resolve("terminal-audit.log"),
                    ts + "\t" + line + System.lineSeparator(),
                    StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException ignore) {
        }
    }

    /** 最近执行过的命令（供页面刷新后回显）。 */
    public java.util.List<String> history() {
        return new java.util.ArrayList<>(recent);
    }
}
