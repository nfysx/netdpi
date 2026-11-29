package com.netdpi.capture;

import com.netdpi.pcap.PcapReader;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 实时抓包：把系统里的 dumpcap（Windows/Npcap）或 tcpdump（Linux/macOS）当成子进程，
 * 让它把原始帧以 pcap 流写到标准输出，再由纯 Java 的 PcapReader 解析。
 * 好处：不需要 JNI / JNA，也不需要安装任何 Java 抓包库。
 */
public final class ProcessCaptureSource implements CaptureSource {

    private final Process process;
    private final PcapReader reader;
    private final String label;
    private final StringBuilder stderr = new StringBuilder();
    private volatile boolean closed;

    private ProcessCaptureSource(Process p, String label) throws IOException {
        this.process = p;
        this.label = label;
        this.reader = new PcapReader(p.getInputStream());
        Thread err = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (stderr) {
                        if (stderr.length() > 8192) stderr.setLength(0);
                        stderr.append(line).append('\n');
                    }
                }
            } catch (IOException ignore) {
            }
        }, "dumpcap-stderr");
        err.setDaemon(true);
        err.start();
    }

    public static ProcessCaptureSource open(String iface, String filter) throws IOException {
        String tool = findTool();
        if (tool == null) {
            throw new IOException("未找到 dumpcap / tcpdump。Windows 请安装 Npcap 或 Wireshark；"
                    + "Linux 请安装 tcpdump（apt install tcpdump）。也可改用\"演示模式\"或 pcap 文件模式。");
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        boolean dumpcap = tool.toLowerCase().contains("dumpcap");
        if (dumpcap) {
            cmd.add("-i");
            cmd.add(iface == null || iface.isBlank() ? "1" : iface);
            cmd.add("-F");
            cmd.add("pcap");
            cmd.add("-w");
            cmd.add("-");
            cmd.add("-q");
            cmd.add("-s");
            cmd.add("0");
            if (filter != null && !filter.isBlank()) {
                cmd.add("-f");
                cmd.add(filter.trim());
            }
        } else {
            cmd.add("-i");
            cmd.add(iface == null || iface.isBlank() ? "any" : iface);
            cmd.add("-w");
            cmd.add("-");
            cmd.add("-U");
            cmd.add("-s");
            cmd.add("0");
            if (filter != null && !filter.isBlank()) {
                cmd.add(filter.trim());
            }
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(false);
        Process p = pb.start();
        // 给子进程 500ms 启动时间，失败通常是权限或接口名错误
        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (!p.isAlive()) {
            String err;
            try (InputStream es = p.getErrorStream()) {
                err = new String(es.readAllBytes(), StandardCharsets.UTF_8);
            }
            throw new IOException("抓包进程启动失败（" + tool + "）：" + err.trim());
        }
        return new ProcessCaptureSource(p, (dumpcap ? "dumpcap" : "tcpdump") + " 实时抓包 @" + iface
                + (filter == null || filter.isBlank() ? "" : "  过滤: " + filter));
    }

    /** 在常见路径与 PATH 中查找抓包工具。 */
    public static String findTool() {
        List<String> candidates = new ArrayList<>();
        candidates.add("C:\\Program Files\\Wireshark\\dumpcap.exe");
        candidates.add("C:\\Program Files\\Npcap\\dumpcap.exe");
        candidates.add("C:\\Program Files (x86)\\Wireshark\\dumpcap.exe");
        candidates.add("C:\\Program Files (x86)\\Npcap\\dumpcap.exe");
        candidates.add("/usr/bin/dumpcap");
        candidates.add("/usr/sbin/dumpcap");
        candidates.add("/usr/bin/tcpdump");
        candidates.add("/usr/sbin/tcpdump");
        for (String c : candidates) {
            File f = new File(c);
            if (f.isFile() && f.canExecute()) return f.getAbsolutePath();
        }
        String path = System.getenv("PATH");
        if (path != null) {
            for (String dir : path.split(File.pathSeparator)) {
                for (String exe : new String[]{"dumpcap.exe", "dumpcap", "tcpdump.exe", "tcpdump"}) {
                    File f = new File(dir, exe);
                    if (f.isFile() && f.canExecute()) return f.getAbsolutePath();
                }
            }
        }
        return null;
    }

    public String stderrText() {
        synchronized (stderr) {
            return stderr.toString();
        }
    }

    public boolean alive() {
        return process.isAlive() && !closed;
    }

    @Override
    public String describe() {
        return label;
    }

    @Override
    public PcapReader.RawFrame next() throws IOException {
        PcapReader.RawFrame f = reader.next();
        if (f == null && !process.isAlive()) {
            String err = stderrText().trim();
            if (!err.isEmpty()) throw new IOException("抓包进程结束：" + err);
        }
        return f;
    }

    /**
     * 关闭时必须先结束子进程再关管道：
     * JDK 的 ProcessPipeInputStream.close() 会把管道读空到 EOF，若此时子进程仍在写、
     * 或采集线程正在同一流上 read()，两者会互相等待，表现为"点抓包后页面一直转圈"。
     * 因此这里：先 destroy → 等进程退出 → 再关流（此时 drain 立刻 EOF）；
     * 并且关闭动作放在守护线程里带超时等待，任何情况下都不阻塞调用方。
     */
    @Override
    public void close() {
        closed = true;
        try {
            process.destroy();
            if (!process.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                process.waitFor(1, java.util.concurrent.TimeUnit.SECONDS);
            }
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
        closeQuietly(reader, 800);
    }

    /** 在守护线程中关闭资源，最多等待 ms 毫秒，避免阻塞调用线程。 */
    private static void closeQuietly(AutoCloseable c, long ms) {
        Thread t = new Thread(() -> {
            try {
                c.close();
            } catch (Exception ignore) {
                // 关闭失败无需处理
            }
        }, "dumpcap-close");
        t.setDaemon(true);
        t.start();
        try {
            t.join(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
