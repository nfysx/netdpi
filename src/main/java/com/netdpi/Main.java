package com.netdpi;

import com.netdpi.fixtures.TrafficFixture;
import com.netdpi.capture.ProcessCaptureSource;
import com.netdpi.core.Engine;
import com.netdpi.web.WebServer;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 入口：启动内置 Web 服务并（可选）立即开始抓包。
 *
 * 常用参数：
 *   --port 8770                 监听端口（默认 8770，被占用时自动 +1）
 *   --host 127.0.0.1            监听地址（默认仅本机；局域网访问用 0.0.0.0）
 *   --mode live|file            数据源模式（仅实时与文件）
 *   --iface 1                   实时抓包的接口序号（dumpcap -D 的编号）或设备名
 *   --filter "tcp port 80"      BPF 过滤表达式（实时模式）
 *   --file samples/demo.pcap    离线回放的 pcap / pcapng 文件
 *   --no-browser                不自动打开浏览器
 *   --no-start                  启动后不自动开始抓包
 *   --sample                    生成 samples/demo.pcap 后退出
 */
public final class Main {

    private static final String BANNER_CN = """
            \u250c\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510
            \u2502   NetDPI \u00b7 Java \u6d41\u91cf\u68c0\u6d4b\u4e0e\u6df1\u5ea6\u5305\u68c0\u6d4b\u5b9e\u9a8c\u7cfb\u7edf                 \u2502
            \u2502   \u5305\u68c0\u6d4b(\u5934\u90e8\u89e3\u6790) + DPI(\u8f7d\u8377\u8bc6\u522b) + Web \u524d\u7aef\u53ef\u89c6\u5316          \u2502
            \u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518
            """;

    private static final String BANNER_ASCII = """
            +--------------------------------------------------------------+
            |   NetDPI - Java capture & deep packet inspection             |
            |   header decode + payload DPI + browser dashboard            |
            +--------------------------------------------------------------+
            """;

    private static String banner() {
        return com.netdpi.util.Console.asciiOnly() ? BANNER_ASCII : BANNER_CN;
    }

    public static void main(String[] args) throws Exception {
        com.netdpi.util.Console.init();
        if (com.netdpi.util.Console.asciiOnly()) {
            System.out.println("[!] Console code page cannot display Chinese (detected: "
                    + com.netdpi.util.Console.encoding() + ").");
            System.out.println("    Run windows\\run.bat (it switches the console to UTF-8),");
            System.out.println("    or execute 'chcp 65001' in this window and start again.");
            System.out.println();
        }
        int port = 8770;
        String host = "127.0.0.1";
        String webDir = "web";
        String mode = "live";
        String iface = "";
        String filter = "";
        String file = "";
        boolean browser = true;
        boolean autoStart = false;
        boolean sample = false;

        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--port" -> port = Integer.parseInt(args[++i]);
                case "--host" -> host = args[++i];
                case "--web" -> webDir = args[++i];
                case "--mode" -> { mode = args[++i]; autoStart = true; }
                case "--iface" -> iface = args[++i];
                case "--no-baseline" -> System.setProperty("netdpi.baseline.off", "true");
                case "--filter" -> filter = args[++i];
                case "--file" -> file = args[++i];
                case "--no-browser" -> browser = false;
                case "--start" -> autoStart = true;
                case "--no-start" -> autoStart = false;
                case "--sample" -> sample = true;
                case "--offense" -> System.setProperty("netdpi.offense", "true");
                case "--no-offense" -> System.setProperty("netdpi.offense", "false");
                case "--baseline-warmup" -> System.setProperty("netdpi.baseline.warmupMs",
                        String.valueOf(Long.parseLong(args[++i]) * 1000L));
                case "--baseline-min" -> System.setProperty("netdpi.baseline.minPackets", args[++i]);
                case "--help", "-h" -> {
                    System.out.println(banner());
                    if (com.netdpi.util.Console.asciiOnly()) {
                        System.out.println(String.join("\n",
                                "Usage: java -cp out com.netdpi.Main [options]",
                                "",
                                "  --port 8770              HTTP port",
                                "  --host 127.0.0.1         bind address (localhost by default)",
                                "  --web web                static web root",
                                "  --mode live|file         capture source (default live)",
                                "  --iface 1                dumpcap interface id (empty = first)",
                                "--filter \"tcp port 80\"   BPF filter",
                                "  --file samples/demo.pcap replay a pcap/pcapng file",
                                "  --start                  start capturing immediately",
                                "  --no-start               wait for the UI button (default)",
                                "  --no-browser             do not open the browser",
                                "  --sample                 generate samples/demo.pcap and exit",
                                "--no-offense             disable the offensive side (it is enabled by default)"));;
                        return;
                    }
                    System.out.println("""
                            用法: java -cp out com.netdpi.Main [选项]

                              --port 8770               HTTP 端口
                              --host 127.0.0.1          监听地址（默认仅本机）
                              --web web                 前端静态文件目录
                              --mode live|file          数据源模式（默认 live，仅实时与文件）
                              --iface 1                 实时抓包接口序号（dumpcap -D），留空自动选第一个
                              --filter "tcp port 80"    BPF 过滤表达式
                              --file samples/demo.pcap  离线 pcap / pcapng
                              --no-browser              不自动开浏览器
                              --start                   启动后立即开始抓包（--mode 会自动隐含）
                              --no-start                启动后等待手动开始（默认）
                              --sample                  生成测试用 pcap（samples/demo.pcap）后退出
                              --no-offense              关闭攻击侧（默认已启用：可规划 / 启动 / 停止）
                            """);
                    return;
                }
                default -> System.err.println("[warn] 未知参数: " + a);
            }
        }

        if (sample) {
            Path out = Paths.get("samples").toAbsolutePath();
            Files.createDirectories(out);
            Path p = out.resolve("demo.pcap");
            TrafficFixture.writeSample(p, 4);
            System.out.println("已生成测试用 pcap: " + p + "  (" + Files.size(p) + " 字节)");
            return;
        }

        Engine engine = new Engine();
        if (System.getProperty("netdpi.baseline.warmupMs") != null
                || System.getProperty("netdpi.baseline.minPackets") != null) {
            engine.tuneBaseline(
                    System.getProperty("netdpi.baseline.warmupMs") == null ? -1
                            : Long.parseLong(System.getProperty("netdpi.baseline.warmupMs")),
                    System.getProperty("netdpi.baseline.minPackets") == null ? -1
                            : Integer.parseInt(System.getProperty("netdpi.baseline.minPackets")));
        }
        WebServer web = null;
        int chosen = port;
        for (int attempt = 0; attempt < 20 && web == null; attempt++) {
            try {
                web = new WebServer(engine, host, chosen, webDir);
                web.start();
            } catch (java.net.BindException e) {
                web = null;               // 端口被占用：换下一个端口
                chosen++;
            } catch (IOException e) {
                System.err.println("HTTP 服务启动失败：" + e.getMessage());
                return;
            }
        }
        if (web == null) {
            System.err.println("无法绑定端口 " + port + "~" + (port + 19) + "，请用 --port 指定其它端口");
            return;
        }

        Engine.Config cfg = new Engine.Config();
        cfg.mode = mode;
        cfg.iface = iface;
        cfg.filter = filter;
        cfg.file = file;

        System.out.println(banner());
        boolean ascii = com.netdpi.util.Console.asciiOnly();
        boolean hasTool = ProcessCaptureSource.findTool() != null;
        System.out.println("  " + (ascii ? "mode    " : "数据源模式") + ": " + mode);
        System.out.println("  " + (ascii ? "tool    " : "抓包工具  ") + ": " + (hasTool
                ? ProcessCaptureSource.findTool()
                : (ascii ? "dumpcap/tcpdump not found (file replay still works)"
                         : "未检测到 dumpcap/tcpdump（实时抓包不可用，仍可回放 pcap 文件）")));
        System.out.println("  " + (ascii ? "webroot " : "前端目录  ") + ": " + web.webRoot());
        String shown = "0.0.0.0".equals(host) ? "127.0.0.1" : host;
        System.out.println("  " + (ascii ? "listen  " : "监听地址  ") + ": " + host + ":" + chosen);
        System.out.println("  " + (ascii ? "open    " : "服务地址  ") + ": http://" + shown + ":" + chosen + "/");
        System.out.println();

        if (autoStart) {
            try {
                engine.start(cfg);
                System.out.println("[ok] 已自动开始抓包：" + engine.status().get("source"));
            } catch (IOException e) {
                System.out.println("[warn] 自动开始失败：" + e.getMessage());
                System.out.println("       实时抓包通常需要管理员权限；也可在网页上选择 pcap 文件回放。");
            }
        } else {
            System.out.println("[info] 服务已就绪，等待在网页上选择数据源并点击“开始抓包”。");
        }

        if (browser) openBrowser("http://" + ("0.0.0.0".equals(host) ? "127.0.0.1" : host) + ":" + chosen + "/");

        WebServer finalWeb = web;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            com.netdpi.offense.OffenseRegistry.stopAll();
            engine.stop();
            finalWeb.close();
        }));

        // 主线程挂起，等待 Ctrl+C
        new java.util.concurrent.CountDownLatch(1).await();
    }

    private static void openBrowser(String url) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
                return;
            }
        } catch (Exception ignore) {
        }
        try {
            String os = System.getProperty("os.name", "").toLowerCase();
            if (os.contains("win")) {
                new ProcessBuilder("rundll32", "url.dll,FileProtocolHandler", url).start();
            } else if (os.contains("mac")) {
                new ProcessBuilder("open", url).start();
            } else {
                new ProcessBuilder("xdg-open", url).start();
            }
        } catch (IOException ignore) {
            System.out.println("请手动打开: " + url);
        }
    }
}
