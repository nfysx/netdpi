package com.netdpi.offense;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * TCP 连接扫描（纯 Java，Socket connect）：用来验证本项目的 PORT_SCAN 检测是否生效。
 * 默认目标 127.0.0.1，避免误扫外部地址；端口支持 "1-1024" 或 "22,80,443"。
 */
final class TcpScanModule extends JavaModule {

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
        return "无（纯 Java）；默认 127.0.0.1 的 1-200 端口、80ms 超时";
    }

    @Override
    public List<String> describe(Map<String, String> args) {
        String host = args.getOrDefault("target", "127.0.0.1");
        String ports = args.getOrDefault("ports", "1-200");
        String timeout = args.getOrDefault("timeoutMs", "80");
        List<String> out = new ArrayList<>();
        out.add("对 " + host + " 的 " + ports + " 发起 TCP connect，超时 " + timeout + " ms");
        out.add("结果按 open / closed 汇总，只统计不重放流量");
        return out;
    }

    @Override
    protected void run(Map<String, String> args) {
        remember(args);
        String host = args.getOrDefault("target", "127.0.0.1");
        int timeout = Integer.parseInt(args.getOrDefault("timeoutMs", "80"));
        int[] range = parsePorts(args.getOrDefault("ports", "1-200"));
        int totalPorts = range[1] - range[0] + 1;
        if (totalPorts > 20000) {                      // 单次上限，避免一次误操作扫一整天
            range[1] = Math.min(65535, range[0] + 19999);
            totalPorts = range[1] - range[0] + 1;
            log("端口过多，已截断为 " + totalPorts + " 个（" + range[0] + "-" + range[1] + "）");
        }
        progress(0, totalPorts);
        log("扫描 " + host + " 端口 " + range[0] + "-" + range[1] + "（" + totalPorts + " 个）");
        int open = 0;
        int done = 0;
        for (int port = range[0]; port <= range[1] && !stopping(); port++) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, port), timeout);
                open++;
                log("open   " + host + ":" + port);
            } catch (IOException e) {
                // 关闭/超时都算 closed，只统计
            }
            done++;
            if (done % 25 == 0 || done == totalPorts) progress(done, totalPorts);
            if (done % 100 == 0) log("进度 " + done + "/" + totalPorts + "，open=" + open);
        }
        log("完成：扫描 " + done + " 个端口，open=" + open);
    }

    private static int[] parsePorts(String spec) {
        try {
            if (spec.contains("-")) {
                String[] p = spec.split("-", 2);
                int a = clamp(Integer.parseInt(p[0].trim()));
                int b = clamp(Integer.parseInt(p[1].trim()));
                return new int[]{Math.min(a, b), Math.max(a, b)};
            }
            String[] parts = spec.split(",");
            int min = 65535;
            int max = 1;
            for (String s : parts) {
                int v = clamp(Integer.parseInt(s.trim()));
                min = Math.min(min, v);
                max = Math.max(max, v);
            }
            return new int[]{min, max};
        } catch (NumberFormatException e) {
            return new int[]{1, 1024};
        }
    }

    private static int clamp(int v) {
        return Math.max(1, Math.min(65535, v));
    }
}
