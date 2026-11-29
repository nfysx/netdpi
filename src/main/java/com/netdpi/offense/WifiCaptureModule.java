package com.netdpi.offense;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Wi-Fi 握手采集：抓到 4 次握手后离线交给授权流程分析。 */
final class WifiCaptureModule extends ProcessModule {

    @Override
    public String id() {
        return "wifi-handshake";
    }

    @Override
    public String name() {
        return "Wi-Fi 握手采集";
    }

    @Override
    public String risk() {
        return "medium";
    }

    @Override
    public String requires() {
        return "支持监听模式的无线网卡 + aircrack-ng 套件";
    }

    @Override
    protected List<String> toolCandidates() {
        return List.of("/usr/sbin/airodump-ng", "/usr/bin/airodump-ng", "/opt/homebrew/bin/airodump-ng");
    }

    @Override
    protected List<List<String>> commands(Map<String, String> args) throws IOException {
        String t = tool();
        if (t == null) throw new IOException("未找到 airodump-ng（可用 -Dnetdpi.tool.wifi-handshake 指定路径）");
        String iface = args.getOrDefault("iface", "wlan0mon");
        String out = args.getOrDefault("out", "/tmp/netdpi-hs");
        List<String> cmd = new ArrayList<>();
        cmd.add(t);
        String channel = args.get("channel");
        if (channel != null && !channel.isBlank()) {
            cmd.add("-c");
            cmd.add(channel);
        }
        String bssid = args.get("bssid");
        if (bssid != null && !bssid.isBlank()) {
            cmd.add("--bssid");
            cmd.add(bssid);
        }
        cmd.add("-w");
        cmd.add(out);
        cmd.add(iface);
        return List.of(cmd);
    }
}
