package com.netdpi.offense;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** 报文重放：把 pcap 里的流量重新打到网卡上，用来验证自己的检测规则是否命中。 */
final class ReplayModule extends ProcessModule {

    @Override
    public String id() {
        return "packet-replay";
    }

    @Override
    public String name() {
        return "报文重放（验证检测规则）";
    }

    @Override
    public String risk() {
        return "medium";
    }

    @Override
    public String requires() {
        return "管理员权限 + tcpreplay";
    }

    @Override
    protected List<String> toolCandidates() {
        return List.of("C:\\Program Files\\tcpreplay\\tcpreplay.exe", "/usr/sbin/tcpreplay",
                "/usr/bin/tcpreplay", "/usr/local/bin/tcpreplay", "/opt/homebrew/bin/tcpreplay");
    }

    @Override
    protected List<List<String>> commands(Map<String, String> args) throws IOException {
        String t = tool();
        if (t == null) throw new IOException("未找到 tcpreplay（可用 -Dnetdpi.tool.packet-replay 指定路径）");
        String file = args.getOrDefault("file", "samples/demo.pcap");
        String iface = args.getOrDefault("iface", "1");
        List<String> cmd = new ArrayList<>();
        cmd.add(t);
        cmd.add("-i");
        cmd.add(iface);
        String mbps = args.get("mbps");
        String multiplier = args.get("multiplier");
        if (mbps != null && !mbps.isBlank()) {
            cmd.add("--mbps=" + mbps);
        } else if (multiplier != null && !multiplier.isBlank()) {
            cmd.add("--multiplier=" + multiplier);
        }
        if ("true".equalsIgnoreCase(args.getOrDefault("loop", ""))) cmd.add("--loop=0");
        cmd.add(file);
        return List.of(cmd);
    }
}
