package com.netdpi.capture;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** 网卡枚举：调用 dumpcap -D / tcpdump -D 拿到可抓包接口列表，供前端下拉选择。 */
public final class Interfaces {

    public record Iface(String index, String device, String name) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("index", index);
            m.put("device", device);
            m.put("name", name);
            return m;
        }
    }

    private Interfaces() {
    }

    public static List<Iface> list() {
        List<Iface> out = new ArrayList<>();
        String tool = ProcessCaptureSource.findTool();
        if (tool == null) return out;
        try {
            Process p = new ProcessBuilder(tool, "-D").redirectErrorStream(true).start();
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append('\n');
            }
            if (!p.waitFor(4, TimeUnit.SECONDS)) p.destroyForcibly();
            for (String line : sb.toString().split("\n")) {
                line = line.trim();
                if (line.isEmpty()) continue;
                int dot = line.indexOf('.');
                if (dot <= 0) continue;
                String idx = line.substring(0, dot).trim();
                if (!idx.matches("\\d+")) continue;
                String rest = line.substring(dot + 1).trim();
                String device = rest;
                String name = "";
                int lp = rest.lastIndexOf(" (");
                if (lp > 0 && rest.endsWith(")")) {
                    device = rest.substring(0, lp).trim();
                    name = rest.substring(lp + 2, rest.length() - 1).trim();
                } else {
                    // tcpdump -D 的形式： "1.eth0 [Up, Running]"
                    int br = rest.indexOf(" [");
                    if (br > 0) {
                        device = rest.substring(0, br).trim();
                        name = rest.substring(br + 2).replace("]", "").trim();
                    }
                }
                if (name.isEmpty()) name = device;
                out.add(new Iface(idx, device, name));
            }
        } catch (Exception ignore) {
        }
        return out;
    }
}
