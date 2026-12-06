package com.netdpi.core;

import com.netdpi.decode.PacketRecord;
import com.netdpi.util.Bytes;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 统计与 DPI 资产库：协议分布、应用分布、Top Talker、HTTP 域名、DNS 查询、TLS SNI、明文凭据、速率曲线。 */
public final class Stats {

    private static final int SLOTS = 120;
    /** 单个维度最多登记多少个键（IP / 域名 / 指纹），防止内存被随机流量撑爆。 */
    private static final int MAX_KEYS = 6000;
    /** 指纹/设备画像开关（-Dnetdpi.fp=false 可关掉，用于基准对比或极端吞吐场景）。 */
    private static final boolean FP =
            !"false".equalsIgnoreCase(System.getProperty("netdpi.fp"));

    public long packets;
    public long bytes;
    public long tcpPackets;
    public long udpPackets;
    public long payloadBytes;

    private final Map<String, long[]> byProto = new ConcurrentHashMap<>();
    private final Map<String, long[]> byApp = new ConcurrentHashMap<>();
    private final Map<String, long[]> byIp = new ConcurrentHashMap<>();
    private final Map<String, long[]> httpHosts = new ConcurrentHashMap<>();
    private final Map<String, long[]> dnsNames = new ConcurrentHashMap<>();
    private final Map<String, long[]> tlsSni = new ConcurrentHashMap<>();
    private final Map<String, long[]> ja3 = new ConcurrentHashMap<>();
    private final Map<String, long[]> ja4 = new ConcurrentHashMap<>();
    private final Map<String, long[]> unified = new ConcurrentHashMap<>();
    /** 设备画像：key = TCP 侧指纹（选项/MSS/窗口/TTL），同一台机器多条流会归到一起。 */
    private final Map<String, DeviceProfile> devices = new ConcurrentHashMap<>();
    private final Map<String, long[]> byLabel = new ConcurrentHashMap<>();
    private final Map<String, long[]> byJa4Client = new ConcurrentHashMap<>();

    private final LinkedHashMap<String, String> credentials = new LinkedHashMap<>(64) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
            return size() > 80;
        }
    };

    private final long[] slotSec = new long[SLOTS];
    private final long[] slotPkts = new long[SLOTS];
    private final long[] slotBytes = new long[SLOTS];
    private long startMs = System.currentTimeMillis();

    public synchronized void reset() {
        packets = bytes = tcpPackets = udpPackets = payloadBytes = 0;
        byProto.clear();
        byApp.clear();
        byIp.clear();
        httpHosts.clear();
        dnsNames.clear();
        tlsSni.clear();
        ja3.clear();
        ja4.clear();
        unified.clear();
        devices.clear();
        byLabel.clear();
        byJa4Client.clear();
        credentials.clear();
        java.util.Arrays.fill(slotSec, 0);
        java.util.Arrays.fill(slotPkts, 0);
        java.util.Arrays.fill(slotBytes, 0);
        startMs = System.currentTimeMillis();
    }

    public synchronized void update(PacketRecord r) {
        packets++;
        bytes += r.origLen;
        payloadBytes += r.payloadLen;
        if ("TCP".equals(r.proto)) tcpPackets++;
        if ("UDP".equals(r.proto)) udpPackets++;

        inc(byProto, r.proto, r.origLen);
        inc(byApp, r.app.isEmpty() ? "UNKNOWN" : r.app, r.origLen);
        if (!r.src.isEmpty()) inc3(byIp, r.src, 0, r.origLen);
        if (!r.dst.isEmpty()) inc3(byIp, r.dst, 1, r.origLen);

        Object v = r.dpi.get("http.host");
        if (v != null && !v.toString().isEmpty()) inc(httpHosts, v.toString(), r.origLen);
        v = r.dpi.get("dns.qname");
        if (v != null && !v.toString().isEmpty()) inc(dnsNames, v.toString(), r.origLen);
        v = r.dpi.get("tls.sni");
        if (v != null && !v.toString().isEmpty()) inc(tlsSni, v.toString(), r.origLen);
        v = r.dpi.get("tls.ja3");
        if (v != null && !v.toString().isEmpty()) inc(ja3, v.toString(), r.origLen);
        v = r.dpi.get("tls.ja4");
        if (v != null && !v.toString().isEmpty()) inc(ja4, v.toString(), r.origLen);
        if (FP) {
            com.netdpi.dpi.FlowPrint.Prints pr = com.netdpi.dpi.FlowPrint.of(r);
            String fp = pr.unified();
            if (!fp.isEmpty()) inc(unified, fp, r.origLen);
            cluster(r, pr.tcp());
        }
        v = r.dpi.get("tls.client");
        if (v == null || v.toString().isEmpty()) v = r.dpi.get("tls.clientKind");
        if (v != null && !v.toString().isEmpty()) inc(byJa4Client, v.toString(), r.origLen);
        v = r.dpi.get("enc.labels");
        if (v != null && !v.toString().isEmpty()) {
            for (String label : v.toString().split(",")) {
                if (!label.isEmpty()) inc(byLabel, label, r.origLen);
            }
        }
        if (!r.credential.isEmpty()) credentials.put(r.credential, r.src + " → " + r.dst);

        long sec = r.tsNanos / 1_000_000_000L;
        int slot = Math.floorMod(sec, SLOTS);
        if (slotSec[slot] != sec) {
            slotSec[slot] = sec;
            slotPkts[slot] = 0;
            slotBytes[slot] = 0;
        }
        slotPkts[slot]++;
        slotBytes[slot] += r.origLen;
    }

    /** 把这条报文归到「同 TCP 指纹」的设备画像里（只统计客户端侧，最多 512 个设备）。 */
    private void cluster(PacketRecord r, String tp) {
        if (tp.isEmpty()) return;
        DeviceProfile d = devices.get(tp);
        if (d == null) {
            if (devices.size() >= 512) return;
            d = new DeviceProfile(tp);
            devices.put(tp, d);
        }
        d.touch(r);
    }

    /** 一台设备（按 TCP 侧指纹聚合）。 */
    public static final class DeviceProfile {
        public final String id;
        private final java.util.Set<String> ips = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private final java.util.Set<String> ja4 = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private final java.util.Set<String> sni = java.util.concurrent.ConcurrentHashMap.newKeySet();
        private long packets;
        private long bytes;
        private long firstMs;
        private long lastMs;
        // IP ID 序列：增量/常量/零/随机，四类足够区分主流栈
        private int lastIpId = -1;
        private long idInc;
        private long idOther;
        private long idZero;
        // 时钟偏移：用 TCP 时间戳（通常毫秒）与本地墙钟的比值估 ppm
        private long tsFirstVal = -1;
        private long tsFirstWall = -1;
        private long tsLastVal = -1;
        private long tsLastWall = -1;

        DeviceProfile(String id) {
            this.id = id;
            this.firstMs = System.currentTimeMillis();
        }

        void touch(PacketRecord r) {
            packets++;
            bytes += r.origLen;
            lastMs = System.currentTimeMillis();
            // 只记客户端侧（端口大的一侧），服务端 IP 不计入设备
            String clientIp = r.sport > r.dport ? r.src : r.dst;
            if (ips.size() < 8 && clientIp != null && !clientIp.isEmpty()) ips.add(clientIp);
            Object j = r.dpi.get("tls.ja4");
            if (j != null && !String.valueOf(j).isEmpty() && ja4.size() < 8) ja4.add(String.valueOf(j));
            Object s = r.dpi.get("tls.sni");
            if (s != null && sni.size() < 8) sni.add(String.valueOf(s));
            if (r.ipId >= 0) {
                if (r.ipId == 0) idZero++;
                else if (lastIpId >= 0) {
                    int d = (r.ipId - lastIpId) & 0xffff;
                    if (d > 0 && d < 1000) idInc++; else idOther++;
                }
                lastIpId = r.ipId;
            }
            if (r.tsVal > 0) {
                long wall = r.tsNanos / 1_000_000L;
                if (tsFirstVal < 0) { tsFirstVal = r.tsVal; tsFirstWall = wall; }
                tsLastVal = r.tsVal;
                tsLastWall = wall;
            }
        }

        /** IP ID 序列模式：zero / const / inc / rand（样本不足时为 unknown）。 */
        String ipIdMode() {
            long total = idInc + idOther + idZero;
            if (total < 3) return "unknown";
            if (idZero * 2 > total) return "zero";
            if (idInc * 4 > total * 3) return "inc";
            if (idInc == 0) return "const";
            return "rand";
        }

        /** 时钟偏移（ppm）：时间戳走快/走慢相对本地墙钟的比例；样本不足或异常时返回 0。 */
        long skewPpm() {
            if (tsFirstVal < 0 || tsLastVal <= tsFirstVal || tsLastWall <= tsFirstWall) return 0;
            long dTs = tsLastVal - tsFirstVal;
            long dWall = tsLastWall - tsFirstWall;
            if (dWall < 1000) return 0;                 // 间隔太短不估
            double ppm = ((double) dTs - dWall) / dWall * 1_000_000d;
            if (Double.isNaN(ppm) || Math.abs(ppm) > 500_000) return 0;   // 明显异常（时间戳非毫秒）就放弃
            return Math.round(ppm);
        }

        java.util.Map<String, Object> toMap() {
            java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("id", id);
            m.put("ipIdMode", ipIdMode());
            m.put("skewPpm", skewPpm());
            m.put("ips", new java.util.ArrayList<>(ips));
            m.put("ja4", new java.util.ArrayList<>(ja4));
            m.put("sni", new java.util.ArrayList<>(sni));
            m.put("packets", packets);
            m.put("bytes", bytes);
            m.put("firstMs", firstMs);
            m.put("lastMs", lastMs);
            return m;
        }
    }

    private void inc(Map<String, long[]> m, String k, long v) {
        long[] a = m.get(k);
        if (a == null) {
            // 防止被随机域名/随机 IP 撑爆内存：超过上限后不再登记新键
            if (m.size() >= MAX_KEYS) return;
            a = m.computeIfAbsent(k, x -> new long[2]);
        }
        synchronized (a) {
            a[0]++;
            a[1] += v;
        }
    }

    /** byIp: [pkts, inBytes, outBytes] */
    private void inc3(Map<String, long[]> m, String k, int which, long v) {
        long[] a = m.get(k);
        if (a == null) {
            if (m.size() >= MAX_KEYS) return;
            a = m.computeIfAbsent(k, x -> new long[3]);
        }
        synchronized (a) {
            a[0]++;
            a[1 + which] += v;
        }
    }

    public synchronized Map<String, Object> snapshot() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("packets", packets);
        m.put("bytes", bytes);
        m.put("tcp", tcpPackets);
        m.put("udp", udpPackets);
        m.put("payloadBytes", payloadBytes);
        m.put("uptimeMs", System.currentTimeMillis() - startMs);
        m.put("byProto", distribution(byProto, 12));
        m.put("byApp", distribution(byApp, 14));
        m.put("topTalkers", talkers(12));
        m.put("httpHosts", distribution(httpHosts, 20));
        m.put("dnsNames", distribution(dnsNames, 20));
        m.put("tlsSni", distribution(tlsSni, 20));
        m.put("ja3", distribution(ja3, 10));
        m.put("ja4", distribution(ja4, 10));
        m.put("unified", distribution(unified, 10));
        java.util.List<java.util.Map<String, Object>> devs = new java.util.ArrayList<>();
        devices.values().stream()
                .sorted((a, b) -> Long.compare(b.packets, a.packets))
                .limit(12)
                .forEach(d -> devs.add(d.toMap()));
        m.put("devices", devs);
        m.put("ja4Client", distribution(byJa4Client, 10));
        m.put("labels", distribution(byLabel, 14));
        m.put("credentials", creds());
        m.put("series", series());
        return m;
    }

    private List<Map<String, Object>> distribution(Map<String, long[]> src, int limit) {
        List<Map.Entry<String, long[]>> list = new ArrayList<>(src.entrySet());
        list.sort(Comparator.comparingLong((Map.Entry<String, long[]> e) -> e.getValue()[1]).reversed());
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < list.size() && i < limit; i++) {
            Map<String, Object> row = new LinkedHashMap<>();
            long[] v = list.get(i).getValue();
            row.put("name", list.get(i).getKey());
            row.put("count", v[0]);
            row.put("bytes", v[1]);
            row.put("size", Bytes.humanBytes(v[1]));
            out.add(row);
        }
        return out;
    }

    private List<Map<String, Object>> talkers(int limit) {
        List<Map.Entry<String, long[]>> list = new ArrayList<>(byIp.entrySet());
        list.sort(Comparator.comparingLong((Map.Entry<String, long[]> e) -> e.getValue()[1] + e.getValue()[2]).reversed());
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < list.size() && i < limit; i++) {
            long[] v = list.get(i).getValue();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ip", list.get(i).getKey());
            row.put("pkts", v[0]);
            row.put("in", v[1]);
            row.put("out", v[2]);
            row.put("inSize", Bytes.humanBytes(v[1]));
            row.put("outSize", Bytes.humanBytes(v[2]));
            out.add(row);
        }
        return out;
    }

    private List<Map<String, Object>> creds() {
        List<Map<String, Object>> out = new ArrayList<>();
        // 与 update() 使用同一把锁（本方法只在 snapshot() 内被调用，snapshot 已持有 this 锁）
        for (Map.Entry<String, String> e : credentials.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("secret", e.getKey());
            row.put("flow", e.getValue());
            out.add(row);
        }
        return out;
    }

    private List<Map<String, Object>> series() {
        List<Map<String, Object>> out = new ArrayList<>();
        long now = System.currentTimeMillis() / 1000L;
        for (long s = now - 59; s <= now; s++) {
            int slot = Math.floorMod(s, SLOTS);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("t", s);
            boolean valid = slotSec[slot] == s;
            row.put("p", valid ? slotPkts[slot] : 0);
            row.put("b", valid ? slotBytes[slot] : 0);
            out.add(row);
        }
        return out;
    }

    /** 最近 5 秒的平均包速率与字节速率。 */
    public synchronized double[] rate() {
        long now = System.currentTimeMillis() / 1000L;
        long p = 0, b = 0;
        for (long s = now - 4; s <= now; s++) {
            int slot = Math.floorMod(s, SLOTS);
            if (slotSec[slot] == s) {
                p += slotPkts[slot];
                b += slotBytes[slot];
            }
        }
        return new double[]{p / 5.0, b / 5.0};
    }
}
