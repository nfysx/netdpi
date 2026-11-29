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
