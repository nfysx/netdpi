package com.netdpi.core;

import com.netdpi.decode.PacketRecord;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 会话（流）表：按五元组聚合双向流量，记录应用层识别结果、字节数与 TCP 状态。 */
public final class Flows {

    public static final class Flow {
        public final String key;
        public final String proto;
        public final String a;
        public final int ap;
        public final String b;
        public final int bp;
        public String app = "";
        public String host = "";
        public String state = "NEW";
        public int pkts;
        public int upPkts;
        public int downPkts;
        public long bytes;
        public long upBytes;
        public long downBytes;
        public long firstMs = System.currentTimeMillis();
        public long lastMs = System.currentTimeMillis();
        public int syns;
        public int fins;
        public int rsts;
        public String server = "";

        Flow(String key, String proto, String a, int ap, String b, int bp) {
            this.key = key;
            this.proto = proto;
            this.a = a;
            this.ap = ap;
            this.b = b;
            this.bp = bp;
        }

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("key", key);
            m.put("proto", proto);
            m.put("app", app);
            m.put("host", host);
            m.put("a", a);
            m.put("ap", ap);
            m.put("b", b);
            m.put("bp", bp);
            m.put("pkts", pkts);
            m.put("upPkts", upPkts);
            m.put("downPkts", downPkts);
            m.put("bytes", bytes);
            m.put("upBytes", upBytes);
            m.put("downBytes", downBytes);
            m.put("first", firstMs);
            m.put("last", lastMs);
            m.put("state", state);
            m.put("server", server);
            return m;
        }
    }

    private final LinkedHashMap<String, Flow> map = new LinkedHashMap<>(2048, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Flow> eldest) {
            return size() > 8000;
        }
    };

    /** 更新并返回该报文所属的流。 */
    public Flow touch(PacketRecord r) {
        Flow f;
        boolean created = false;
        synchronized (map) {
            f = map.get(r.flowKey);
            if (f == null) {
                f = new Flow(r.flowKey, r.proto, r.src, r.sport, r.dst, r.dport);
                map.put(r.flowKey, f);
                created = true;
            }
        }
        boolean srcIsA = r.src.equals(f.a) && r.sport == f.ap;
        f.pkts++;
        f.bytes += r.origLen;
        if (srcIsA) {
            f.upPkts++;
            f.upBytes += r.origLen;
        } else {
            f.downPkts++;
            f.downBytes += r.origLen;
        }
        f.lastMs = r.tsNanos / 1_000_000L;
        if (created) f.firstMs = f.lastMs;
        if (!r.app.isEmpty() && (f.app.isEmpty() || "DATA".equals(f.app) || "TCP".equals(f.app) || "UDP".equals(f.app))) {
            f.app = r.app;
        }
        Object host = r.dpi.get("http.host");
        if (host == null) host = r.dpi.get("tls.sni");
        if (host == null) host = r.dpi.get("dns.qname");
        if (host != null && !host.toString().isEmpty()) f.host = host.toString();

        if ("TCP".equals(r.proto)) {
            if (r.tcpFlags.contains("SYN") && !r.tcpFlags.contains("ACK")) {
                f.syns++;
                if (f.server.isEmpty()) f.server = r.dst;
            }
            if (r.tcpFlags.contains("FIN")) f.fins++;
            if (r.tcpFlags.contains("RST")) f.rsts++;
            if (f.rsts > 0) f.state = "RST";
            else if (f.fins > 0) f.state = "CLOSING";
            else if (f.syns > 0 && f.pkts > 3) f.state = "ESTABLISHED";
            else if (f.syns > 0) f.state = "SYN";
            else f.state = f.pkts > 2 ? "ESTABLISHED" : "DATA";
        } else {
            f.state = "DATAGRAM";
        }
        if (f.server.isEmpty()) {
            f.server = r.sport < r.dport ? r.dst : r.src;
        }
        return f;
    }

    public List<Map<String, Object>> snapshot(int limit) {
        List<Flow> all = new ArrayList<>();
        synchronized (map) {
            all.addAll(map.values());
        }
        all.sort((x, y) -> Long.compare(y.bytes, x.bytes));
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < all.size() && i < limit; i++) out.add(all.get(i).toMap());
        return out;
    }

    public int size() {
        synchronized (map) {
            return map.size();
        }
    }

    public void evictIdle(long idleMs) {
        long now = System.currentTimeMillis();
        synchronized (map) {
            map.entrySet().removeIf(e -> now - e.getValue().lastMs > idleMs);
        }
    }

    public void clear() {
        synchronized (map) {
            map.clear();
        }
    }
}
