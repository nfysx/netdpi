package com.netdpi.core;

import com.netdpi.capture.CaptureSource;
import com.netdpi.capture.PcapFileSource;
import com.netdpi.capture.ProcessCaptureSource;
import com.netdpi.decode.Decoder;
import com.netdpi.decode.PacketRecord;
import com.netdpi.dpi.Inspector;
import com.netdpi.pcap.PcapReader;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 采集引擎：把"数据源 → 解析 → DPI → 统计 → 流表 → 告警"串成一条流水线，
 * 并把结果放进环形缓冲区供 Web 层读取。整个程序只有一个抓包线程。
 */
public final class Engine {

    public static final class Config {
        public String mode = "live";        // live | file
        public String iface = "";
        public String filter = "";
        public String file = "";
        public int buffer = 4000;
    }

    private final Inspector inspector = new Inspector();
    private final Stats stats = new Stats();
    private final Alerts.Engine alerts = new Alerts.Engine();
    private final Flows flows = new Flows();
    private final com.netdpi.analysis.Baseline baseline = new com.netdpi.analysis.Baseline();
    private final boolean baselineEnabled = !"true".equalsIgnoreCase(
            System.getProperty("netdpi.baseline.off"));
    private final ArrayDeque<PacketRecord> packets = new ArrayDeque<>();

    private volatile Config config = new Config();
    private volatile CaptureSource source;
    private volatile Thread worker;
    private volatile boolean running;
    private volatile boolean stopping;
    private volatile String statusText = "未开始";
    private volatile String error = "";
    private volatile String sourceLabel = "—";
    private volatile long startedAt;
    private long no;
    private long dropped;
    private long errors;
    private volatile String lastError = "";

    private volatile Consumer<PacketRecord> packetSink;
    private volatile Consumer<Alerts.Alert> alertSink;

    public void setPacketSink(Consumer<PacketRecord> sink) {
        this.packetSink = sink;
    }

    public void setAlertSink(Consumer<Alerts.Alert> sink) {
        this.alertSink = sink;
    }

    public Config config() {
        return config;
    }

    public boolean running() {
        return running;
    }

    public long droppedCount() {
        return dropped;
    }

    // ------------------------------------------------------------ 生命周期

    public synchronized void start(Config cfg) throws IOException {
        stop();
        config = cfg;
        String mode = cfg.mode == null ? "live" : cfg.mode;
        CaptureSource src = switch (mode) {
            case "live" -> ProcessCaptureSource.open(cfg.iface, cfg.filter);
            case "file" -> new PcapFileSource(Path.of(cfg.file));
            default -> throw new IOException("mode 只能是 live 或 file（已移除内置演示流量）");
        };
        error = "";
        source = src;
        sourceLabel = src.describe();
        startedAt = System.currentTimeMillis();
        statusText = "抓包中";
        running = true;
        Thread t = new Thread(this::loop, "capture-loop");
        t.setDaemon(true);
        worker = t;
        t.start();
        Thread saver = new Thread(() -> {
            while (running) {
                try {
                    Thread.sleep(15_000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (running) baseline.save();
            }
        }, "baseline-saver");
        saver.setDaemon(true);
        saver.start();
    }

    public synchronized void stop() {
        baseline.save();
        stopping = true;
        running = false;
        CaptureSource s = source;
        source = null;
        if (s != null) {
            try {
                s.close();
            } catch (Exception ignore) {
            }
        }
        Thread t = worker;
        if (t != null) {
            try {
                t.join(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        worker = null;
        if (!"异常".equals(statusText) && !"回放完成".equals(statusText)) statusText = "已停止";
        stopping = false;
    }

    public void clear() {
        synchronized (packets) {
            packets.clear();
        }
        stats.reset();
        flows.clear();
        inspector.clear();
        alerts.clear();
        baseline.clear();
        dropped = 0;
        errors = 0;
        lastError = "";
    }

    // ------------------------------------------------------------ 抓包线程

    private void loop() {
        CaptureSource src = source;
        String mode = config.mode;
        try {
            while (running && src == source) {
                PcapReader.RawFrame f;
                try {
                    f = src.next();
                } catch (IOException e) {
                    // 主动停止时关闭数据源也会让读操作抛异常，这不是故障
                    if (!stopping) {
                        error = e.getMessage();
                        statusText = "异常";
                    }
                    break;
                }
                if (f == null) {
                    if ("live".equals(mode)) {
                        sleep(50);
                        continue;
                    }
                    statusText = "回放完成";
                    break;
                }
                if (f.data() == null || f.capLen() <= 0) continue;
                handle(f);
            }
        } catch (RuntimeException e) {
            error = e.getClass().getSimpleName() + ": " + e.getMessage();
            statusText = "异常";
        } finally {
            running = false;
            baseline.save();          // 采集结束（含回放完成）立即落盘
        }
    }

    private void handle(PcapReader.RawFrame f) {
        PacketRecord r = Decoder.decode(++no, f.tsNanos(), f.capLen(), f.origLen(), f.linkType(), f.data());
        Alerts.Alert a = null;
        try {
            inspector.inspect(r);
            stats.update(r);
            Flows.Flow flow = flows.touch(r);
            a = alerts.evaluate(r);
            if (baselineEnabled) {
                com.netdpi.analysis.Baseline.Result bref = baseline.observe(r);
                if (bref.newDestination()) r.dpi.put("env.newDest", bref.destination());
                if (bref.newSni()) r.dpi.put("env.newSni", bref.sni());
                if (bref.newJa4()) r.dpi.put("env.newJa4", bref.ja4());
                if (a == null) a = alerts.evaluateEnv(r, bref);
            }
            if (System.currentTimeMillis() - baseline.lastSaveAt() > 15_000L) baseline.save();   // 每 15 秒落盘
            if (flow.upBytes > 5L * 1024 * 1024) {
                Alerts.Alert big = alerts.checkFlowVolume(r.tsNanos / 1_000_000L, flow, flow.a, flow.b);
                if (a == null) a = big;
            }
            if (no % 2000 == 0) {
                inspector.evictIdle(180_000);
                flows.evictIdle(180_000);
            }
        } catch (RuntimeException e) {
            // 单条畸形报文不应该打断整条采集流水线
            errors++;
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            return;
        }

        int cap = config.buffer <= 0 ? 4000 : config.buffer;
        synchronized (packets) {
            packets.addLast(r);
            while (packets.size() > cap) {
                packets.removeFirst();
                dropped++;
            }
        }
        Consumer<PacketRecord> ps = packetSink;
        if (ps != null) {
            try {
                ps.accept(r);
            } catch (RuntimeException ignore) {
            }
        }
        if (a != null) {
            Consumer<Alerts.Alert> as = alertSink;
            if (as != null) {
                try {
                    as.accept(a);
                } catch (RuntimeException ignore) {
                }
            }
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ------------------------------------------------------------ 查询接口

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("running", running);
        m.put("mode", config.mode);
        m.put("source", sourceLabel);
        m.put("status", statusText);
        m.put("error", error);
        m.put("uptimeMs", running ? System.currentTimeMillis() - startedAt : 0);
        m.put("packets", stats.packets);
        m.put("bytes", stats.bytes);
        m.put("flows", flows.size());
        m.put("dpiFlows", inspector.trackedFlows());
        m.put("alerts", alerts.total());
        m.put("buffer", packetCount());
        m.put("dropped", dropped);
        m.put("errors", errors);
        m.put("lastError", lastError);
        double[] rate = stats.rate();
        m.put("pps", rate[0]);
        m.put("bps", rate[1]);
        m.put("hasCaptureTool", ProcessCaptureSource.findTool() != null);
        m.put("iface", config.iface);
        m.put("filter", config.filter);
        m.put("file", config.file);
        return m;
    }

    public int packetCount() {
        synchronized (packets) {
            return packets.size();
        }
    }

    public List<Map<String, Object>> packetList(int limit, String query, String proto) {
        List<PacketRecord> picked = new ArrayList<>();
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        synchronized (packets) {
            Iterator<PacketRecord> it = packets.descendingIterator();
            while (it.hasNext() && picked.size() < limit) {
                PacketRecord r = it.next();
                if (proto != null && !proto.isBlank() && !proto.equalsIgnoreCase("all")
                        && !proto.equalsIgnoreCase(r.proto) && !proto.equalsIgnoreCase(r.app)) {
                    continue;
                }
                if (!q.isEmpty() && !matches(r, q)) continue;
                picked.add(r);
            }
        }
        List<Map<String, Object>> out = new ArrayList<>(picked.size());
        for (PacketRecord r : picked) out.add(r.toMap(false));
        return out;
    }

    private boolean matches(PacketRecord r, String q) {
        return contains(r.src, q) || contains(r.dst, q) || contains(r.info, q) || contains(r.app, q)
                || contains(r.proto, q) || contains(r.credential, q) || contains(String.valueOf(r.sport), q)
                || contains(String.valueOf(r.dport), q);
    }

    private boolean contains(String s, String q) {
        return s != null && s.toLowerCase(Locale.ROOT).contains(q);
    }

    public Map<String, Object> packetDetail(long no) {
        synchronized (packets) {
            for (PacketRecord r : packets) {
                if (r.no == no) return r.toMap(true);
            }
        }
        return null;
    }

    public List<Map<String, Object>> flowList(int limit) {
        return flows.snapshot(limit);
    }

    /** 供模糊查询引擎使用的报文快照（只复制引用，不复制内容）。 */
    /** 按序号取报文（供预分析定位证据）。 */
    public PacketRecord findPacket(long no) {
        synchronized (packets) {
            for (PacketRecord p : packets) {
                if (p.no == no) return p;
            }
        }
        return null;
    }

    /** 按报文序号或流键找到对应告警。 */
    public Alerts.Alert findAlert(int packetNo, String flowKey) {
        List<Alerts.Alert> list = alerts.recent(500);
        for (int i = list.size() - 1; i >= 0; i--) {
            Alerts.Alert a = list.get(i);
            if (packetNo > 0 && a.packetNo() == packetNo) return a;
            if (packetNo <= 0 && flowKey != null && !flowKey.isBlank() && flowKey.equals(a.flowKey())) return a;
        }
        return null;
    }

    /** 取某条流最近的一个报文。 */
    public PacketRecord lastPacketOfFlow(String flowKey) {
        if (flowKey == null || flowKey.isBlank()) return null;
        synchronized (packets) {
            java.util.Iterator<PacketRecord> it = packets.descendingIterator();
            while (it.hasNext()) {
                PacketRecord p = it.next();
                if (flowKey.equals(p.flowKey)) return p;
            }
        }
        return null;
    }

    public List<PacketRecord> packetsSnapshot() {
        synchronized (packets) {
            return new ArrayList<>(packets);
        }
    }

    public Map<String, Object> statsSnapshot() {
        Map<String, Object> m = stats.snapshot();
        m.put("baseline", baseline.snapshot());
        m.put("ja4DbEntries", com.netdpi.analysis.Ja4Db.entryCount());
        return m;
    }

    /** 调整基线预热参数：-1 表示不修改。 */
    public void tuneBaseline(long warmupMs, int minPackets) {
        if (warmupMs >= 0) baseline.setWarmupMs(warmupMs);
        if (minPackets >= 0) baseline.setWarmupPackets(minPackets);
    }

    /** 近期告警（供预分析做交叉印证）。 */
    public List<Alerts.Alert> recentAlerts() {
        return alerts.recent(200);
    }

    /** 告警引擎（外部模块的告警也从这里入列）。 */
    public Alerts.Engine alerts() {
        return alerts;
    }

    /** 外部模块告警没有报文号，按「规则 + 时间」定位（ts<=0 时取该规则最新一条）。 */
    public Alerts.Alert findAlertByRule(String rule, long ts) {
        if (rule == null || rule.isEmpty()) return null;
        List<Alerts.Alert> list = alerts.recent(500);
        Alerts.Alert hit = null;
        for (Alerts.Alert a : list) {
            if (!rule.equals(a.rule())) continue;
            if (ts > 0 && a.ts() != ts) continue;
            hit = a;
        }
        return hit;
    }

    /** 环境基线快照（供 /api/status 或界面展示）。 */
    public Map<String, Object> baselineSnapshot() {
        return baseline.snapshot();
    }

    public List<Map<String, Object>> alertList(int limit) {
        List<Alerts.Alert> list = alerts.recent(limit);
        List<Map<String, Object>> out = new ArrayList<>(list.size());
        for (Alerts.Alert a : list) out.add(a.toMap());
        return out;
    }
}
