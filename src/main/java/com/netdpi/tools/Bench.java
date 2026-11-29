package com.netdpi.tools;

import com.netdpi.analysis.Baseline;
import com.netdpi.core.Alerts;
import com.netdpi.core.Flows;
import com.netdpi.core.Stats;
import com.netdpi.decode.Decoder;
import com.netdpi.decode.PacketRecord;
import com.netdpi.dpi.Inspector;
import com.netdpi.pcap.PcapReader;
import com.netdpi.query.Fuzzy;
import com.netdpi.fixtures.TrafficFixture;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/**
 * 性能基准：
 *   1) 解析流水线（解码 → DPI → 统计 → 流表 → 环形缓冲 → 告警），开/关基线各五轮取中位数；
 *   2) 模糊查询（固定 7 条表达式 × 5 轮）；
 *   3) 真实 Engine + 文件源端到端（三轮取最好，抵消 JIT 冷启动）。
 *
 * 运行： java -cp out com.netdpi.tools.Bench [包数]
 */
public final class Bench {

    private static final Stats STATS = new Stats();
    private static final Flows FLOWS = new Flows();
    private static final Deque<PacketRecord> RING = new ArrayDeque<>();

    private static final String[] EXPRS = {
            "hex:16 03 01", "host:*.demo-lab.test", "entropy>7.2", "re:\"GET /admin\"",
            "~\"GET /admin/login\"", "ip:10.0.0.0/24 and port:443", "app:TLS -port:80"
    };

    public static void main(String[] args) throws Exception {
        com.netdpi.util.Console.init();
        int target = args.length > 0 ? Integer.parseInt(args[0]) : 60_000;

        List<PcapReader.RawFrame> frames = new ArrayList<>();
        TrafficFixture fx = new TrafficFixture(false);
        for (int i = 0; i < 4000; i++) {
            PcapReader.RawFrame f = fx.next();
            if (f == null) break;
            frames.add(f);
        }
        System.out.println("== NetDPI 基准 ==");
        System.out.println("报文集: " + frames.size() + " 帧；每轮包数: " + target);
        System.out.println("JVM: " + System.getProperty("java.version") + " / "
                + System.getProperty("os.name") + " " + System.getProperty("os.arch"));
        System.out.println();

        run("含环境基线", frames, target, true);
        run("不含基线  ", frames, target, false);
        queryRound(frames);

        Runtime rt = Runtime.getRuntime();
        System.gc();
        System.out.println("堆占用     : " + ((rt.totalMemory() - rt.freeMemory()) / (1024 * 1024))
                + " MB（GC 后）");
        engineRound();
    }

    // ------------------------------------------------------------ 解析流水线

    private static void run(String label, List<PcapReader.RawFrame> frames, int target, boolean withBaseline) {
        double[] pps = new double[5];
        int alertsFired = 0;
        for (int round = 0; round < pps.length; round++) {
            Inspector insp = new Inspector();
            Alerts.Engine alerts = new Alerts.Engine();
            Baseline baseline = null;
            if (withBaseline) {
                System.setProperty("netdpi.baseline.file",
                        System.getProperty("java.io.tmpdir") + "/netdpi-bench.tsv");
                baseline = new Baseline();
                baseline.setWarmupMs(0);
                baseline.setWarmupPackets(0);
            }
            long no = 0;
            for (int i = 0; i < Math.min(5000, target); i++) {
                step(frames.get(i % frames.size()), ++no, insp, alerts, baseline);
            }
            long t0 = System.nanoTime();
            for (int i = 0; i < target; i++) {
                step(frames.get(i % frames.size()), ++no, insp, alerts, baseline);
            }
            double sec = (System.nanoTime() - t0) / 1e9;
            pps[round] = target / sec;
            alertsFired = alerts.recent(1).size();
        }
        Arrays.sort(pps);
        double median = pps[pps.length / 2];
        System.out.printf("%s: %.0f pps（中位数），单包 %.2f µs，告警 %d 条%n",
                label, median, 1e6 / median, alertsFired);
    }

    private static void step(PcapReader.RawFrame f, long no, Inspector insp, Alerts.Engine alerts, Baseline baseline) {
        PacketRecord r = Decoder.decode(no, f.tsNanos(), f.capLen(), f.origLen(), f.linkType(), f.data());
        insp.inspect(r);
        STATS.update(r);
        FLOWS.touch(r);
        synchronized (RING) {
            RING.addLast(r);
            while (RING.size() > 4000) RING.pollFirst();
        }
        Alerts.Alert a = alerts.evaluate(r);
        if (baseline != null) {
            Baseline.Result b = baseline.observe(r);
            if (a == null) alerts.evaluateEnv(r, b);   // 与 Engine 一致：规则告警优先，其次基线告警
        }
    }

    // ------------------------------------------------------------ 模糊查询

    private static void queryRound(List<PcapReader.RawFrame> frames) {
        List<PacketRecord> recs = new ArrayList<>();
        Inspector insp = new Inspector();
        long no = 0;
        for (PcapReader.RawFrame f : frames) {
            PacketRecord r = Decoder.decode(++no, f.tsNanos(), f.capLen(), f.origLen(), f.linkType(), f.data());
            insp.inspect(r);
            recs.add(r);
        }
        int scans = 5;
        long t0 = System.nanoTime();
        int hits = 0;
        for (int k = 0; k < scans; k++) {
            for (String e : EXPRS) hits += Fuzzy.run(Fuzzy.parse(e), recs, 5).size();
        }
        double ms = (System.nanoTime() - t0) / 1e6;
        System.out.printf("模糊查询   : %d 次扫描 × %d 报文 = %.0f ms（%.2f ms/次，命中 %d）%n",
                scans * EXPRS.length, recs.size(), ms, ms / (scans * EXPRS.length), hits);
    }

    // ------------------------------------------------------------ 端到端

    private static void engineRound() throws Exception {
        java.nio.file.Path tmp = java.nio.file.Files.createTempFile("netdpi-bench-", ".pcap");
        TrafficFixture.writeSample(tmp, 300);          // 300 轮 × 35 帧
        double best = 0;
        int lastN = 0;
        for (int round = 0; round < 3; round++) {
            com.netdpi.core.Engine engine = new com.netdpi.core.Engine();
            com.netdpi.core.Engine.Config cfg = new com.netdpi.core.Engine.Config();
            cfg.mode = "file";
            cfg.file = tmp.toString();
            cfg.buffer = 4000;
            long t0 = System.nanoTime();
            engine.start(cfg);
            while (engine.running()) Thread.sleep(2);
            double sec = (System.nanoTime() - t0) / 1e9;
            Object counted = engine.status().get("packets");
            int n = counted instanceof Number num ? num.intValue() : engine.packetCount();
            engine.stop();
            lastN = n;
            best = Math.max(best, n / sec);
        }
        java.nio.file.Files.deleteIfExists(tmp);
        System.out.printf("Engine 端到端: %d 包，最好一轮 %.0f pps，单包 %.2f µs%n",
                lastN, best, 1e6 / best);
    }
}
