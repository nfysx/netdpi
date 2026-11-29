package com.netdpi.tools;

import com.netdpi.analysis.Analyzer;
import com.netdpi.analysis.Baseline;
import com.netdpi.analysis.Ja4Db;
import com.netdpi.fixtures.TrafficFixture;
import com.netdpi.core.Alerts;
import com.netdpi.decode.Decoder;
import com.netdpi.decode.PacketRecord;
import com.netdpi.dpi.Inspector;
import com.netdpi.pcap.PcapReader;
import com.netdpi.query.Fuzzy;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 自检程序（不依赖网卡与 Web 界面）：
 * 把固化测试流量灌进"解析 → DPI → 加密流量分析 → 告警"流水线，验证关键能力是否命中，
 * 并跑一遍模糊查询表达式，输出一份可打印、可放进实验报告的检查结果。
 *
 * 运行： java -cp out com.netdpi.tools.SelfTest
 */
public final class SelfTest {

    public static void main(String[] args) throws Exception {
        com.netdpi.util.Console.init();
        TrafficFixture ds = new TrafficFixture(false);
        Inspector inspector = new Inspector();
        Alerts.Engine alerts = new Alerts.Engine();
        List<PacketRecord> packets = new ArrayList<>();

        int frames = 0;
        int httpHost = 0, sni = 0, ja3 = 0, ja4 = 0, dns = 0, cred = 0, tunnel = 0;
        Set<String> apps = new LinkedHashSet<>();
        Set<String> rules = new LinkedHashSet<>();
        Set<String> labels = new LinkedHashSet<>();
        List<String> sample = new ArrayList<>();
        String ja4Sample = "";

        for (int i = 0; i < 350; i++) {
            PcapReader.RawFrame f = ds.next();
            if (f == null) break;
            frames++;
            PacketRecord r = Decoder.decode(frames, f.tsNanos(), f.capLen(), f.origLen(), f.linkType(), f.data());
            inspector.inspect(r);
            packets.add(r);
            if (!r.app.isEmpty()) apps.add(r.app);
            if (r.dpi.containsKey("http.host")) httpHost++;
            if (r.dpi.containsKey("tls.sni")) sni++;
            if (r.dpi.containsKey("tls.ja3")) ja3++;
            if (r.dpi.containsKey("tls.ja4")) {
                ja4++;
                if (ja4Sample.isEmpty()) ja4Sample = String.valueOf(r.dpi.get("tls.ja4"));
            }
            if ("DNS".equals(r.app)) dns++;
            if (!r.credential.isEmpty()) cred++;
            if ("suspicious".equals(r.verdict)) tunnel++;
            Object lb = r.dpi.get("enc.labels");
            if (lb != null) {
                for (String s : lb.toString().split(",")) if (!s.isEmpty()) labels.add(s);
            }
            Alerts.Alert a = alerts.evaluate(r);
            if (a != null) rules.add(a.rule());
            if (sample.size() < 12 && !r.findings.isEmpty() && r.payloadLen > 0) {
                sample.add(String.format("  #%-3d %-5s %-6s %s", r.no, r.proto, r.app, r.info));
            }
        }

        System.out.println("== 自检（固化测试流量 " + frames + " 帧）==");
        System.out.println("识别到的应用协议 : " + apps);
        System.out.println("含 HTTP Host 的包: " + httpHost);
        System.out.println("含 TLS SNI 的包  : " + sni);
        System.out.println("含 JA3 / JA4 的包: " + ja3 + " / " + ja4 + "  样例 JA4 = " + ja4Sample);
        System.out.println("DNS 报文         : " + dns);
        System.out.println("明文凭据命中     : " + cred);
        System.out.println("DNS 隧道标记     : " + tunnel);
        System.out.println("加密流量标签     : " + labels);
        System.out.println("触发告警规则     : " + rules);
        System.out.println();

        // ---- 模糊查询自测
        System.out.println("== 模糊查询自测 ==");
        String[] exprs = {
                "hex:16 03 01",
                "host:*.demo-lab.test",
                "entropy>7.2",
                "re:\"GET /admin\"",
                "~\"GET /admin/login\"",
                "ip:10.0.0.0/24 and port:443",
                "app:TLS -port:80"
        };
        boolean queryOk = true;
        for (String expr : exprs) {
            Fuzzy.Query q = Fuzzy.parse(expr);
            List<Fuzzy.Hit> hits = Fuzzy.run(q, packets, 5);
            System.out.printf("  %-34s 命中 %3d 条", expr, hits.size());
            if (!hits.isEmpty()) {
                Fuzzy.Hit h = hits.get(0);
                System.out.printf("   top #%d score=%.2f  %s", h.packet().no, h.score(), h.why());
            }
            System.out.println();
            if (!q.valid() || hits.isEmpty()) queryOk = false;
        }
        System.out.println();

        // ---- 预分析自测：告警 → 结论/依据/ATT&CK/建议
        System.out.println("== 预分析自测 ==");
        boolean anaOk = true;
        Alerts.Alert scanAlert = null;
        for (Alerts.Alert a : alerts.recent(200)) {
            if ("PORT_SCAN".equals(a.rule())) { scanAlert = a; break; }
        }
        if (scanAlert == null) {
            System.out.println("  [FAIL] 未找到 PORT_SCAN 告警，无法测试预分析");
            anaOk = false;
        } else {
            Analyzer.Report rep = Analyzer.forAlert(scanAlert, packets);
            boolean c1 = rep.confidence >= 80 && rep.verdict.contains("端口");
            boolean c2 = rep.evidence.size() >= 3;
            boolean c3 = rep.mitre.stream().anyMatch(m -> "T1046".equals(m[0]));
            boolean c4 = !rep.nextSteps.isEmpty() && rep.markdown().contains("判定依据");
            System.out.printf("  端口扫描分析: 置信度=%d%% 依据=%d 条 ATT&CK=%s 建议=%d 条 -> %s%n",
                    rep.confidence, rep.evidence.size(), rep.mitre.get(0)[0], rep.nextSteps.size(),
                    (c1 && c2 && c3 && c4) ? "ok" : "FAIL");
            System.out.println("  结论: " + rep.verdict);
            System.out.println("  建议: " + rep.nextSteps.get(0));
            anaOk = c1 && c2 && c3 && c4;
        }
        // 报文级预分析：挑一条带加密标签的包
        PacketRecord labelled = null;
        for (PacketRecord p : packets) {
            if (p.dpi.get("enc.labels") != null) { labelled = p; break; }
        }
        if (labelled == null) {
            System.out.println("  [FAIL] 未找到带加密标签的报文");
            anaOk = false;
        } else {
            Analyzer.Report pr = Analyzer.forPacket(labelled, null, packets);
            boolean p1 = pr.verdict.contains("特征");
            boolean p2 = pr.related.size() >= 1 && !pr.iocs.isEmpty();
            System.out.printf("  报文分析 #%d: 结论=%s | 指标=%d 项 -> %s%n",
                    labelled.no, pr.verdict.substring(0, Math.min(46, pr.verdict.length())),
                    pr.iocs.size(), (p1 && p2) ? "ok" : "FAIL");
            anaOk = anaOk && p1 && p2;
        }
        System.out.println();

        // ---- JA4 指纹库自测
        System.out.println("== 指纹库与基线自测 ==");
        boolean fpOk = true;
        try {
            Ja4Db.Match m = Ja4Db.match("t13d1516h2_8daaf6152771_02713d6af862");
            String structural = Ja4Db.structural("t13d1516h2");
            boolean c1 = m != null && m.summary().contains("TLS1.3");
            boolean c2 = structural.contains("h2") && structural.contains("有SNI");
            boolean c3 = Ja4Db.entryCount() > 0;      // rules/ja4-known.txt 已加载
            System.out.printf("  结构解读: %s | 库条目=%d -> %s%n", structural, Ja4Db.entryCount(),
                    (c1 && c2 && c3) ? "ok" : "FAIL(缺 rules/ja4-known.txt?)");
            fpOk = c1 && c2 && c3;
        } catch (Exception e) {
            System.out.println("  [FAIL] 指纹库异常: " + e);
            fpOk = false;
        }

        // ---- 环境基线自测：首次出现判定 + 域名后缀归并
        // 用临时基线文件，避免读到 data/baseline.tsv 里已有的历史
        String prevBaseline = System.getProperty("netdpi.baseline.file");
        java.nio.file.Path tmpBaseline = java.nio.file.Files.createTempFile("netdpi-selftest-", ".tsv");
        java.nio.file.Files.deleteIfExists(tmpBaseline);
        System.setProperty("netdpi.baseline.file", tmpBaseline.toString());
        Baseline bl = new Baseline();
        bl.setWarmupMs(0);
        bl.setWarmupPackets(0);
        boolean b1 = false, b2 = false, b3 = false, b4 = false;
        try {
            PacketRecord p1 = null;
            PacketRecord p2 = null;
            for (PacketRecord p : packets) {
                if (p.dport <= 0 || p.dport >= 32768) continue;   // 只看服务端方向
                if (p1 == null) {
                    p1 = p;
                } else if (!p.dst.equals(p1.dst)) {
                    p2 = p;
                    break;
                }
            }
            if (p1 != null) {
                Baseline.Result r1 = bl.observe(p1);
                Baseline.Result r2 = bl.observe(p1);
                b1 = r1.newDestination() && !r2.newDestination();
            }
            if (p2 != null) {
                b2 = bl.observe(p2).newDestination();
            }
            b3 = "example.com".equals(Baseline.suffix("www.a.example.com"));
            b4 = "".equals(Baseline.suffix("10.0.0.1"));
            System.out.printf("  基线: 目的地=%s 二次去重=%s 新目的地2=%s 后缀归并=%s -> %s%n",
                    bl.snapshot().get("destinations"), b1, b2, b3,
                    (b1 && b2 && b3 && b4) ? "ok" : "FAIL");
        } catch (Exception e) {
            System.out.println("  [FAIL] 基线异常: " + e);
        } finally {
            if (prevBaseline == null) System.clearProperty("netdpi.baseline.file");
            else System.setProperty("netdpi.baseline.file", prevBaseline);
            java.nio.file.Files.deleteIfExists(tmpBaseline);
        }
        fpOk = fpOk && b1 && b2 && b3 && b4;
        System.out.println();

        // ---- 攻击侧：状态机 + 进程启停（用测试桩 tools/stub-tool.bat，不产生流量）
        System.out.println("== 攻击侧模块自测 ==");
        boolean offOk = true;
        try {
            System.setProperty("netdpi.offense", "true");
            java.io.File stub = new java.io.File("tools/stub-tool.bat");
            System.setProperty("netdpi.tool.packet-replay", stub.getAbsolutePath());
            java.util.List<com.netdpi.offense.OffenseModule> mods =
                    com.netdpi.offense.OffenseRegistry.modules();
            boolean m1 = mods.size() == 4;
            com.netdpi.offense.OffenseModule replay = com.netdpi.offense.OffenseRegistry.find("packet-replay");
            boolean m2 = replay != null && !"disabled".equals(replay.status());
            java.util.Map<String, String> offArgs = new java.util.HashMap<>();
            offArgs.put("iface", "13");
            offArgs.put("file", "samples/demo.pcap");
            java.util.Map<String, Object> started = replay.start(offArgs);
            boolean m3 = Boolean.TRUE.equals(started.get("ok")) && replay.running();
            java.util.Map<String, Object> stopped = replay.stop();
            boolean m4 = Boolean.TRUE.equals(stopped.get("ok")) && !replay.running();
            System.out.printf("  模块=%d 状态=%s 启动=%s 停止=%s -> %s%n",
                    mods.size(), replay.status(), started.get("message"), stopped.get("message"),
                    (m1 && m2 && m3 && m4) ? "ok" : "FAIL");
            System.out.println("  审计文件: data/offense-audit.log（每次 start/stop 一行）");
            offOk = m1 && m2 && m3 && m4;
        } catch (Exception e) {
            System.out.println("  [FAIL] 攻击侧异常: " + e);
            offOk = false;
        } finally {
            System.clearProperty("netdpi.offense");
            System.clearProperty("netdpi.tool.packet-replay");
        }
        System.out.println();

        System.out.println("样例 DPI 摘要:");
        sample.forEach(System.out::println);
        System.out.println();

        boolean ok = httpHost > 0 && sni > 0 && ja4 > 0 && dns > 0 && cred > 0
                && tunnel > 0
                && labels.contains("ECH") && labels.contains("TLS_IN_TLS")
                && labels.contains("FRAG_HELLO") && labels.contains("HIGH_ENTROPY")
                && rules.contains("PORT_SCAN") && rules.contains("DNS_TUNNEL")
                && rules.contains("CLEARTEXT_CRED") && rules.contains("ENCAPSULATED_TLS")
                && rules.contains("KEYWORD_HIT") && queryOk && anaOk && fpOk && offOk;
        System.out.println(ok ? "[PASS] 包检测 / 深度包检测 / 加密流量识别 / 模糊查询 / 告警 / 预分析 全部命中"
                : "[FAIL] 有检查项未命中，见上表");
        if (!ok) System.exit(1);
    }
}
