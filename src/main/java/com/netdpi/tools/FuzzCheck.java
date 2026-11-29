package com.netdpi.tools;

import com.netdpi.fixtures.TrafficFixture;
import com.netdpi.decode.Decoder;
import com.netdpi.decode.PacketRecord;
import com.netdpi.dpi.Inspector;
import com.netdpi.pcap.PcapReader;
import com.netdpi.query.Fuzzy;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

/**
 * 健壮性检查：
 *  1) 纯随机帧 + 真实帧变异（位翻转/截断）灌进 解析 → DPI，要求不抛异常；
 *  2) 随机字节伪装成 pcap / pcapng，要求只抛 IOException，不挂死、不 OOM；
 *  3) 随机表达式灌进模糊查询解析器/执行器，要求不抛异常。
 *
 * 运行： java -cp out com.netdpi.tools.FuzzCheck
 */
public final class FuzzCheck {

    public static void main(String[] args) throws Exception {
        com.netdpi.util.Console.init();
        Random rnd = new Random(20261129L);
        Inspector inspector = new Inspector();
        int ok = 0, fail = 0;
        String firstFailure = "";

        // ---------- 1. 纯随机帧（各种链路类型）
        int[] linkTypes = {Decoder.LINK_ETHERNET, Decoder.LINK_RAW, Decoder.LINK_SLL, Decoder.LINK_SLL2, Decoder.LINK_NULL, 999};
        for (int i = 0; i < 60000; i++) {
            int len = rnd.nextInt(1600);
            byte[] b = new byte[len];
            rnd.nextBytes(b);
            if (len > 14 && rnd.nextBoolean()) {          // 一半样本伪装成 IPv4/IPv6 以太网帧
                b[12] = 0x08;
                b[13] = (byte) (rnd.nextBoolean() ? 0x00 : 0xdd);
                b[14] = (byte) (rnd.nextBoolean() ? 0x45 : 0x60);
            }
            int lt = linkTypes[rnd.nextInt(linkTypes.length)];
            PacketRecord r = Decoder.decode(i, System.currentTimeMillis() * 1_000_000L, len, len, lt, b);
            try {
                inspector.inspect(r);
                ok++;
            } catch (Throwable t) {
                fail++;
                if (firstFailure.isEmpty()) firstFailure = "random#" + i + " " + t;
            }
        }

        // ---------- 2. 真实帧变异（位翻转 + 随机截断）
        List<byte[]> seeds = new ArrayList<>();
        TrafficFixture ds = new TrafficFixture(false);
        for (int i = 0; i < 35; i++) {
            PcapReader.RawFrame f = ds.next();
            if (f != null) seeds.add(f.data());
        }
        for (int i = 0; i < 60000; i++) {
            byte[] base = seeds.get(rnd.nextInt(seeds.size())).clone();
            int muts = 1 + rnd.nextInt(8);
            for (int k = 0; k < muts; k++) {
                base[rnd.nextInt(base.length)] ^= (byte) (1 << rnd.nextInt(8));
            }
            int cut = rnd.nextInt(3) == 0 ? rnd.nextInt(base.length + 1) : base.length;
            byte[] b = Arrays.copyOf(base, cut);
            PacketRecord r = Decoder.decode(i, System.currentTimeMillis() * 1_000_000L, cut, base.length,
                    Decoder.LINK_ETHERNET, b);
            try {
                inspector.inspect(r);
                ok++;
            } catch (Throwable t) {
                fail++;
                if (firstFailure.isEmpty()) firstFailure = "mutated#" + i + " " + t;
            }
        }

        // ---------- 3. 随机字节伪装成 pcap / pcapng
        int pcapFail = 0;
        for (int i = 0; i < 3000; i++) {
            byte[] b = new byte[24 + rnd.nextInt(400)];
            rnd.nextBytes(b);
            if (i % 2 == 0) {                              // 一半带正确的 pcap magic
                b[0] = (byte) 0xd4;
                b[1] = (byte) 0xc3;
                b[2] = (byte) 0xb2;
                b[3] = (byte) 0xa1;
            } else {                                       // 另一半带 pcapng magic
                b[0] = 0x0a;
                b[1] = 0x0d;
                b[2] = 0x0d;
                b[3] = 0x0a;
            }
            try (PcapReader pr = new PcapReader(new ByteArrayInputStream(b))) {
                int guard = 0;
                while (pr.next() != null && guard++ < 5000) {
                    // 只为触发解析路径
                }
            } catch (java.io.IOException expected) {
                // 正常：格式非法
            } catch (Throwable t) {
                pcapFail++;
                if (firstFailure.isEmpty()) firstFailure = "pcap#" + i + " " + t;
            }
        }
        // 截断的真实文件：允许 IOException，但不允许其它异常
        try {
            byte[] real = new byte[0];
            java.nio.file.Path p = java.nio.file.Path.of("samples", "demo.pcap");
            if (java.nio.file.Files.isRegularFile(p)) real = java.nio.file.Files.readAllBytes(p);
            if (real.length > 100) {
                try (PcapReader pr = new PcapReader(new ByteArrayInputStream(Arrays.copyOf(real, real.length / 2)))) {
                    int guard = 0;
                    while (pr.next() != null && guard++ < 5000) {
                        // 截断文件应当"读完就结束"或抛 IOException，不能死循环
                    }
                }
            }
        } catch (java.io.IOException expected) {
        } catch (Throwable t) {
            pcapFail++;
            firstFailure = firstFailure.isEmpty() ? "truncated pcap " + t : firstFailure;
        }

        // ---------- 4. 模糊查询：随机表达式
        int qFail = 0;
        String alphabet = "abc123:/.*?[]()\\-|~ \"'=<>_";
        List<PacketRecord> sample = new ArrayList<>();
        for (int i = 0; i < 80; i++) {
            PcapReader.RawFrame f = ds.next();
            if (f == null) break;
            PacketRecord r = Decoder.decode(i, f.tsNanos(), f.capLen(), f.origLen(), f.linkType(), f.data());
            inspector.inspect(r);
            sample.add(r);
        }
        for (int i = 0; i < 5000; i++) {
            int len = rnd.nextInt(40);
            StringBuilder sb = new StringBuilder();
            for (int k = 0; k < len; k++) sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
            try {
                Fuzzy.Query q = Fuzzy.parse(sb.toString());
                Fuzzy.run(q, sample, 20);
            } catch (Throwable t) {
                qFail++;
                if (firstFailure.isEmpty()) firstFailure = "query \"" + sb + "\" " + t;
            }
        }

        System.out.println("随机帧 / 变异帧解析 : " + ok + " 次成功，异常 " + fail + " 次");
        System.out.println("pcap 畸形输入       : " + (pcapFail == 0 ? "全部按预期报错" : pcapFail + " 次意外异常"));
        System.out.println("模糊查询随机表达式  : 5000 条，异常 " + qFail + " 次");
        if (!firstFailure.isEmpty()) System.out.println("首个异常: " + firstFailure);
        boolean pass = fail == 0 && pcapFail == 0 && qFail == 0;
        System.out.println(pass ? "[PASS] 健壮性检查通过：没有崩溃、死循环或未捕获异常"
                : "[FAIL] 存在未处理的异常路径，见上");
        if (!pass) System.exit(1);
    }
}
