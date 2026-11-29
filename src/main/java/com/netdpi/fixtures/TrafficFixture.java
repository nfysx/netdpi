package com.netdpi.fixtures;

import com.netdpi.pcap.PcapReader;
import com.netdpi.capture.PcapFixtures;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 测试用流量生成器：不依赖任何网卡权限，按脚本循环生成真实二进制报文；仅供测试与 --sample 使用，不参与运行时采集。
 * （DNS / HTTP / TLS 握手 / FTP 明文口令 / DNS 隧道 / 端口扫描），
 * 让"包检测 + DPI + 告警"在没有 Npcap 与 root 的机器上也能完整演示。
 *
 * 序号严格单调递增，保证 TCP 重组器在循环播放时仍然连续工作。
 */
public final class TrafficFixture {

    private static final String CLIENT = "10.0.0.66";
    private static final String WEB = "93.184.216.34";
    private static final String DNS_SRV = "8.8.8.8";
    private static final String SCANNER = "10.0.0.99";
    private static final String SCAN_TARGET = "10.0.0.1";
    private static final String FTP_SRV = "10.0.0.20";

    private static final int[] SCAN_PORTS = {21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389};

    private static final int STEPS = 35;

    private int step;
    private int cycle;
    private int scanIdx;
    private long clientSeq = 1_000_000;
    private long serverSeq = 5_000_000;
    private long tlsSeqC = 2_000_000;
    private long tlsSeqS = 6_000_000;
    private long ftpSeq = 8_000_000;
    private long echSeq = 11_000_000;
    private long fragSeq = 12_000_000;
    private long tunnelSeq = 13_000_000;
    private long ssSeq = 14_000_000;
    private long dohSeq = 15_000_000;
    private long kwSeq = 16_000_000;
    private int dnsId = 0x4200;
    boolean delay = true;

    public TrafficFixture() {
    }

    /** @param delay false = 不模拟发包间隔，用于自检与生成 pcap。 */
    public TrafficFixture(boolean delay) {
        this.delay = delay;
    }

    public PcapReader.RawFrame next() throws IOException {
        if (delay) {
            try {
                Thread.sleep(30 + (long) (Math.random() * 45));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        int s = step % STEPS;
        byte[] f;
        switch (s) {
            case 0 -> {
                dnsId = (dnsId + 1) & 0xffff;
                f = PcapFixtures.udpFrame(CLIENT, DNS_SRV, 53512, 53,
                        PcapFixtures.dnsQuery(dnsId, "www.demo-lab.test", 1));
            }
            case 1 -> f = PcapFixtures.udpFrame(DNS_SRV, CLIENT, 53, 53512,
                    PcapFixtures.dnsResponse(dnsId, "www.demo-lab.test", 1, "93.184.216.34"));
            case 2 -> {
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49501, 80, clientSeq, 0, PcapFixtures.SYN, new byte[0]);
                clientSeq++;
            }
            case 3 -> {
                f = PcapFixtures.tcpFrame(WEB, CLIENT, 80, 49501, serverSeq, clientSeq,
                        PcapFixtures.SYN | PcapFixtures.ACK, new byte[0]);
                serverSeq++;
            }
            case 4 -> f = PcapFixtures.tcpFrame(CLIENT, WEB, 49501, 80, clientSeq, serverSeq,
                    PcapFixtures.ACK, new byte[0]);
            case 5 -> {
                byte[] p = PcapFixtures.httpGet("www.demo-lab.test", "/index.html",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0 Safari/537.36");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49501, 80, clientSeq, serverSeq,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                clientSeq += p.length;
            }
            case 6 -> {
                byte[] p = PcapFixtures.httpResponse(200, "OK", "text/html; charset=utf-8",
                        "<html><body><h1>NetDPI demo</h1></body></html>");
                f = PcapFixtures.tcpFrame(WEB, CLIENT, 80, 49501, serverSeq, clientSeq,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                serverSeq += p.length;
            }
            case 7 -> {
                byte[] p = PcapFixtures.httpGet("intranet.demo-lab.test",
                        "/admin/login?user=admin&password=123456", "curl/8.4.0");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49501, 80, clientSeq, serverSeq,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                clientSeq += p.length;
            }
            case 8 -> {
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49502, 443, tlsSeqC, 0, PcapFixtures.SYN, new byte[0]);
                tlsSeqC++;
            }
            case 9 -> {
                f = PcapFixtures.tcpFrame(WEB, CLIENT, 443, 49502, tlsSeqS, tlsSeqC,
                        PcapFixtures.SYN | PcapFixtures.ACK, new byte[0]);
                tlsSeqS++;
            }
            case 10 -> {
                byte[] p = PcapFixtures.tlsClientHello("secure.demo-lab.test", "h2", "http/1.1");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49502, 443, tlsSeqC, tlsSeqS,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                tlsSeqC += p.length;
            }
            case 11 -> {
                byte[] p = PcapFixtures.tlsServerHello(0x1301);
                f = PcapFixtures.tcpFrame(WEB, CLIENT, 443, 49502, tlsSeqS, tlsSeqC,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                tlsSeqS += p.length;
            }
            case 12 -> {
                byte[] p = PcapFixtures.tlsApplicationData(180);
                f = PcapFixtures.tcpFrame(WEB, CLIENT, 443, 49502, tlsSeqS, tlsSeqC,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                tlsSeqS += p.length;
            }
            case 13 -> {
                byte[] p = "USER admin\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                f = PcapFixtures.tcpFrame(CLIENT, FTP_SRV, 49600, 21, ftpSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                ftpSeq += p.length;
            }
            case 14 -> {
                byte[] p = "PASS admin123\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                f = PcapFixtures.tcpFrame(CLIENT, FTP_SRV, 49600, 21, ftpSeq, 32,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                ftpSeq += p.length;
            }
            case 15 -> f = PcapFixtures.udpFrame(CLIENT, DNS_SRV, 53513, 53,
                    PcapFixtures.dnsQuery(0x4321,
                            "aGVsbG8td29ybGQtdGhpcy1pcy1hLXR1bm5lbA.tunnel.demo-lab.test", 1));
            case 16 -> f = PcapFixtures.udpFrame(DNS_SRV, CLIENT, 53, 53513,
                    PcapFixtures.dnsResponse(0x4321,
                            "aGVsbG8td29ybGQtdGhpcy1pcy1hLXR1bm5lbA.tunnel.demo-lab.test", 1, "127.0.0.1"));
            case 24 -> {
                byte[] p = PcapFixtures.tlsClientHelloEch("ech.demo-lab.test", "h2");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49503, 443, echSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                echSeq += p.length;
            }
            case 25 -> {
                byte[][] split = PcapFixtures.tlsClientHelloFragmented("frag.demo-lab.test");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49504, 443, fragSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, split[0]);
                fragSeq += split[0].length;
            }
            case 26 -> {
                byte[][] split = PcapFixtures.tlsClientHelloFragmented("frag.demo-lab.test");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49504, 443, fragSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, split[1]);
                fragSeq += split[1].length;
            }
            case 27 -> {
                byte[] p = PcapFixtures.tlsInTlsPayload("inner.demo-lab.test", 2);
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49610, 8443, tunnelSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                tunnelSeq += p.length;
            }
            case 28, 29, 30, 31, 32 -> {
                byte[] p = PcapFixtures.randomPayload(420, 7919L + cycle * 31L + s);
                f = PcapFixtures.tcpFrame(CLIENT, "10.0.0.88", 49611, 8388, ssSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                ssSeq += p.length;
            }
            case 33 -> {
                byte[] p = PcapFixtures.tlsClientHello("dns.google", "h2");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49505, 443, dohSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                dohSeq += p.length;
            }
            case 34 -> {
                byte[] p = PcapFixtures.httpGet("torproject.org", "/download", "Mozilla/5.0");
                f = PcapFixtures.tcpFrame(CLIENT, WEB, 49612, 80, kwSeq, 1,
                        PcapFixtures.PSH | PcapFixtures.ACK, p);
                kwSeq += p.length;
            }
            default -> {
                int port = SCAN_PORTS[scanIdx % SCAN_PORTS.length];
                scanIdx++;
                f = PcapFixtures.tcpFrame(SCANNER, SCAN_TARGET, 40000 + (scanIdx % 1000), port,
                        9_000_000 + cycle * 1000L + scanIdx, 0, PcapFixtures.SYN, new byte[0]);
            }
        }
        step++;
        if (step % STEPS == 0) cycle++;
        // 用真实墙钟时间，保证速率曲线与"最近 60 秒"统计对齐
        return new PcapReader.RawFrame(System.currentTimeMillis() * 1_000_000L, f.length, f.length, 1, f);
    }

    /** 生成 samples/demo.pcap：默认 4 轮脚本，可用 Wireshark 打开对照。 */
    public static void writeSample(Path path, int cycles) throws IOException {
        TrafficFixture ds = new TrafficFixture();
        ds.delay = false;
        List<byte[]> frames = new ArrayList<>();
        for (int i = 0; i < STEPS * cycles; i++) {
            PcapReader.RawFrame f = ds.next();
            if (f == null) break;
            frames.add(f.data());
        }
        PcapFixtures.writePcap(path, frames, System.currentTimeMillis() * 1000);
    }
}
