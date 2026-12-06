package com.netdpi.offense;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * DNS 隧道模拟（纯 Java）：向指定解析器发长随机子域的 A 查询，用来验证 DNS_TUNNEL 检测。
 * 只发查询、不建隧道：载荷是随机 base32，用来复现“超长标签 + 高熵子域”的形态。
 */
final class DnsTunnelModule extends JavaModule {

    @Override
    public String id() {
        return "dns-tunnel";
    }

    @Override
    public String name() {
        return "DNS 隧道模拟（验证 DNS_TUNNEL）";
    }

    @Override
    public String risk() {
        return "medium";
    }

    @Override
    public String requires() {
        return "无（纯 Java）；默认向 127.0.0.1:53 发查询";
    }

    @Override
    public List<String> describe(Map<String, String> args) {
        String server = args.getOrDefault("server", "127.0.0.1");
        String domain = args.getOrDefault("domain", "tunnel.example.test");
        String count = args.getOrDefault("count", "60");
        List<String> out = new ArrayList<>();
        out.add("向 " + server + ":53 发送 " + count + " 条 A 查询");
        out.add("每条子域为 48 字符 base32 随机串 + ." + domain + "（复现隧道形态）");
        return out;
    }

    @Override
    protected void run(Map<String, String> args) throws Exception {
        remember(args);
        String server = args.getOrDefault("server", "127.0.0.1");
        String domain = args.getOrDefault("domain", "tunnel.example.test");
        int count = Math.max(1, Math.min(2000, Integer.parseInt(args.getOrDefault("count", "60"))));
        int intervalMs = Math.max(0, Integer.parseInt(args.getOrDefault("intervalMs", "20")));
        InetAddress addr = InetAddress.getByName(server);
        Random rnd = new Random();
        progress(0, count);
        int sent = 0;
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(500);
            for (int i = 0; i < count && !stopping(); i++) {
                String label = base32(rnd, 48);
                String qname = label + "." + domain;
                byte[] query = buildQuery(qname, (rnd.nextInt(65535)));
                try {
                    sock.send(new DatagramPacket(query, query.length, addr, 53));
                    sent++;
                    if (i % 10 == 0) log("query " + qname);
                } catch (Exception e) {
                    log("send fail：" + e.getMessage());
                }
                progress(i + 1, count);
                if (intervalMs > 0) Thread.sleep(intervalMs);
            }
        }
        log("完成：发送 " + sent + "/" + count + " 条查询（目标 " + server + ":53）");
    }

    private static String base32(Random rnd, int len) {
        String alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
        return sb.toString();
    }

    /** 手写 DNS 查询报文（不依赖任何库）。 */
    private static byte[] buildQuery(String qname, int id) {
        byte[] name = qname.getBytes(StandardCharsets.ISO_8859_1);
        byte[] buf = new byte[12 + name.length + 6];
        buf[0] = (byte) (id >> 8);
        buf[1] = (byte) id;
        buf[2] = 0x01;                 // RD=1
        buf[4] = 0x00;                 // QDCOUNT=1
        buf[5] = 0x01;
        int p = 12;
        int start = 0;
        for (int i = 0; i <= name.length; i++) {
            if (i == name.length || name[i] == '.') {
                int len = i - start;
                if (len > 0) {
                    buf[p++] = (byte) len;
                    System.arraycopy(name, start, buf, p, len);
                    p += len;
                }
                start = i + 1;
            }
        }
        buf[p++] = 0;                  // 根结束符
        buf[p++] = 0x00;               // QTYPE=A
        buf[p++] = 0x01;
        buf[p++] = 0x00;               // QCLASS=IN
        buf[p++] = 0x01;
        return java.util.Arrays.copyOf(buf, p);
    }
}
