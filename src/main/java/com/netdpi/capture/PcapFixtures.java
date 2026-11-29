package com.netdpi.capture;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * 报文构造工具：手写 Ethernet / IPv4 / TCP / UDP / DNS / HTTP / TLS 的二进制结构。
 * 作用有两个：
 *  1) "演示模式"在没有抓包权限时也能产生真实可解析的流量；
 *  2) 生成 samples/demo.pcap，供离线复现与实验报告截图。
 */
public final class PcapFixtures {

    public static final String CLIENT_MAC = "02:00:00:00:00:01";
    public static final String GATEWAY_MAC = "02:00:00:00:00:02";

    private PcapFixtures() {
    }

    // ------------------------------------------------------------- 基础封装

    public static byte[] mac(String s) {
        String[] p = s.split(":");
        byte[] b = new byte[6];
        for (int i = 0; i < 6; i++) b[i] = (byte) Integer.parseInt(p[i], 16);
        return b;
    }

    public static byte[] ip(String s) {
        String[] p = s.split("\\.");
        byte[] b = new byte[4];
        for (int i = 0; i < 4; i++) b[i] = (byte) Integer.parseInt(p[i]);
        return b;
    }

    public static byte[] ethernet(byte[] dstMac, byte[] srcMac, int etherType, byte[] payload) {
        byte[] f = new byte[14 + payload.length];
        System.arraycopy(dstMac, 0, f, 0, 6);
        System.arraycopy(srcMac, 0, f, 6, 6);
        f[12] = (byte) (etherType >> 8);
        f[13] = (byte) etherType;
        System.arraycopy(payload, 0, f, 14, payload.length);
        return f;
    }

    public static byte[] ipv4(String src, String dst, int proto, byte[] l4, int ttl, int id) {
        byte[] h = new byte[20 + l4.length];
        h[0] = 0x45;
        h[1] = 0;
        int total = 20 + l4.length;
        h[2] = (byte) (total >> 8);
        h[3] = (byte) total;
        h[4] = (byte) (id >> 8);
        h[5] = (byte) id;
        h[6] = 0x40;              // DF
        h[7] = 0;
        h[8] = (byte) ttl;
        h[9] = (byte) proto;
        // 校验和置 0，本项目不做校验（真实抓包由内核填好）
        byte[] s = ip(src);
        byte[] d = ip(dst);
        System.arraycopy(s, 0, h, 12, 4);
        System.arraycopy(d, 0, h, 16, 4);
        System.arraycopy(l4, 0, h, 20, l4.length);
        return h;
    }

    public static byte[] udp(int sport, int dport, byte[] payload) {
        byte[] u = new byte[8 + payload.length];
        put16(u, 0, sport);
        put16(u, 2, dport);
        put16(u, 4, 8 + payload.length);
        put16(u, 6, 0);
        System.arraycopy(payload, 0, u, 8, payload.length);
        return u;
    }

    public static final int FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;

    public static byte[] tcp(int sport, int dport, long seq, long ack, int flags, byte[] payload) {
        byte[] t = new byte[20 + payload.length];
        put16(t, 0, sport);
        put16(t, 2, dport);
        put32(t, 4, seq);
        put32(t, 8, ack);
        t[12] = 0x50;
        t[13] = (byte) flags;
        put16(t, 14, 64240);
        put16(t, 16, 0);
        put16(t, 18, 0);
        System.arraycopy(payload, 0, t, 20, payload.length);
        return t;
    }

    public static void put16(byte[] b, int off, int v) {
        b[off] = (byte) (v >> 8);
        b[off + 1] = (byte) v;
    }

    public static void put32(byte[] b, int off, long v) {
        b[off] = (byte) (v >> 24);
        b[off + 1] = (byte) (v >> 16);
        b[off + 2] = (byte) (v >> 8);
        b[off + 3] = (byte) v;
    }

    public static byte[] frame(String srcIp, String dstIp, int proto, byte[] l4, int ttl, int id) {
        return ethernet(mac(GATEWAY_MAC), mac(CLIENT_MAC), 0x0800, ipv4(srcIp, dstIp, proto, l4, ttl, id));
    }

    public static byte[] tcpFrame(String srcIp, String dstIp, int sport, int dport, long seq, long ack,
                                  int flags, byte[] payload) {
        return frame(srcIp, dstIp, 6, tcp(sport, dport, seq, ack, flags, payload), 64, (int) (seq & 0xffff));
    }

    public static byte[] udpFrame(String srcIp, String dstIp, int sport, int dport, byte[] payload) {
        return frame(srcIp, dstIp, 17, udp(sport, dport, payload), 64, 0x1234);
    }

    // ------------------------------------------------------------- 应用层

    public static byte[] dnsQuery(int id, String name, int qtype) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(id >> 8);
        o.write(id & 0xff);
        o.write(0x01);
        o.write(0x00);                    // 标准查询，递归期望
        o.write(0);
        o.write(1);                       // QDCOUNT=1
        for (int i = 0; i < 6; i++) o.write(0);
        for (String part : name.split("\\.")) {
            o.write(part.length());
            for (int i = 0; i < part.length(); i++) o.write(part.charAt(i));
        }
        o.write(0);
        o.write(0);
        o.write(qtype);
        o.write(0);
        o.write(1);
        return o.toByteArray();
    }

    public static byte[] dnsResponse(int id, String name, int qtype, String answerIp) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(id >> 8);
        o.write(id & 0xff);
        o.write(0x81);
        o.write(0x80);                    // 响应 + RD + RA
        o.write(0);
        o.write(1);
        o.write(0);
        o.write(1);                       // ANCOUNT=1
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        for (String part : name.split("\\.")) {
            o.write(part.length());
            for (int i = 0; i < part.length(); i++) o.write(part.charAt(i));
        }
        o.write(0);
        o.write(0);
        o.write(qtype);
        o.write(0);
        o.write(1);
        // answer: 指针 + type + class + ttl + rdlen + rdata
        o.write(0xc0);
        o.write(0x0c);
        o.write(0);
        o.write(qtype);
        o.write(0);
        o.write(1);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(60);
        o.write(0);
        o.write(4);
        for (byte b : ip(answerIp)) o.write(b);
        return o.toByteArray();
    }

    public static byte[] httpGet(String host, String path, String ua) {
        return ("GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "User-Agent: " + ua + "\r\n"
                + "Accept: */*\r\n"
                + "Accept-Encoding: gzip, deflate\r\n"
                + "Connection: keep-alive\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    public static byte[] httpResponse(int status, String reason, String contentType, String body) {
        byte[] b = body.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        String head = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Content-Type: " + contentType + "\r\n"
                + "Content-Length: " + b.length + "\r\n"
                + "Server: nginx/1.24.0\r\n"
                + "Connection: keep-alive\r\n\r\n";
        byte[] h = head.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        byte[] all = new byte[h.length + b.length];
        System.arraycopy(h, 0, all, 0, h.length);
        System.arraycopy(b, 0, all, h.length, b.length);
        return all;
    }

    /** 构造一个真实可解析的 TLS 1.2/1.3 ClientHello（含 SNI、ALPN、supported_versions）。 */
    public static byte[] tlsClientHello(String sni, String... alpn) {
        return clientHello(sni, 0, null, alpn);
    }

    /** 带 ECH/ESNI 扩展（0xfe0d）的 ClientHello：用于演示"SNI 被加密"的流量。 */
    public static byte[] tlsClientHelloEch(String sni, String... alpn) {
        byte[] ech = new byte[20];
        for (int i = 0; i < ech.length; i++) ech[i] = (byte) (0x40 + i * 7);
        return clientHello(sni, 0xfe0d, ech, alpn);
    }

    /**
     * 把 ClientHello 拆成两条 TLS 记录（跨记录分片），返回 {记录1, 记录2}。
     * 正常浏览器极少这样做，规避型代理常用。
     */
    public static byte[][] tlsClientHelloFragmented(String sni) {
        byte[] rec = clientHello(sni, 0, null, "h2");
        int hsLen = rec.length - 5;
        int cut = Math.min(40, hsLen / 2);
        byte[] r1 = new byte[5 + cut];
        r1[0] = 0x16;
        r1[1] = 0x03;
        r1[2] = 0x01;
        r1[3] = (byte) (cut >> 8);
        r1[4] = (byte) cut;
        System.arraycopy(rec, 5, r1, 5, cut);
        byte[] r2 = new byte[5 + (hsLen - cut)];
        r2[0] = 0x16;
        r2[1] = 0x03;
        r2[2] = 0x01;
        r2[3] = (byte) ((hsLen - cut) >> 8);
        r2[4] = (byte) (hsLen - cut);
        System.arraycopy(rec, 5 + cut, r2, 5, hsLen - cut);
        return new byte[][]{r1, r2};
    }

    /** 在一条"看起来是别的协议"的连接里，偏移 prefixLen 处藏一个 ClientHello（封装式 TLS）。 */
    public static byte[] tlsInTlsPayload(String sni, int prefixLen) {
        byte[] rec = clientHello(sni, 0, null, "h2");
        byte[] out = new byte[prefixLen + rec.length];
        for (int i = 0; i < prefixLen; i++) out[i] = (byte) (0x30 + (i % 10));
        System.arraycopy(rec, 0, out, prefixLen, rec.length);
        return out;
    }

    /** 确定性伪随机载荷（熵约 7.9 bit/B），模拟 Shadowsocks/VMess 之类的加密隧道。 */
    public static byte[] randomPayload(int len, long seed) {
        byte[] out = new byte[len];
        long x = seed * 6364136223846793005L + 1442695040888963407L;
        for (int i = 0; i < len; i++) {
            x ^= x << 13;
            x ^= x >>> 7;
            x ^= x << 17;
            out[i] = (byte) (x & 0xff);
        }
        return out;
    }

    private static byte[] clientHello(String sni, int extraExtType, byte[] extraExtData, String... alpn) {
        ByteArrayOutputStream exts = new ByteArrayOutputStream();

        // server_name (0x0000) —— ServerNameList: 2 字节列表长度 + [类型1 + 长度2 + 名字]
        ByteArrayOutputStream sn = new ByteArrayOutputStream();
        byte[] nameBytes = sni.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        sn.write((nameBytes.length + 3) >> 8);
        sn.write((nameBytes.length + 3) & 0xff);
        sn.write(0);                       // host_name
        sn.write(nameBytes.length >> 8);
        sn.write(nameBytes.length & 0xff);
        sn.writeBytes(nameBytes);
        writeExt(exts, 0x0000, sn.toByteArray());

        // supported_groups (0x000a)
        writeExt(exts, 0x000a, new byte[]{0, 6, 0, 0x1d, 0, 0x17, 0, 0x18});

        // ec_point_formats (0x000b)
        writeExt(exts, 0x000b, new byte[]{1, 0});

        // ALPN (0x0010)
        ByteArrayOutputStream ap = new ByteArrayOutputStream();
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        for (String p : alpn) {
            list.write(p.length());
            list.writeBytes(p.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        }
        ap.write(list.size() >> 8);
        ap.write(list.size() & 0xff);
        ap.writeBytes(list.toByteArray());
        writeExt(exts, 0x0010, ap.toByteArray());

        // supported_versions (0x002b): TLS1.3, TLS1.2
        writeExt(exts, 0x002b, new byte[]{4, 0x03, 0x04, 0x03, 0x03});

        // signature_algorithms (0x000d)
        writeExt(exts, 0x000d, new byte[]{0, 8, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03});

        if (extraExtType > 0 && extraExtData != null) {
            writeExt(exts, extraExtType, extraExtData);
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03);
        body.write(0x03);                              // client_version = TLS1.2
        for (int i = 0; i < 32; i++) body.write((i * 37 + 11) & 0xff);   // random
        body.write(32);                                // session id len
        for (int i = 0; i < 32; i++) body.write((i * 13 + 7) & 0xff);
        int[] ciphers = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0x009c};
        body.write(0);
        body.write(ciphers.length * 2);
        for (int c : ciphers) {
            body.write(c >> 8);
            body.write(c & 0xff);
        }
        body.write(1);
        body.write(0);                                 // compression: null
        byte[] ext = exts.toByteArray();
        body.write(ext.length >> 8);
        body.write(ext.length & 0xff);
        body.writeBytes(ext);

        byte[] hb = body.toByteArray();
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x01);
        hs.write((hb.length >> 16) & 0xff);
        hs.write((hb.length >> 8) & 0xff);
        hs.write(hb.length & 0xff);
        hs.writeBytes(hb);
        byte[] hsb = hs.toByteArray();

        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(0x16);
        rec.write(0x03);
        rec.write(0x01);
        rec.write((hsb.length >> 8) & 0xff);
        rec.write(hsb.length & 0xff);
        rec.writeBytes(hsb);
        return rec.toByteArray();
    }

    public static byte[] tlsServerHello(int cipher) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03);
        body.write(0x03);
        for (int i = 0; i < 32; i++) body.write((i * 29 + 3) & 0xff);
        body.write(32);
        for (int i = 0; i < 32; i++) body.write((i * 7 + 1) & 0xff);
        body.write(cipher >> 8);
        body.write(cipher & 0xff);
        body.write(0);
        byte[] ext = new byte[]{0, 5, 0x00, 0x2b, 0, 2, 0x03, 0x04};
        body.write(ext.length >> 8);
        body.write(ext.length & 0xff);
        body.writeBytes(ext);
        byte[] hb = body.toByteArray();
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x02);
        hs.write(0);
        hs.write(hb.length >> 8);
        hs.write(hb.length & 0xff);
        hs.writeBytes(hb);
        byte[] hsb = hs.toByteArray();
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(0x16);
        rec.write(0x03);
        rec.write(0x03);
        rec.write(hsb.length >> 8);
        rec.write(hsb.length & 0xff);
        rec.writeBytes(hsb);
        return rec.toByteArray();
    }

    public static byte[] tlsApplicationData(int len) {
        byte[] out = new byte[5 + len];
        out[0] = 0x17;
        out[1] = 0x03;
        out[2] = 0x03;
        out[3] = (byte) (len >> 8);
        out[4] = (byte) len;
        for (int i = 0; i < len; i++) out[5 + i] = (byte) ((i * 101 + 17) & 0xff);
        return out;
    }

    private static void writeExt(ByteArrayOutputStream o, int type, byte[] data) {
        o.write(type >> 8);
        o.write(type & 0xff);
        o.write(data.length >> 8);
        o.write(data.length & 0xff);
        o.writeBytes(data);
    }

    // ------------------------------------------------------------- pcap 落盘

    /** 把一组帧写成一个标准 pcap 文件，可再用 Wireshark 打开对照。 */
    public static void writePcap(Path path, List<byte[]> frames, long startMicros) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        // 全局头
        o.write(0xd4);
        o.write(0xc3);
        o.write(0xb2);
        o.write(0xa1);
        writeLe16(o, 2);
        writeLe16(o, 4);
        writeLe32(o, 0);
        writeLe32(o, 0);
        writeLe32(o, 65535);
        writeLe32(o, 1);            // LINKTYPE_ETHERNET
        long ts = startMicros;
        for (byte[] f : frames) {
            writeLe32(o, ts / 1_000_000L);
            writeLe32(o, ts % 1_000_000L);
            writeLe32(o, f.length);
            writeLe32(o, f.length);
            o.writeBytes(f);
            ts += 37_000;           // 每帧间隔 37ms
        }
        Files.write(path, o.toByteArray());
    }

    private static void writeLe16(ByteArrayOutputStream o, int v) {
        o.write(v & 0xff);
        o.write((v >> 8) & 0xff);
    }

    private static void writeLe32(ByteArrayOutputStream o, long v) {
        o.write((int) (v & 0xff));
        o.write((int) ((v >> 8) & 0xff));
        o.write((int) ((v >> 16) & 0xff));
        o.write((int) ((v >> 24) & 0xff));
    }
}
