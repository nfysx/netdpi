package com.netdpi.tools;

import com.netdpi.capture.PcapFixtures;
import com.netdpi.dpi.Dns;
import com.netdpi.dpi.Http;
import com.netdpi.dpi.Reassembler;
import com.netdpi.dpi.Tls;
import com.netdpi.decode.Decoder;
import com.netdpi.decode.PacketRecord;
import com.netdpi.query.Fuzzy;
import com.netdpi.util.Bytes;
import com.netdpi.util.Json;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 协议边界用例检查：逐条验证解析器在"非理想输入"下的行为是否符合预期。
 * 与 SelfTest（能力是否命中）互补，这里关心的是"边界处不崩、不误判、不挂死"。
 *
 * 运行： java -cp out com.netdpi.tools.EdgeCaseProbe
 */
public final class EdgeCaseProbe {

    private static int pass;
    private static int fail;

    public static void main(String[] args) {
        com.netdpi.util.Console.init();

        httpPipelining();
        httpBodyThenNextRequest();
        httpChunked();
        http204NoBody();

        tlsBasic();
        tlsEchAndFragmented();
        tlsTruncated();

        dnsNormal();
        dnsPointerLoop();

        reassemblerOutOfOrder();
        reassemblerAfterSyn();

        fuzzyCases();
        jsonCases();
        ipv6Compression();

        System.out.println();
        System.out.printf("边界用例：%d 通过 / %d 失败%n", pass, fail);
        System.out.println(fail == 0 ? "[PASS] 全部边界用例符合预期" : "[FAIL] 存在不符合预期的边界行为");
        if (fail > 0) System.exit(1);
    }

    // ------------------------------------------------------------ HTTP

    private static void httpPipelining() {
        Http h = new Http();
        byte[] data = ("GET /first HTTP/1.1\r\nHost: a.test\r\n\r\n"
                + "GET /second HTTP/1.1\r\nHost: b.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        h.feed(data, 0, data.length);
        check("HTTP 管道化两条请求 → msgCount=2", h.msgCount == 2);
        check("HTTP 第二条请求被正确解析", h.valid() && "/second".equals(h.uri()));
        check("HTTP 第二条请求 Host 正确", "b.test".equals(h.host()));
    }

    private static void httpBodyThenNextRequest() {
        Http h = new Http();
        byte[] data = ("POST /submit HTTP/1.1\r\nHost: c.test\r\nContent-Length: 5\r\n\r\nhello"
                + "GET /after HTTP/1.1\r\nHost: d.test\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        h.feed(data, 0, data.length);
        check("HTTP 带实体后继续解析下一条", h.msgCount == 2 && "/after".equals(h.uri()));
    }

    private static void httpChunked() {
        Http h = new Http();
        byte[] data = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1);
        h.feed(data, 0, data.length);
        check("HTTP chunked 不误判为下一条消息", h.msgCount == 1 && "200".equals(h.status()));
    }

    private static void http204NoBody() {
        Http h = new Http();
        byte[] data = ("HTTP/1.1 204 No Content\r\nContent-Length: 999\r\n\r\n"
                + "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhi")
                .getBytes(StandardCharsets.ISO_8859_1);
        h.feed(data, 0, data.length);
        check("HTTP 204 忽略 Content-Length", h.msgCount == 2 && "200".equals(h.status()));
    }

    // ------------------------------------------------------------ TLS

    private static void tlsBasic() {
        byte[] ch = PcapFixtures.tlsClientHello("normal.example.com", "h2", "http/1.1");
        Tls.Info i = Tls.parse(ch, 0, ch.length);
        check("TLS ClientHello 可解析", i != null && i.handshakeType == 1);
        check("TLS SNI 提取正确", i != null && "normal.example.com".equals(i.sni));
        check("TLS ALPN 提取正确", i != null && i.alpn.contains("h2"));
        check("TLS 非 ECH", i != null && !i.ech);
        check("JA4 格式合法", i != null && i.ja4.matches("t\\d{2}[di]\\d{2}\\d{2}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}"));
        check("JA3 为 32 位十六进制", i != null && i.ja3.matches("[0-9a-f]{32}"));
    }

    private static void tlsEchAndFragmented() {
        byte[] ech = PcapFixtures.tlsClientHelloEch("hidden.example.com", "h2");
        Tls.Info e = Tls.parse(ech, 0, ech.length);
        check("ECH 扩展被识别", e != null && e.ech);
        check("ECH 仍能取到 SNI（本用例为明文 SNI）", e != null && "hidden.example.com".equals(e.sni));

        byte[][] split = PcapFixtures.tlsClientHelloFragmented("frag.example.com");
        Tls.Info f1 = Tls.parse(split[0], 0, split[0].length);
        check("分片 ClientHello 被标记 fragmented", f1 != null && f1.fragmented);
    }

    private static void tlsTruncated() {
        byte[] ch = PcapFixtures.tlsClientHello("trunc.example.com", "h2");
        Tls.Info i = Tls.parse(ch, 0, 40);
        check("截断的 ClientHello 不抛异常", true);
        check("截断时如实报告错误或空 SNI", i == null || i.sni.isEmpty() || !i.error.isEmpty());
    }

    // ------------------------------------------------------------ DNS

    private static void dnsNormal() {
        byte[] q = PcapFixtures.dnsQuery(0x1234, "www.example.com", 1);
        Dns.Info qi = Dns.parse(q, 0, 0, q.length);
        check("DNS 查询名解析", qi != null && "www.example.com".equals(qi.qname));
        byte[] r = PcapFixtures.dnsResponse(0x1234, "www.example.com", 1, "93.184.216.34");
        Dns.Info ri = Dns.parse(r, 0, 0, r.length);
        check("DNS 应答地址解析", ri != null && ri.answers.contains("93.184.216.34"));
        check("DNS 应答标记 response", ri != null && ri.response);
    }

    private static void dnsPointerLoop() {
        byte[] m = new byte[18];
        m[5] = 1;                             // QDCOUNT = 1
        m[12] = (byte) 0xc0;                  // 指向自身的压缩指针
        m[13] = 0x0c;
        long t0 = System.nanoTime();
        Dns.Info i = Dns.parse(m, 0, 0, m.length);
        long ms = (System.nanoTime() - t0) / 1_000_000L;
        check("DNS 压缩指针自环不挂死（" + ms + "ms）", ms < 500);
        check("DNS 自环时不产生伪造域名", i == null || i.qname.isEmpty());
    }

    // ------------------------------------------------------------ 重组

    private static void reassemblerOutOfOrder() {
        Reassembler r = new Reassembler();
        byte[] a = "AAAA".getBytes(StandardCharsets.US_ASCII);
        byte[] b = "BBBB".getBytes(StandardCharsets.US_ASCII);
        List<byte[]> first = r.add(100, a, 0, 4);      // 先到 100..103
        List<byte[]> second = r.add(108, b, 0, 4);     // 再跳着到 108..111
        List<byte[]> third = r.add(104, "CCCC".getBytes(StandardCharsets.US_ASCII), 0, 4);
        int total = first.size() + second.size() + third.size();
        StringBuilder sb = new StringBuilder();
        first.forEach(x -> sb.append(new String(x, StandardCharsets.US_ASCII)));
        second.forEach(x -> sb.append(new String(x, StandardCharsets.US_ASCII)));
        third.forEach(x -> sb.append(new String(x, StandardCharsets.US_ASCII)));
        check("重组：乱序到达后按序交付", "AAAACCCCBBBB".equals(sb.toString()) && total == 3);
        check("重组：重传不重复交付", r.add(100, a, 0, 4).isEmpty());
    }

    private static void reassemblerAfterSyn() {
        Reassembler r = new Reassembler();
        r.syn(5000);                                   // SYN 占 1 个序号
        List<byte[]> out = r.add(5001, "XY".getBytes(StandardCharsets.US_ASCII), 0, 2);
        check("重组：SYN 之后数据不卡住", out.size() == 1 && out.get(0).length == 2);
    }

    // ------------------------------------------------------------ 查询

    private static void fuzzyCases() {
        PacketRecord r = new PacketRecord();
        r.proto = "TCP";
        r.app = "HTTP";
        r.src = "10.1.2.3";
        r.dst = "93.184.216.34";
        r.sport = 51234;
        r.dport = 80;
        r.info = "GET /admin/login HTTP/1.1";
        r.origLen = 300;
        r.payload = ("GET /admin/login HTTP/1.1\r\nHost: demo.test\r\n"
                + "Authorization: Basic YWRtaW46cGFzcw==\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        r.payloadLen = r.payload.length;
        r.dpi.put("http.host", "demo.test");
        List<PacketRecord> one = List.of(r);

        check("查询：子串命中", hits("GET /admin", one) == 1);
        check("查询：十六进制掩码命中", hits("hex:47 45 54 ?? 2f", one) == 1);
        check("查询：CIDR /24 命中", hits("ip:10.1.2.0/24", one) == 1);
        check("查询：CIDR /0 命中所有 IPv4", hits("ip:0.0.0.0/0", one) == 1);
        check("查询：CIDR 不匹配", hits("ip:10.9.0.0/16", one) == 0);
        check("查询：域名后缀匹配", hits("host:demo.test", one) == 1);
        check("查询：通配域名", hits("host:*.test", one) == 1);
        check("查询：取反排除", hits("-app:TLS", one) == 1);
        check("查询：取反命中即排除", hits("-app:HTTP", one) == 0);
        check("查询：or 分组", hits("app:TLS or port:80", one) == 1);
        check("查询：相似度命中", hits("~\"GET /admin/login\"", one) == 1);
        check("查询：熵阈值（明文不足）", hits("entropy>7.5", one) == 0);
        check("查询：非法正则被拒绝", !Fuzzy.parse("re:[abc").valid());
        check("查询：非法 hex 被拒绝", !Fuzzy.parse("hex:zz").valid());
    }

    private static int hits(String expr, List<PacketRecord> packets) {
        Fuzzy.Query q = Fuzzy.parse(expr);
        if (!q.valid()) return -1;
        return Fuzzy.run(q, packets, 10).size();
    }

    // ------------------------------------------------------------ 其它

    private static void jsonCases() {
        String s = "引号\" 反斜杠\\ 换行\n 制表\t 中文";
        String json = Json.write(Map.of("k", s, "n", 42, "b", true));
        Map<String, String> back = Json.flatParse(json);
        check("JSON 转义后可被扁平解析回原值", s.equals(back.get("k")));
        check("JSON 数字/布尔", "42".equals(back.get("n")) && "true".equals(back.get("b")));
    }

    private static void ipv6Compression() {
        byte[] b = new byte[16];
        b[0] = 0x20;
        b[1] = 0x01;
        b[2] = 0x0d;
        b[3] = (byte) 0xb8;
        b[15] = 1;
        String s = Bytes.ip6(b, 0);
        check("IPv6 零压缩正确（" + s + "）", "2001:db8::1".equals(s));
    }

    // ------------------------------------------------------------ 断言

    private static void check(String name, boolean ok) {
        if (ok) {
            pass++;
            System.out.printf("  [ok]   %s%n", name);
        } else {
            fail++;
            System.out.printf("  [FAIL] %s%n", name);
        }
    }
}
