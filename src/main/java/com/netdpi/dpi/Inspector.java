package com.netdpi.dpi;

import com.netdpi.analysis.Ja4Db;
import com.netdpi.decode.PacketRecord;
import com.netdpi.util.Bytes;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 深度包检测（DPI）总控：
 *  - 依据五元组维护每条流的状态（双向重组、HTTP/TLS 解析器、加密流量统计）
 *  - 用 TCP 重组结果驱动 HTTP / TLS 解析器，UDP 直接解析 DNS / QUIC
 *  - 输出应用层协议、域名（Host / SNI）、明文凭据、JA3/JA4 指纹与加密流量标签
 */
public final class Inspector {

    public static final class FlowState {
        public final Reassembler up = new Reassembler();
        public final Reassembler down = new Reassembler();
        public final Http upHttp = new Http();
        public final Http downHttp = new Http();
        public final ByteArrayOutputStream tlsHead = new ByteArrayOutputStream();
        public final ByteArrayOutputStream tlsServerHead = new ByteArrayOutputStream();
        public String clientIp = "";
        public int clientPort;
        public String serverIp = "";
        public int serverPort;
        public boolean tlsSeen;
        public boolean tlsServerParsed;
        public Tls.Info clientHello;
        public Tls.Info serverHello;
        public String app = "";
        public String host = "";
        public String sni = "";
        public String ja3 = "";
        public String lastCred = "";
        public long lastActivity = System.currentTimeMillis();
        public int segments;
        public final EncStats enc = new EncStats();
    }

    /** 单条流的加密流量特征（用于"不解密也能识别"的评分模型）。 */
    public static final class EncStats {
        public double entropySum;
        public int entropyN;
        public int records;
        public int tinyRecords;
        public boolean tlsInTls;
        public String tlsInTlsDetail = "";
        public int score;
        public String labels = "";
        public final java.util.Set<String> announced = new java.util.HashSet<>();
    }

    private final LinkedHashMap<String, FlowState> states = new LinkedHashMap<>(1024, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, FlowState> eldest) {
            return size() > 6000;
        }
    };

    public static String key(String proto, String a, int ap, String b, int bp) {
        String x = a + ":" + ap;
        String y = b + ":" + bp;
        return x.compareTo(y) <= 0 ? proto + "|" + x + "|" + y : proto + "|" + y + "|" + x;
    }

    public void clear() {
        states.clear();
    }

    public int trackedFlows() {
        return states.size();
    }

    public void evictIdle(long idleMs) {
        long now = System.currentTimeMillis();
        states.entrySet().removeIf(e -> now - e.getValue().lastActivity > idleMs);
    }

    /** 主入口：对一条报文执行 DPI，并就地填充 app / info / dpi / findings。 */
    public void inspect(PacketRecord r) {
        r.flowKey = key(r.proto, r.src, r.sport, r.dst, r.dport);
        if ("TCP".equals(r.proto)) {
            inspectTcp(r);
        } else if ("UDP".equals(r.proto)) {
            inspectUdp(r);
        }
        if (r.app.isEmpty()) {
            r.app = Classifier.classify(r.payload, 0, r.payload.length, r.sport, r.dport, "TCP".equals(r.proto));
        }
        if (r.payload.length >= 64 && r.findings.isEmpty()
                && !"TLS".equals(r.app) && !"HTTP".equals(r.app) && !"DNS".equals(r.app)) {
            double e = r.entropy();
            if (e > 7.2) r.findings.add(String.format("高熵载荷 %.2f bit/B（疑似加密或压缩）", e));
        }
    }

    // ------------------------------------------------------------------ TCP

    private void inspectTcp(PacketRecord r) {
        FlowState st;
        synchronized (states) {
            st = states.computeIfAbsent(r.flowKey, k -> new FlowState());
        }
        st.lastActivity = System.currentTimeMillis();
        st.segments++;

        if (st.clientIp.isEmpty()) {
            boolean syn = r.tcpFlags.contains("SYN") && !r.tcpFlags.contains("ACK");
            if (syn) {
                st.clientIp = r.src;
                st.clientPort = r.sport;
                st.serverIp = r.dst;
                st.serverPort = r.dport;
            } else if (r.payloadLen > 0) {
                boolean srcIsClient = r.sport > r.dport;
                st.clientIp = srcIsClient ? r.src : r.dst;
                st.clientPort = srcIsClient ? r.sport : r.dport;
                st.serverIp = srcIsClient ? r.dst : r.src;
                st.serverPort = srcIsClient ? r.dport : r.sport;
            }
        }
        if (st.clientIp.isEmpty()) return;

        boolean fromClient = r.src.equals(st.clientIp) && r.sport == st.clientPort;
        boolean justTlsParsed = false;
        long upBefore = st.upHttp.msgCount;
        long downBefore = st.downHttp.msgCount;
        Tls.Info serverHelloBefore = st.serverHello;

        // SYN 占用 1 个序号，同时视为"新连接"：重置重组缓冲与解析状态
        if (r.tcpFlags.contains("SYN")) {
            if (fromClient) {
                st.up.syn(r.seq);
                st.upHttp.reset();
                st.tlsSeen = false;
                st.clientHello = null;
                st.tlsHead.reset();
                st.enc.announced.clear();
            } else {
                st.down.syn(r.seq);
                st.downHttp.reset();
                st.serverHello = null;
                st.tlsServerHead.reset();
            }
        }

        if (r.payloadLen > 0 && r.payload.length > 0) {
            List<byte[]> chunks = (fromClient ? st.up : st.down).add(r.seq, r.payload, 0, r.payload.length);
            for (byte[] c : chunks) {
                Http h = fromClient ? st.upHttp : st.downHttp;
                h.feed(c, 0, c.length);
                if (fromClient) {
                    if (!st.tlsSeen) {
                        justTlsParsed = feedTls(st, c, true);
                    } else if (isNewClientHello(c)) {
                        // 同一四元组上出现新的 ClientHello（复用连接 / 漏抓 SYN）：按新握手处理
                        st.tlsSeen = false;
                        st.clientHello = null;
                        st.tlsHead.reset();
                        justTlsParsed = feedTls(st, c, true);
                    }
                } else if (st.tlsSeen && !st.tlsServerParsed) {
                    feedTls(st, c, false);
                }
            }
        }
        boolean newReq = st.upHttp.msgCount > upBefore;
        boolean newResp = st.downHttp.msgCount > downBefore;
        boolean newServerHello = st.serverHello != null && st.serverHello != serverHelloBefore;

        // 加密流量分析：统计 + 指纹标签（在 HTTP/TLS 分支 return 之前完成）
        if (r.payloadLen > 0) {
            updateEncStats(st, r);
            computeEncLabels(st, r);
        }

        // ---- HTTP（按方向分别处理，支持 keep-alive 上的多条消息）
        Http req = st.upHttp;
        Http resp = st.downHttp;
        if (fromClient && newReq && req.valid()) {
            st.app = "HTTP";
            if (!req.host().isEmpty()) st.host = req.host();
            r.app = "HTTP";
            r.info = req.method() + " " + trim(req.uri(), 96) + (st.host.isEmpty() ? "" : "  Host: " + st.host);
            r.dpi.put("http.host", st.host);
            r.dpi.put("http.method", req.method());
            r.dpi.put("http.uri", trim(req.uri(), 160));
            if (!req.userAgent().isEmpty()) r.dpi.put("http.ua", req.userAgent());
            if (!req.contentType().isEmpty()) r.dpi.put("http.ct", req.contentType());
            r.findings.add("HTTP 请求 " + req.method() + " " + trim(req.uri(), 64));
            if (!st.host.isEmpty()) r.findings.add("目标主机 Host: " + st.host);
            if (!req.userAgent().isEmpty()) r.findings.add("User-Agent: " + trim(req.userAgent(), 80));
            if (!req.contentType().isEmpty()) r.findings.add("Content-Type: " + req.contentType());
            if (req.current != null) {
                String cl = req.current.header("content-length");
                if (!cl.isEmpty()) r.findings.add("报文实体长度: " + cl);
            }
            String cred = req.credentialHint();
            if (!cred.isEmpty() && !cred.equals(st.lastCred)) {
                st.lastCred = cred;
                r.credential = cred;
                r.findings.add("明文凭据: " + cred);
            }
            return;
        }
        if (!fromClient && newResp && resp.valid()) {
            st.app = "HTTP";
            r.app = "HTTP";
            r.info = "HTTP " + resp.status() + (resp.contentType().isEmpty() ? "" : " " + resp.contentType())
                    + (st.host.isEmpty() ? "" : "  Host: " + st.host);
            r.dpi.put("http.status", resp.status());
            if (!resp.contentType().isEmpty()) r.dpi.put("http.ct", resp.contentType());
            if (!st.host.isEmpty()) r.dpi.put("http.host", st.host);
            r.findings.add("HTTP 响应 " + resp.status() + " " + resp.contentType());
            if (resp.bodyBytes() > 0) r.findings.add("响应体已传输 " + resp.bodyBytes() + " 字节（截获部分）");
            return;
        }
        if (st.app.startsWith("HTTP") && req.valid()) {
            r.app = "HTTP";
            if (!st.host.isEmpty()) r.dpi.put("http.host", st.host);
            return;
        }

        // ---- TLS（可能只抓到中途：ClientHello 缺失也要能标出"这是加密数据"）
        if (st.tlsSeen) {
            r.app = "TLS";
            Tls.Info ci = st.clientHello;
            if (ci != null) {
                r.dpi.put("tls.sni", ci.sni);
                r.dpi.put("tls.clientVersion", ci.clientVersion);
                if (!ci.alpn.isEmpty()) r.dpi.put("tls.alpn", String.join(",", ci.alpn));
                r.dpi.put("tls.ja3", ci.ja3);
                Ja4Db.Match jm = Ja4Db.match(ci.ja4);
                if (jm != null) {
                    r.dpi.put("tls.ja4Summary", jm.summary());
                    if (jm.exactProduct()) {
                        r.dpi.put("tls.client", jm.product());
                        r.dpi.put("tls.clientKind", jm.kind());
                    }
                }
            }
            if (st.serverHello != null) {
                r.dpi.put("tls.serverVersion", st.serverHello.negotiatedVersion);
                r.dpi.put("tls.cipher", st.serverHello.cipher);
            }
            if (justTlsParsed && ci != null) {
                String ver = ci.supportedVersions.isEmpty() ? ci.clientVersion : ci.supportedVersions.get(0);
                r.info = "TLS ClientHello SNI=" + (ci.sni.isEmpty() ? "(未提供)" : ci.sni) + " [" + ver + "]";
                r.findings.add("TLS 握手 ClientHello");
                r.findings.add("SNI（访问域名）: " + (ci.sni.isEmpty() ? "未提供（可能直连 IP 或使用 ECH）" : ci.sni));
                r.findings.add("支持版本: " + (ci.supportedVersions.isEmpty() ? ci.clientVersion
                        : String.join("/", ci.supportedVersions)));
                if (!ci.alpn.isEmpty()) r.findings.add("ALPN: " + String.join(", ", ci.alpn));
                r.findings.add("密码套件数: " + ci.cipherCount);
                r.findings.add("JA3 指纹: " + ci.ja3);
                r.findings.add("JA4 指纹: " + ci.ja4);
                Object client = r.dpi.get("tls.client");
                if (client != null) {
                    r.findings.add("客户端指纹归类: " + client + "（" + r.dpi.get("tls.clientKind") + "）");
                }
            } else if (newServerHello && st.serverHello != null) {
                r.info = "TLS ServerHello 协商 " + st.serverHello.negotiatedVersion
                        + " / " + st.serverHello.cipher;
                r.findings.add("TLS 握手 ServerHello");
                r.findings.add("协商版本: " + st.serverHello.negotiatedVersion);
                r.findings.add("选中套件: " + st.serverHello.cipher);
            } else if (r.payloadLen > 0) {
                r.info = "TLS 加密应用数据 len=" + r.payloadLen
                        + (ci != null && !ci.sni.isEmpty() ? "  SNI: " + ci.sni : "");
            } else {
                r.info = "TLS [" + r.tcpFlags + "]";
            }
            return;
        }

        // ---- 其它明文协议
        String guessed = Classifier.bySignature(r.payload, 0, r.payload.length, true);
        if (guessed != null) {
            st.app = guessed;
            r.app = guessed;
            r.info = guessed + " " + trim(Bytes.ascii(r.payload, 0, Math.min(r.payload.length, 60)), 60);
            if (r.findings.isEmpty()) r.findings.add("识别为 " + guessed + " 明文交互");
            if ("FTP".equals(guessed) && r.payload.length > 5) {
                String line = Bytes.ascii(r.payload, 0, Math.min(r.payload.length, 64));
                if (line.regionMatches(true, 0, "PASS ", 0, 5)) {
                    String cred = "FTP PASS " + trim(line.substring(5).trim(), 32);
                    r.credential = cred;
                    r.findings.add("明文凭据: " + cred);
                }
            }
            return;
        }
        if (!st.app.isEmpty()) r.app = st.app;
    }

    /** 判断一段数据是否以"新的 ClientHello 记录"开头。 */
    private boolean isNewClientHello(byte[] c) {
        return c.length >= 11 && (c[0] & 0xff) == 0x16 && (c[1] & 0xff) == 0x03 && (c[5] & 0xff) == 0x01;
    }

    // ------------------------------------------------- 加密流量识别（不解密）

    private static final java.util.Set<Integer> STD_TLS_PORTS =
            java.util.Set.of(443, 8443, 993, 995, 465, 587, 636, 853, 8883, 5061);

    private static final java.util.Set<String> DOH_HOSTS = java.util.Set.of(
            "dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "doh.opendns.com",
            "dns.quad9.net", "doh.pub", "dns.alidns.com", "doh.360.cn", "dns.nextdns.io");

    private void updateEncStats(FlowState st, PacketRecord r) {
        EncStats e = st.enc;
        e.entropySum += r.entropy();
        e.entropyN++;
        if (r.payload.length >= 5) {
            int ct = r.payload[0] & 0xff;
            if (ct == 0x16 || ct == 0x17) {
                int rl = Tls.recordLen(r.payload, 0, r.payload.length);
                if (rl > 0) {
                    e.records++;
                    if (rl <= 16) e.tinyRecords++;
                }
            }
        }
        // 封装式 TLS 握手：非 TLS 流里、偏移 > 0 处蹦出一个 ClientHello
        if (!st.tlsSeen && !"TLS".equals(r.app) && !e.tlsInTls) {
            int limit = Math.min(64, r.payload.length - 11);
            for (int o = 1; o <= limit; o++) {
                if (!Tls.looksLikeTls(r.payload, o, r.payload.length - o)) continue;
                Tls.Info inner = Tls.parse(r.payload, o, r.payload.length - o);
                if (inner != null && inner.handshakeType == 1) {
                    e.tlsInTls = true;
                    e.tlsInTlsDetail = "偏移 " + o + " 处发现内层 ClientHello"
                            + (inner.sni.isEmpty() ? "（无 SNI）" : "，内层 SNI=" + inner.sni)
                            + "，外层为" + (r.app.isEmpty() ? "非 TLS 明文载荷" : r.app);
                    break;
                }
            }
        }
    }

    private void computeEncLabels(FlowState st, PacketRecord r) {
        EncStats e = st.enc;
        Tls.Info ch = st.clientHello;
        boolean tlsFlow = st.tlsSeen || "TLS".equals(r.app);
        boolean httpFlow = st.upHttp.valid() || "HTTP".equals(st.app);
        List<String> labels = new ArrayList<>();
        int score = 0;

        if (ch != null) {
            if (ch.ech) {
                labels.add("ECH");
                score += 5;
            }
            if (ch.fragmented) {
                labels.add("FRAG_HELLO");
                score += 4;
            }
            if (ch.sni.isEmpty() && !ch.fragmented) {
                // 分片握手只解析到前半段，此时"没有 SNI"是未知而不是缺失
                labels.add("NO_SNI");
                score += 2;
            }
            if (ch.grease) labels.add("GREASE");
        }
        if (e.tlsInTls) {
            labels.add("TLS_IN_TLS");
            score += 6;
        }
        if (e.records >= 10 && e.tinyRecords * 2 >= e.records) {
            labels.add("TINY_RECORDS");
            score += 3;
        }
        if (e.entropyN >= 5 && e.entropySum / e.entropyN > 7.5 && !tlsFlow && !httpFlow) {
            labels.add("HIGH_ENTROPY");
            score += 5;
        }
        if (tlsFlow && !STD_TLS_PORTS.contains(st.serverPort)) {
            labels.add("NONSTD_PORT");
            score += 1;
        }
        if (ch != null && DOH_HOSTS.contains(ch.sni.toLowerCase(java.util.Locale.ROOT))) {
            labels.add("DOH");
            score += 3;
        }
        if (score >= 8) labels.add("PROXY_SUSPECT");

        e.score = score;
        e.labels = String.join(",", labels);
        r.dpi.put("enc.score", score);
        if (!labels.isEmpty()) r.dpi.put("enc.labels", e.labels);
        if (e.tlsInTls) r.app = "TLS-in-TLS";
        if (ch != null) {
            r.dpi.put("tls.ja4", ch.ja4);
            r.dpi.put("tls.ja4a", ch.ja4a);
            if (ch.ech) r.dpi.put("tls.ech", true);
            if (ch.fragmented) r.dpi.put("tls.fragmented", true);
            r.dpi.put("tls.extOrder", ch.extOrder);
            if (ch.grease) r.dpi.put("tls.grease", true);
        }
        if (e.tlsInTls) r.dpi.put("enc.tlsInTls", e.tlsInTlsDetail);

        // 只在本包首次出现某标签时给出可读结论，避免刷屏
        for (String label : labels) {
            if (!e.announced.add(label)) continue;
            r.findings.add(describeLabel(label, st, score));
        }
        if (e.tlsInTls && e.announced.add("TLS_IN_TLS_DETAIL")) {
            r.findings.add("封装式 TLS 握手：" + e.tlsInTlsDetail);
        }
        if (score >= 8) r.verdict = "suspicious";
    }

    private String describeLabel(String label, FlowState st, int score) {
        return switch (label) {
            case "ECH" -> "TLS 携带 ECH/ESNI 扩展（SNI 被加密，规避审查的典型特征）";
            case "FRAG_HELLO" -> "ClientHello 跨记录分片（规避型代理常用，正常浏览器少见）";
            case "NO_SNI" -> "TLS 握手未携带 SNI（直连 IP 或刻意隐藏域名）";
            case "TLS_IN_TLS" -> "疑似封装式 TLS 握手（隧道内再套 TLS）";
            case "TINY_RECORDS" -> "TLS 记录普遍 ≤16 字节（异常分片，混淆特征）";
            case "HIGH_ENTROPY" -> String.format("未知协议载荷平均熵 %.2f bit/B（疑似加密隧道）",
                    st.enc.entropyN == 0 ? 0 : st.enc.entropySum / st.enc.entropyN);
            case "NONSTD_PORT" -> "TLS 运行在非标准端口 " + st.serverPort;
            case "DOH" -> "SNI 指向 DoH（加密 DNS）服务："
                    + (st.clientHello == null ? "" : st.clientHello.sni);
            case "PROXY_SUSPECT" -> "加密流量综合评分 " + score + "，疑似代理/隧道";
            case "GREASE" -> "ClientHello 使用 GREASE 值（主流浏览器行为）";
            default -> label;
        };
    }

    private boolean feedTls(FlowState st, byte[] chunk, boolean fromClient) {
        ByteArrayOutputStream bufStream = fromClient ? st.tlsHead : st.tlsServerHead;
        if (fromClient && st.tlsSeen) return false;
        if (!fromClient && st.tlsServerParsed) return false;
        try {
            bufStream.write(chunk);
        } catch (Exception ignore) {
            return false;
        }
        byte[] buf = bufStream.toByteArray();
        if (buf.length < 5) return false;
        int recLen = Bytes.u16(buf, 3);
        if (recLen <= 0 || recLen > 16384) {
            bufStream.reset();
            return false;
        }
        if (buf.length < 5 + recLen) return false;
        Tls.Info info = Tls.parse(buf, 0, 5 + recLen);
        if (info == null) return false;
        if (fromClient) {
            st.tlsSeen = true;
            st.app = "TLS";
            if (info.handshakeType == 1) {
                st.clientHello = info;
                st.sni = info.sni;
                st.ja3 = info.ja3;
                return true;
            }
            return false;
        }
        st.tlsServerParsed = true;
        st.app = "TLS";
        if (info.handshakeType == 2) st.serverHello = info;
        return false;
    }

    // ------------------------------------------------------------------ UDP

    private void inspectUdp(PacketRecord r) {
        byte[] p = r.payload;
        boolean dnsPort = r.sport == 53 || r.dport == 53 || r.sport == 5353 || r.dport == 5353
                || r.sport == 5355 || r.dport == 5355;
        if (p.length >= 13 && (dnsPort || looksLikeDns(p))) {
            Dns.Info d = Dns.parse(p, 0, 0, p.length);
            if (d != null && !d.qname.isEmpty()) {
                r.app = "DNS";
                String ans = String.join(", ", d.answers);
                r.info = (d.response ? "DNS 响应 " : "DNS 查询 ") + d.qname + " " + d.typeName()
                        + (ans.isEmpty() ? "" : "  → " + trim(ans, 70))
                        + (d.response && d.rcode != 0 ? "  " + d.rcodeName() : "");
                r.dpi.put("dns.qname", d.qname);
                r.dpi.put("dns.qtype", d.typeName());
                r.dpi.put("dns.response", d.response);
                r.dpi.put("dns.rcode", d.rcodeName());
                if (!d.answers.isEmpty()) r.dpi.put("dns.answers", ans);
                r.findings.add((d.response ? "DNS 应答 " : "DNS 查询 ") + d.qname);
                if (!d.answers.isEmpty()) r.findings.add("解析结果: " + ans);
                if (!d.response && (d.qname.length() > 45 || d.maxLabel >= 32)) {
                    r.findings.add("疑似 DNS 隧道：域名长度 " + d.qname.length() + "，最长标签 " + d.maxLabel);
                    r.verdict = "suspicious";
                }
                return;
            }
        }
        if ((r.dport == 443 || r.sport == 443) && p.length > 8 && (p[0] & 0x80) != 0) {
            // 长首部标志位，符合 QUIC Initial 的形态；否则只当作普通 UDP:443
            r.app = "QUIC";
            r.info = "QUIC 加密传输 len=" + p.length;
            r.findings.add("QUIC / HTTP3（UDP 443，载荷加密，无法解析 SNI）");
            return;
        }
        if (r.dport == 67 || r.dport == 68 || r.sport == 67 || r.sport == 68) {
            r.app = "DHCP";
            r.info = "DHCP 报文 len=" + p.length;
            return;
        }
        if (r.dport == 123 || r.sport == 123) {
            r.app = "NTP";
            r.info = "NTP 时间同步 len=" + p.length;
            return;
        }
        if (r.dport == 1900 || r.sport == 1900 || r.dport == 3702) {
            r.app = "SSDP";
            r.info = "SSDP/UPnP 发现报文";
            return;
        }
        String sig = Classifier.bySignature(p, 0, p.length, false);
        if (sig != null) {
            r.app = sig;
            return;
        }
        if (!r.app.isEmpty()) return;
        r.app = "UDP";
    }

    private boolean looksLikeDns(byte[] p) {
        if (p.length < 13) return false;
        int flags = Bytes.u16(p, 2);
        int qd = Bytes.u16(p, 4);
        int an = Bytes.u16(p, 6);
        if (qd != 1 || an > 8) return false;
        if (((flags >> 11) & 0x0f) != 0) return false;
        int l = p[12] & 0xff;
        if (l < 1 || l > 63 || 13 + l > p.length) return false;
        return Bytes.anyByte(p, 13, l,
                (int) 'a', (int) 'b', (int) 'c', (int) 'd', (int) 'e', (int) 'f', (int) 'g', (int) 'h',
                (int) 'i', (int) 'j', (int) 'k', (int) 'l', (int) 'm', (int) 'n', (int) 'o', (int) 'p',
                (int) 'q', (int) 'r', (int) 's', (int) 't', (int) 'u', (int) 'v', (int) 'w', (int) 'x',
                (int) 'y', (int) 'z', (int) 'A', (int) 'B', (int) 'C', (int) 'D', (int) 'E', (int) 'F',
                (int) 'G', (int) 'H', (int) 'I', (int) 'J', (int) 'K', (int) 'L', (int) 'M', (int) 'N',
                (int) 'O', (int) 'P', (int) 'Q', (int) 'R', (int) 'S', (int) 'T', (int) 'U', (int) 'V',
                (int) 'W', (int) 'X', (int) 'Y', (int) 'Z', (int) '0', (int) '1', (int) '2', (int) '3',
                (int) '4', (int) '5', (int) '6', (int) '7', (int) '8', (int) '9', (int) '-', (int) '_',
                (int) '.', (int) '/', (int) '=', (int) '+');
    }

    private static String trim(String s, int n) {
        if (s == null) return "";
        return s.length() <= n ? s : s.substring(0, n) + "…";
    }
}
