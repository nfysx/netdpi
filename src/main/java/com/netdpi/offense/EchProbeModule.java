package com.netdpi.offense;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * ECH 主动探测（纯 Java，无外部依赖）。
 *
 * <p>ECH（Encrypted Client Hello，扩展 0xfe0d）把真实 SNI 放进 ClientHelloInner，外层只留 public name。
 * 被动侧只能看到"存在 ECH 扩展"；要判断"这个服务端是否真的支持 ECH"，必须主动发一个带 ECH 扩展的
 * ClientHello，看服务端是回 ServerHello（接受/回退）还是直接 alert（拒绝）。
 *
 * <p>本模块只做"握手首轮判断"：发 ClientHello，读第一条记录的类型与内容，然后关闭连接；
 * 不发应用数据、不做完整握手。默认目标 127.0.0.1:443，避免误打外部资产。
 */
public final class EchProbeModule extends JavaModule {

    @Override
    public String id() {
        return "ech-probe";
    }

    @Override
    public String name() {
        return "ECH 主动探测（判断服务端是否支持 ECH）";
    }

    @Override
    public String risk() {
        return "low";
    }

    @Override
    public String requires() {
        return "无（纯 Java）；默认探测 127.0.0.1:443，只发一轮 ClientHello";
    }

    @Override
    protected void run(Map<String, String> args) throws Exception {
        String host = args.getOrDefault("host", "127.0.0.1");
        int port = parseInt(args.getOrDefault("port", "443"), 443);
        String sni = args.getOrDefault("sni", "example.test");
        int timeout = parseInt(args.getOrDefault("timeoutMs", "1500"), 1500);

        log("ECH 差分探测 " + host + ":" + port + " · SNI=" + sni);
        progress(0, 2);
        String plain = probe(host, port, sni, timeout, false);
        log("1/2 plain  → " + plain);
        progress(1, 2);
        String ech = probe(host, port, sni, timeout, true);
        log("2/2 ech    → " + ech);
        progress(2, 2);
        log("结论：" + conclusion(plain, ech));
        String configB64 = args.getOrDefault("config",
                System.getProperty("netdpi.ech.config", ""));
        if (configB64.isBlank()) configB64 = com.netdpi.web.Settings.echConfig();   // 页面「设置」里填的那条
        if (!configB64.isBlank()) {
            log("ECH 确认：使用配置 " + (configB64.length() > 24 ? configB64.substring(0, 24) + "…" : configB64));
            log(confirm(host, port, sni, timeout, configB64));
        } else {
            log("提示：未提供 ECHConfig，只能用差分探测判断（拿到配置可加 config=<base64> 或 -Dnetdpi.ech.config）");
        }
        log("[done] 只发 ClientHello，不做完整握手、不发应用数据");
    }

    /** 用真实 ECHConfig 封好内层，发出去看服务端是否按 inner 完成握手。 */
    private String confirm(String host, int port, String sni, int timeoutMs, String configB64) {
        try {
            byte[] list = java.util.Base64.getDecoder().decode(configB64.trim());
            com.netdpi.dpi.Ech.Config cfg = com.netdpi.dpi.Ech.parseList(list);
            if (cfg == null) return "配置解析失败（需要 ECHConfigList 的 base64）";
            String outerName = cfg.publicName();
            log("配置：" + "configId=" + cfg.configId() + " kem=" + cfg.kemId()
                    + " kdf=" + cfg.kdfId() + " aead=" + cfg.aeadId()
                    + " public_name=" + outerName + " 真实名=" + sni);
            com.netdpi.dpi.Ech.Outer outer = com.netdpi.dpi.Ech.build(cfg, sni, outerName);
            log("已封装：外层 " + outer.record().length + " 字节，enc=" + outer.enc().length
                    + "，payload=" + outer.ct().length + "（内层 " + outer.inner().length + " 字节已加密）");

            String outerOnly = probe(host, port, outerName, timeoutMs, false);
            log("对照（不带 ECH、外层名 " + outerName + "）→ " + outerOnly);
            try (java.net.Socket s2 = new java.net.Socket()) {
                s2.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
                s2.setSoTimeout(timeoutMs);
                s2.getOutputStream().write(outer.record());
                s2.getOutputStream().flush();
                byte[] head = new byte[5];
                int n = readFully(s2.getInputStream(), head);
                if (n < 5) return "closed（服务端没有回 TLS 记录）";
                int type = head[0] & 0xff;
                int len = ((head[3] & 0xff) << 8) | (head[4] & 0xff);
                byte[] body = new byte[Math.min(len, 512)];
                int got = readFully(s2.getInputStream(), body);
                if (type == 22) {
                    boolean plainOk = outerOnly.startsWith("ServerHello");
                    return plainOk
                            ? "两者都握手成功：服务端没有强制 ECH，仅凭此不能证明它解密了内层（需要 ECH-only 部署才能确认）"
                            : "已确认：外层 plain 被拒、ECH 封装被接受，说明服务端按内层完成握手";
                }
                if (type == 21) return "被拒绝：alert " + alertName(body, got) + "（配置可能过期，需重新取 HTTPS 记录）";
                return "意外记录 type=" + type;
            }
        } catch (IllegalArgumentException e) {
            return "config 不是合法 base64";
        } catch (java.net.SocketTimeoutException e) {
            return "timeout（" + timeoutMs + "ms 无响应）";
        } catch (Exception e) {
            return "error（" + e.getClass().getSimpleName() + ": " + e.getMessage() + "）";
        }
    }

    /** 把两次探测结果翻成一句可复核的结论。 */
    private static String conclusion(String plain, String ech) {
        boolean plainOk = plain.startsWith("ServerHello");
        boolean echOk = ech.startsWith("ServerHello") && ech.contains("ECH 确认");
        boolean echParsed = ech.contains("missing_extension") || ech.contains("unsupported_extension");
        if (!plainOk) return "目标不是可用的 TLS 端点（plain 都没握手成功）";
        if (echOk) return "支持 ECH：服务端在 EncryptedExtensions 里确认了 ECH";
        if (ech.startsWith("ServerHello")) return "接受握手但未确认 ECH（可能回退到外层 SNI）";
        if (echParsed) return "服务端解析了 ECH 扩展但配置不被接受（缺 ECHConfig/HPKE，需从 DNS HTTPS 记录取配置）";
        if (ech.startsWith("alert")) return "不支持 ECH（对 ECH 扩展直接告警）";
        return "无法判断（" + ech + "）";
    }

    /** 发一条带 ECH 扩展的 ClientHello，读第一条 TLS 记录并给出判定。 */
    private String probe(String host, int port, String sni, int timeoutMs, boolean withEch) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeoutMs);
            s.setSoTimeout(timeoutMs);
            OutputStream out = s.getOutputStream();
            out.write(clientHello(sni, withEch));
            out.flush();
            InputStream in = s.getInputStream();
            byte[] head = new byte[5];
            int n = readFully(in, head);
            if (n < 5) return "closed（没有返回 TLS 记录）";
            int type = head[0] & 0xff;
            int len = ((head[3] & 0xff) << 8) | (head[4] & 0xff);
            byte[] body = new byte[Math.min(len, 512)];
            int got = readFully(in, body);
            return switch (type) {
                case 22 -> "ServerHello（服务端接受握手，可能支持 ECH 或回退到外层 SNI）"
                        + (got > 0 && containsEchConfirm(body, got) ? " + ECH 确认" : "");
                case 21 -> "alert（拒绝：" + alertName(body, got) + "，通常表示不支持该 ECH 配置）";
                default -> "type=" + type + "（意外的首条记录）";
            };
        } catch (java.net.SocketTimeoutException e) {
            return "timeout（" + timeoutMs + "ms 内没有响应：端口可能不是 TLS 或已被过滤）";
        } catch (IOException e) {
            return "error（" + e.getClass().getSimpleName() + ": " + e.getMessage() + "）";
        }
    }

    private static boolean containsEchConfirm(byte[] b, int len) {
        // EncryptedExtensions 里出现 0xfe0d（ech_accept）即认为服务端确认了 ECH
        for (int i = 0; i + 1 < len; i++) {
            if ((b[i] & 0xff) == 0xfe && (b[i + 1] & 0xff) == 0x0d) return true;
        }
        return false;
    }

    private static String alertName(byte[] b, int len) {
        if (len >= 2) {
            int level = b[0] & 0xff;         // 1=warning 2=fatal
            int desc = b[1] & 0xff;          // 告警描述
            String name = switch (desc) {
                case 40 -> "handshake_failure";
                case 42 -> "bad_certificate";
                case 47 -> "illegal_parameter";
                case 70 -> "protocol_version";
                case 80 -> "internal_error";
                case 86 -> "inappropriate_fallback";
                case 109 -> "missing_extension";
                case 110 -> "unsupported_extension";
                case 112 -> "unrecognized_name";
                default -> "desc_" + desc;
            };
            return (level == 2 ? "fatal " : "warning ") + name + "(" + desc + ")";
        }
        return "未知";
    }

    /**
     * 构造最小可用的 TLS1.2/1.3 ClientHello：带 SNI、支持的版本、套件，并附加 ECH 扩展（0xfe0d）。
     * ECH 内容用占位（type=outer(1) + config_id=0 + 空 enc/payload），足以观察服务端的处理方式。
     */
    private static byte[] clientHello(String sni, boolean withEch) {
        byte[] sniBytes = sni.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] sniBody = concat(u16(sniBytes.length + 3), new byte[]{0}, u16(sniBytes.length), sniBytes);
        byte[] sniExt = concat(u16(0x0000), u16(sniBody.length), sniBody);

        byte[] alpnList = concat(new byte[]{2, 'h', '2'}, new byte[]{8, 'h', 't', 't', 'p', '/', '1', '.', '1'});
        byte[] alpnBody = concat(u16(alpnList.length), alpnList);
        byte[] alpnExt = concat(u16(0x0010), u16(alpnBody.length), alpnBody);

        // 只声明 TLS1.3（否则服务端会按 1.2 处理，ECH 语义不同）
        byte[] verBody = new byte[]{2, 0x03, 0x04};
        byte[] verExt = concat(u16(0x002b), u16(verBody.length), verBody);

        // supported_groups: x25519(0x001d) + secp256r1(0x0017)
        byte[] groupsBody = concat(u16(4), new byte[]{0x00, 0x1d, 0x00, 0x17});
        byte[] groupsExt = concat(u16(0x000a), u16(groupsBody.length), groupsBody);

        // key_share: 一个 x25519 公钥（真实生成，保证服务端能回 ServerHello）
        byte[] pub = x25519PublicKey();
        byte[] shareEntry = concat(new byte[]{0x00, 0x1d}, u16(pub.length), pub);
        byte[] shareBody = concat(u16(shareEntry.length), shareEntry);
        byte[] shareExt = concat(u16(0x0033), u16(shareBody.length), shareBody);

        // signature_algorithms: rsa_pss_rsae_sha256 / ecdsa_secp256r1_sha256 / rsa_pkcs1_sha256
        byte[] sigList = new byte[]{0x08, 0x04, 0x04, 0x03, 0x04, 0x01};
        byte[] sigBody = concat(u16(sigList.length), sigList);
        byte[] sigExt = concat(u16(0x000d), u16(sigBody.length), sigBody);

        byte[] ext = concat(sniExt, alpnExt, verExt, groupsExt, shareExt, sigExt);
        if (withEch) {
            // ECH: type=outer(0x01) + config_id + enc_len(0) + payload_len(0)
            byte[] echBody = new byte[]{0x01, 0x00, 0x00, 0x00, 0x00, 0x00};
            ext = concat(ext, u16(0xfe0d), u16(echBody.length), echBody);
        }

        byte[] suitesList = new byte[]{0x13, 0x01, 0x13, 0x02, (byte) 0xc0, 0x2f};
        byte[] cipherSuites = concat(u16(suitesList.length), suitesList);

        byte[] body = concat(
                new byte[]{0x03, 0x03},
                random(32),
                new byte[]{0},
                cipherSuites,
                new byte[]{1, 0},
                u16(ext.length), ext);
        byte[] handshake = concat(new byte[]{0x01}, u24(body.length), body);
        return concat(new byte[]{0x16, 0x03, 0x01}, u16(handshake.length), handshake);
    }

    /** 生成一对 X25519 密钥并返回 32 字节裸公钥（只用于让服务端完成 key_share 校验）。 */
    private static byte[] x25519PublicKey() {
        try {
            java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("X25519");
            java.security.KeyPair kp = g.generateKeyPair();
            byte[] raw = kp.getPublic().getEncoded();      // X.509 包装，末尾 32 字节是 u 坐标
            byte[] out = new byte[32];
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
            return out;
        } catch (Exception e) {
            return random(32);                              // 退化：随机值（服务端会拒绝，但我们仍能观察响应类型）
        }
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new java.util.Random().nextBytes(b);
        return b;
    }

    private static int readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) break;
            off += n;
        }
        return off;
    }

    private static byte[] u16(int v) {
        return new byte[]{(byte) (v >> 8), (byte) v};
    }

    private static byte[] u24(int v) {
        return new byte[]{(byte) (v >> 16), (byte) (v >> 8), (byte) v};
    }

    private static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    private static int parseInt(String s, int def) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    @Override
    protected List<String> describe(Map<String, String> args) {
        Map<String, String> a = new LinkedHashMap<>(args);
        return List.of(
                "目标：" + a.getOrDefault("host", "127.0.0.1") + ":" + a.getOrDefault("port", "443"),
                "外层 SNI：" + a.getOrDefault("sni", "example.test"),
                "做法：差分探测 —— 先发普通 ClientHello 确认是 TLS 端点，再发带 ECH(0xfe0d) 的版本对比",
                "判读：plain 失败 → 非 TLS；ech 回 ServerHello+0xfe0d → 支持；missing/unsupported_extension → 解析但缺配置；其它 alert → 不支持",
                "只做首轮握手，不发应用数据、不建立会话");
    }
}
