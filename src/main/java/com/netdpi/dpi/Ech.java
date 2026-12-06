package com.netdpi.dpi;

import com.netdpi.crypto.Hpke;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * ECH（Encrypted Client Hello，draft-ietf-tls-esni-18 / RFC 9180 HPKE）的客户端侧实现。
 *
 * <p>只做"确认一次 ECH 是否被服务端接受"所需的部分：
 * <ol>
 *   <li>解析 ECHConfigList（来自 DNS HTTPS 记录或手工粘贴的 base64）</li>
 *   <li>按规范构造 ClientHelloInner（含内层 ECH 扩展）并编码为 EncodedClientHelloInner</li>
 *   <li>用 HPKE base 模式封装，得到 enc 与 payload</li>
 *   <li>把 payload 放进 ClientHelloOuter 的 encrypted_client_hello 扩展</li>
 * </ol>
 * 另外提供 {@link #unseal} 作为"服务端视角"的解封，用于离线自检（证明组装与加密都正确）。
 */
public final class Ech {

    public static final int EXT_ECH = 0xfe0d;

    private Ech() {
    }

    /** 一条 ECHConfig。 */
    public record Config(int version, int configId, int kemId, byte[] publicKey,
                         int kdfId, int aeadId, int maxNameLength, String publicName, byte[] raw) {
    }

    /** 解析 ECHConfigList（已 base64 解码后的字节）；返回第一条受支持的配置。 */
    public static Config parseList(byte[] list) {
        if (list == null || list.length < 4) return null;
        int totalLen = u16(list, 0);
        int off = 2;
        int end = Math.min(list.length, 2 + totalLen);
        while (off + 4 <= end) {
            int version = u16(list, off);
            int len = u16(list, off + 2);
            if (off + 4 + len > end) break;
            byte[] raw = Arrays.copyOfRange(list, off, off + 4 + len);
            if (version == EXT_ECH) {
                Config c = parseOne(raw);
                if (c != null) return c;
            }
            off += 4 + len;
        }
        return null;
    }

    private static Config parseOne(byte[] raw) {
        try {
            int off = 4;                                   // 跳过 version + length
            int configId = raw[off++] & 0xff;
            int kemId = u16(raw, off); off += 2;
            int pkLen = u16(raw, off); off += 2;
            byte[] pub = Arrays.copyOfRange(raw, off, off + pkLen); off += pkLen;
            int suitesLen = u16(raw, off); off += 2;
            int kdfId = 0, aeadId = 0;
            if (suitesLen >= 4) {
                kdfId = u16(raw, off);
                aeadId = u16(raw, off + 2);
            }
            off += suitesLen;
            int maxName = raw[off++] & 0xff;
            int nameLen = raw[off++] & 0xff;
            String publicName = new String(raw, off, nameLen, StandardCharsets.US_ASCII);
            return new Config(EXT_ECH, configId, kemId, pub, kdfId, aeadId, maxName, publicName, raw);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** 组装好的外层报文：完整 TLS 记录 + 关键中间值（便于自检与日志）。 */
    public record Outer(byte[] record, byte[] aad, byte[] inner, byte[] enc, byte[] ct, byte[] info) {
    }

    /**
     * 构造带 ECH 的 ClientHelloOuter。
     *
     * @param cfg        服务端配置
     * @param realSni    真实目标名（只出现在加密的内层）
     * @param outerName  外层 SNI（一般用 config.public_name）
     */
    public static Outer build(Config cfg, String realSni, String outerName) throws Exception {
        byte[] sessionId = new byte[]{};
        byte[] innerBody = clientHelloBody(realSni, sessionId, true);
        // EncodedClientHelloInner = ClientHello(不带 4 字节握手头) + 零填充
        int pad = (128 - (innerBody.length % 128)) % 128;
        byte[] encodedInner = new byte[innerBody.length + pad];
        System.arraycopy(innerBody, 0, encodedInner, 0, innerBody.length);

        // 同一份外层 ClientHello：先放全零 payload 作为 AAD，封好后原地回填，保证 random 与长度完全一致
        int encLen = 32;                                   // X25519 封装公钥固定 32 字节
        int ctLen = encodedInner.length + 16;              // AES-GCM 密文 = 明文 + tag(16)
        byte[] outerBody = clientHelloBodyWithEch(outerName, sessionId, cfg, new byte[encLen], ctLen);
        byte[] aad = outerBody.clone();

        byte[] info = Hpke.concat("tls ech".getBytes(StandardCharsets.US_ASCII), new byte[]{0}, cfg.raw());
        Hpke.Sealed sealed = Hpke.seal(cfg.publicKey(), info, encodedInner, aad);

        byte[] payload = echOuterPayload(cfg, sealed.enc(), sealed.ct());
        int at = indexOfExtensionPayload(outerBody, EXT_ECH);
        System.arraycopy(payload, 0, outerBody, at, payload.length);

        return new Outer(record(outerBody), aad, encodedInner, sealed.enc(), sealed.ct(), info);
    }

    /** 服务端视角解封（自检用）：从 ClientHelloOuter 里取出 enc/payload 并解密出内层。 */
    public static byte[] unseal(byte[] skR, byte[] outerBody, Config cfg) throws Exception {
        int extPayload = indexOfExtensionPayload(outerBody, EXT_ECH);
        if (extPayload < 0) throw new IllegalStateException("外层没有 ECH 扩展");
        int p = extPayload;
        if ((outerBody[p] & 0xff) != 0) throw new IllegalStateException("不是 outer 变体");
        p += 1 + 4;                          // type + cipher_suite
        int configId = outerBody[p] & 0xff;
        p += 1;
        int encLen = u16(outerBody, p); p += 2;
        byte[] enc = Arrays.copyOfRange(outerBody, p, p + encLen); p += encLen;
        int ctLen = u16(outerBody, p); p += 2;
        byte[] ct = Arrays.copyOfRange(outerBody, p, p + ctLen);
        if (configId != cfg.configId()) throw new IllegalStateException("config_id 不匹配");

        byte[] zeros = outerBody.clone();
        Arrays.fill(zeros, extPayload, extPayload + 1 + 4 + 1 + 2 + encLen + 2 + ctLen, (byte) 0);
        byte[] info = Hpke.concat("tls ech".getBytes(StandardCharsets.US_ASCII), new byte[]{0}, cfg.raw());
        return Hpke.open(skR, enc, ct, info, zeros);
    }

    // ---------------------------------------------------------------- ClientHello 组装

    private static byte[] clientHelloBody(String sni, byte[] sessionId, boolean withInnerEch) {
        byte[] exts = exts(sni, sessionId, withInnerEch, null, -1, 0);
        return helloBody(sessionId, exts);
    }

    private static byte[] clientHelloBodyWithEch(String sni, byte[] sessionId, Config cfg,
                                                 byte[] enc, int ctLen) {
        byte[] exts = exts(sni, sessionId, false, cfg, enc == null ? 0 : enc.length, ctLen);
        return helloBody(sessionId, exts);
    }

    private static byte[] helloBody(byte[] sessionId, byte[] exts) {
        byte[] suitesList = new byte[]{0x13, 0x01, 0x13, 0x02, (byte) 0xc0, 0x2f};
        byte[] suites = Hpke.concat(u16(suitesList.length), suitesList);
        return Hpke.concat(
                new byte[]{0x03, 0x03},
                random(32),
                new byte[]{(byte) sessionId.length}, sessionId,
                suites,
                new byte[]{1, 0},
                u16(exts.length), exts);
    }

    private static byte[] exts(String sni, byte[] sessionId, boolean inner, Config cfg, int encLen, int ctLen) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // SNI
        byte[] name = sni.getBytes(StandardCharsets.US_ASCII);
        byte[] sniBody = Hpke.concat(u16(name.length + 3), new byte[]{0}, u16(name.length), name);
        writeExt(out, 0x0000, sniBody);
        // ALPN
        byte[] alpnList = Hpke.concat(new byte[]{2, 'h', '2'});
        writeExt(out, 0x0010, Hpke.concat(u16(alpnList.length), alpnList));
        // supported_versions: 1.3
        writeExt(out, 0x002b, new byte[]{2, 0x03, 0x04});
        // supported_groups + key_share(x25519)
        writeExt(out, 0x000a, Hpke.concat(u16(2), new byte[]{0x00, 0x1d}));
        byte[] pub = x25519Pub();
        writeExt(out, 0x0033, Hpke.concat(u16(36), new byte[]{0x00, 0x1d}, u16(32), pub));
        // signature_algorithms
        writeExt(out, 0x000d, Hpke.concat(u16(4), new byte[]{0x08, 0x04, 0x04, 0x03}));
        // ECH
        if (inner) {
            writeExt(out, EXT_ECH, new byte[]{0x01});          // inner 变体，空
        } else if (cfg != null) {
            writeExt(out, EXT_ECH, echOuterPayloadZero(cfg, encLen, ctLen));
        }
        return out.toByteArray();
    }

    /** 外层 ECH payload 的零占位：规范要求 AAD 里 payload 内容全零，长度与真实 payload 相同。 */
    private static byte[] echOuterPayloadZero(Config cfg, int encLen, int ctLen) {
        return new byte[1 + 4 + 1 + 2 + encLen + 2 + ctLen];
    }

    private static byte[] echOuterPayload(Config cfg, byte[] enc, byte[] ct) {
        return Hpke.concat(new byte[]{0x00},
                u16(cfg.kdfId()), u16(cfg.aeadId()),
                new byte[]{(byte) cfg.configId()},
                u16(enc.length), enc,
                u16(ct.length), ct);
    }

    private static void writeExt(ByteArrayOutputStream out, int type, byte[] body) {
        out.writeBytes(u16(type));
        out.writeBytes(u16(body.length));
        out.writeBytes(body);
    }

    /** 定位 ECH 扩展 payload 的起始下标（在 ClientHello body 内）。 */
    private static int indexOfExtensionPayload(byte[] body, int extType) {
        int off = 2 + 32;                                  // legacy_version + random
        int sidLen = body[off++] & 0xff;
        off += sidLen;
        int csLen = u16(body, off); off += 2 + csLen;
        int compLen = body[off++] & 0xff;
        off += compLen;
        int extLen = u16(body, off); off += 2;
        int end = Math.min(body.length, off + extLen);
        while (off + 4 <= end) {
            int t = u16(body, off);
            int l = u16(body, off + 2);
            if (t == extType) return off + 4;
            off += 4 + l;
        }
        return -1;
    }

    private static byte[] record(byte[] body) {
        byte[] hs = Hpke.concat(new byte[]{0x01}, u24(body.length), body);
        return Hpke.concat(new byte[]{0x16, 0x03, 0x01}, u16(hs.length), hs);
    }

    private static byte[] x25519Pub() {
        try {
            return Hpke.rawPublic(Hpke.generateX25519().getPublic());
        } catch (Exception e) {
            return random(32);
        }
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        new java.security.SecureRandom().nextBytes(b);
        return b;
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xff) << 8) | (b[off + 1] & 0xff);
    }

    private static byte[] u16(int v) {
        return new byte[]{(byte) (v >> 8), (byte) v};
    }

    private static byte[] u24(int v) {
        return new byte[]{(byte) (v >> 16), (byte) (v >> 8), (byte) v};
    }

    /** 从内层 ClientHello 里读出 SNI（自检用）。 */
    public static String sniOf(byte[] innerBody) {
        int off = 2 + 32;
        int sidLen = innerBody[off++] & 0xff;
        off += sidLen;
        int csLen = u16(innerBody, off); off += 2 + csLen;
        int compLen = innerBody[off++] & 0xff;
        off += compLen;
        int extLen = u16(innerBody, off); off += 2;
        int end = Math.min(innerBody.length, off + extLen);
        while (off + 4 <= end) {
            int t = u16(innerBody, off);
            int l = u16(innerBody, off + 2);
            int p = off + 4;
            if (t == 0x0000 && l > 5) {
                int nameLen = u16(innerBody, p + 3);
                return new String(innerBody, p + 5, nameLen, StandardCharsets.US_ASCII);
            }
            off += 4 + l;
        }
        return "";
    }
}
