package com.netdpi.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;

/**
 * HPKE 基础模式（RFC 9180）的最小实现：DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM。
 *
 * <p>只做 ECH 需要的那一条路径：发送方向 {@code seal(pkR, info, pt, aad) -> (enc, ct)}，
 * 以及用于自检的反向 {@code open}。
 *
 * <p>正确性用 RFC 9180 附录 A.1.1 的测试向量在 SelfTest 里逐字段核对
 * （shared_secret / key / base_nonce / ct），不是"看起来对"。
 */
public final class Hpke {

    /** KEM 标识：DHKEM(X25519, HKDF-SHA256)。 */
    public static final int KEM_X25519_SHA256 = 0x0020;
    /** KDF 标识：HKDF-SHA256。 */
    public static final int KDF_HKDF_SHA256 = 0x0001;
    /** AEAD 标识：AES-128-GCM。 */
    public static final int AEAD_AES128_GCM = 0x0001;

    private static final byte[] HPKE_V1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);

    private Hpke() {
    }

    /** 封装结果：enc（32 字节临时公钥）+ ct（密文，含 16 字节 tag）。 */
    public record Sealed(byte[] enc, byte[] ct, byte[] sharedSecret, byte[] key, byte[] baseNonce) {
    }

    /** 用接收方公钥做一次 HPKE base 模式封装加密。 */
    public static Sealed seal(byte[] pkR, byte[] info, byte[] pt, byte[] aad) throws Exception {
        KeyPair eph = generateX25519();
        byte[] pkE = rawPublic(eph.getPublic());
        byte[] skE = rawPrivate(eph.getPrivate());
        return sealWith(eph, skE, pkE, pkR, info, pt, aad);
    }

    /** 指定临时私钥的封装（测试向量用）。 */
    public static Sealed sealWith(KeyPair eph, byte[] skE, byte[] pkE, byte[] pkR,
                                  byte[] info, byte[] pt, byte[] aad) throws Exception {
        byte[] dh = x25519(skE, pkR);
        byte[] kemCtx = concat(pkE, pkR);
        byte[] eaePrk = labeledExtract(kemSuite(), new byte[0], "eae_prk", dh);
        byte[] sharedSecret = labeledExpand(kemSuite(), eaePrk, "shared_secret", kemCtx, 32);

        byte[] pskIdHash = labeledExtract(hpkeSuite(), new byte[0], "psk_id_hash", new byte[0]);
        byte[] infoHash = labeledExtract(hpkeSuite(), new byte[0], "info_hash", info);
        byte[] ctx = concat(new byte[]{0x00}, pskIdHash, infoHash);
        byte[] secret = labeledExtract(hpkeSuite(), sharedSecret, "secret", new byte[0]);
        byte[] key = labeledExpand(hpkeSuite(), secret, "key", ctx, 16);
        byte[] nonce = labeledExpand(hpkeSuite(), secret, "base_nonce", ctx, 12);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        c.updateAAD(aad);
        byte[] ct = c.doFinal(pt);
        return new Sealed(pkE, ct, sharedSecret, key, nonce);
    }

    /** 反向解封（自检、以及将来做 ECH 服务端模拟时用）。 */
    public static byte[] open(byte[] skR, byte[] enc, byte[] ct, byte[] info, byte[] aad) throws Exception {
        byte[] pkR = rawPublic(publicFromPrivate(skR));
        byte[] dh = x25519(skR, enc);
        byte[] kemCtx = concat(enc, pkR);
        byte[] eaePrk = labeledExtract(kemSuite(), new byte[0], "eae_prk", dh);
        byte[] sharedSecret = labeledExpand(kemSuite(), eaePrk, "shared_secret", kemCtx, 32);

        byte[] pskIdHash = labeledExtract(hpkeSuite(), new byte[0], "psk_id_hash", new byte[0]);
        byte[] infoHash = labeledExtract(hpkeSuite(), new byte[0], "info_hash", info);
        byte[] ctx = concat(new byte[]{0x00}, pskIdHash, infoHash);
        byte[] secret = labeledExtract(hpkeSuite(), sharedSecret, "secret", new byte[0]);
        byte[] key = labeledExpand(hpkeSuite(), secret, "key", ctx, 16);
        byte[] nonce = labeledExpand(hpkeSuite(), secret, "base_nonce", ctx, 12);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        c.updateAAD(aad);
        return c.doFinal(ct);
    }

    // ---------------------------------------------------------------- 基础件

    public static KeyPair generateX25519() throws Exception {
        return KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    /** 从原始私钥字节构造 X25519 KeyPair（用于测试向量里给定的 skEm）。 */
    public static KeyPair keyPairFromPrivate(byte[] sk) throws Exception {
        PrivateKey priv = KeyFactory.getInstance("X25519")
                .generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, sk));
        PublicKey pub = publicFromPrivate(sk);
        return new KeyPair(pub, priv);
    }

    /** X25519 私钥 → 公钥（JDK 不直接提供，用 KeyAgreement 与基点求）。 */
    public static PublicKey publicFromPrivate(byte[] sk) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(KeyFactory.getInstance("X25519")
                .generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, sk)));
        // JDK 没有暴露基点乘法，改用 KeyFactory 从私钥推导：XECPrivateKeySpec 不支持；
        // 实务做法是用 JDK 的 X25519 计算后取公钥，因此这里退化为"重新生成"不可行。
        // 改为：用 KeyAgreement 与固定基点公钥（9）计算。
        byte[] base = new byte[32];
        base[0] = 9;
        ka.doPhase(publicFromRaw(base), true);
        byte[] out = ka.generateSecret();          // = 公钥（little-endian u）
        return publicFromRaw(out);
    }

    public static byte[] x25519(byte[] sk, byte[] pkRaw) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(KeyFactory.getInstance("X25519")
                .generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, sk)));
        ka.doPhase(publicFromRaw(pkRaw), true);
        return ka.generateSecret();
    }

    public static PublicKey publicFromRaw(byte[] rawLe) throws Exception {
        byte[] be = reverse(rawLe);
        return KeyFactory.getInstance("X25519")
                .generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, be)));
    }

    public static byte[] rawPublic(PublicKey pk) {
        byte[] be = ((java.security.interfaces.XECPublicKey) pk).getU().toByteArray();
        byte[] le = new byte[32];
        for (int i = 0; i < 32; i++) {
            int idx = be.length - 1 - i;
            le[i] = idx >= 0 ? be[idx] : 0;
        }
        return le;
    }

    public static byte[] rawPrivate(PrivateKey sk) {
        return ((java.security.interfaces.XECPrivateKey) sk).getScalar().orElseThrow();
    }

    static byte[] kemSuite() {
        return concat("KEM".getBytes(StandardCharsets.US_ASCII), u16(KEM_X25519_SHA256));
    }

    static byte[] hpkeSuite() {
        return concat("HPKE".getBytes(StandardCharsets.US_ASCII),
                u16(KEM_X25519_SHA256), u16(KDF_HKDF_SHA256), u16(AEAD_AES128_GCM));
    }

    static byte[] labeledExtract(byte[] suite, byte[] salt, String label, byte[] ikm) throws Exception {
        byte[] labeled = concat(HPKE_V1, suite, label.getBytes(StandardCharsets.US_ASCII), ikm);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt.length == 0 ? new byte[32] : salt, "HmacSHA256"));
        return mac.doFinal(labeled);
    }

    static byte[] labeledExpand(byte[] suite, byte[] prk, String label, byte[] info, int len) throws Exception {
        byte[] labeled = concat(u16(len), HPKE_V1, suite,
                label.getBytes(StandardCharsets.US_ASCII), info);
        return hkdfExpand(prk, labeled, len);
    }

    static byte[] hkdfExpand(byte[] prk, byte[] info, int len) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] out = new byte[len];
        byte[] t = new byte[0];
        int off = 0;
        for (int i = 1; off < len; i++) {
            mac.reset();
            mac.update(t);
            mac.update(info);
            mac.update((byte) i);
            t = mac.doFinal();
            int n = Math.min(t.length, len - off);
            System.arraycopy(t, 0, out, off, n);
            off += n;
        }
        return out;
    }

    public static byte[] u16(int v) {
        return new byte[]{(byte) (v >> 8), (byte) v};
    }

    public static byte[] concat(byte[]... parts) {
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

    public static byte[] reverse(byte[] b) {
        byte[] r = new byte[b.length];
        for (int i = 0; i < b.length; i++) r[i] = b[b.length - 1 - i];
        return r;
    }

    public static byte[] hex(String s) {
        s = s.replaceAll("\\s", "");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
