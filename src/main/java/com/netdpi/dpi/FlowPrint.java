package com.netdpi.dpi;

import com.netdpi.decode.PacketRecord;

import com.netdpi.util.SipHash;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 统一指纹：JA4（如果这个流有 TLS 握手）+ TCP 选项/窗口/TTL 一起做一次哈希。
 *
 * <p>思路与 nDPI 5.x 的 "unified fingerprint" 一致：单纯 JA4 可以被逐字节伪造，
 * 而 TCP/IP 栈的选项顺序、MSS、窗口扩大因子、初始窗口、TTL 由操作系统实现决定，
 * 两者组合后，同一台机器上的浏览器/工具会形成稳定且更难伪装的标识。
 *
 * <p>输出形如 {@code u:9f3c1a77b0d24e56}（16 位十六进制），前缀 {@code u:} 表示 unified，
 * {@code t:} 表示只有 TCP 侧的那份。
 *
 * <p>性能：指纹只用于展示与聚类，用带密钥的 SipHash-2-4（每进程随机密钥）而不是 SHA-256
 * （原来每个报文都要 {@code MessageDigest.getInstance} + 拼串，实测把吞吐拉低了约 17%）；
 * SipHash 又不像 FNV 那样可被离线构造碰撞。另外按「流 + 相关字段」缓存，同一流的后续报文直接命中。
 */
public final class FlowPrint {

    private FlowPrint() {
    }

    /** 一次算出的两个指纹（避免对同一包重复拼串与哈希）。 */
    public record Prints(String unified, String tcp) {
    }

    private static final int MAX_CACHE = 4096;

    private record Entry(long variant, Prints prints) {
    }

    private static final ConcurrentHashMap<String, Entry> CACHE = new ConcurrentHashMap<>();

    public static Prints of(PacketRecord r) {
        if (r == null || !"TCP".equals(r.proto)) return new Prints("", "");
        Object ja4Obj = r.dpi.get("tls.ja4");
        Object ja3Obj = r.dpi.get("tls.ja3");
        long variant = 17;
        variant = variant * 31 + nz(r.tcpOpt).hashCode();
        variant = variant * 31 + r.mss;
        variant = variant * 31 + r.window;
        variant = variant * 31 + r.ttl;
        variant = variant * 31 + r.tcpHeaderLen;
        variant = variant * 31 + (ja4Obj == null ? 0 : ja4Obj.hashCode());
        variant = variant * 31 + (ja3Obj == null ? 0 : ja3Obj.hashCode());
        String key = r.flowKey == null ? "" : r.flowKey;
        Entry e = CACHE.get(key);
        if (e != null && e.variant() == variant) return e.prints();

        String tcpSig = "opt=" + nz(r.tcpOpt) + ";mss=" + r.mss + ";win=" + r.window + ";ttl=" + r.ttl;
        String unifiedSig = "ja4=" + str(ja4Obj) + ";ja3=" + str(ja3Obj)
                + ";" + tcpSig + ";thl=" + r.tcpHeaderLen;
        Prints p = new Prints("u:" + hex16(digest(unifiedSig)), "t:" + hex16(digest(tcpSig)));
        if (CACHE.size() >= MAX_CACHE) CACHE.clear();   // 长跑时别让旧流把表占满（新流会重新计算）
        CACHE.put(key, new Entry(variant, p));
        return p;
    }

    /** 只取统一指纹。 */
    public static String unified(PacketRecord r) {
        return of(r).unified();
    }

    /** 只取 TCP 侧指纹（不含 TLS），用于对比"同一台机器换了客户端"。 */
    public static String tcpOnly(PacketRecord r) {
        return of(r).tcp();
    }

    /** 缓存命中率与规模，供统计/自检观察。 */
    public static int cacheSize() {
        return CACHE.size();
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    /**
     * 带密钥的 SipHash-2-4：每进程随机密钥，攻击者无法离线构造碰撞；
     * 比 SHA-256 快一个量级，又不像 FNV 那样可被逐字节凑出同值。
     */
    private static final SipHash SIP = SipHash.random();

    private static long digest(String s) {
        return SIP.hash(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String hex16(long v) {
        char[] out = new char[16];
        for (int i = 0; i < 16; i++) {
            out[15 - i] = Character.forDigit((int) ((v >>> (i * 4)) & 0xf), 16);
        }
        return new String(out);
    }
}
