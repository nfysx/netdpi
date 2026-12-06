package com.netdpi.util;

/**
 * SipHash-2-4（Aumasson & Bernstein）：带密钥的 64 位短哈希。
 *
 * <p>用来给"指纹/键值"这类展示型标识算哈希：比 FNV 抗碰撞（密钥每进程随机，
 * 攻击者无法离线构造碰撞），又比 SHA-256 快一个量级，不需要每包创建 MessageDigest。
 *
 * <p>参考实现逐轮展开；附带 {@link #selfTest()} 用标准测试向量自检。
 */
public final class SipHash {

    private final long k0;
    private final long k1;

    public SipHash(long k0, long k1) {
        this.k0 = k0;
        this.k1 = k1;
    }

    /** 随机密钥（每进程一份，不需要持久化）。 */
    public static SipHash random() {
        java.security.SecureRandom r = new java.security.SecureRandom();
        return new SipHash(r.nextLong(), r.nextLong());
    }

    public long hash(byte[] in) {
        long v0 = 0x736f6d6570736575L ^ k0;
        long v1 = 0x646f72616e646f6dL ^ k1;
        long v2 = 0x6c7967656e657261L ^ k0;
        long v3 = 0x7465646279746573L ^ k1;

        int len = in.length;
        int tail = len - (len & 7);
        for (int i = 0; i < tail; i += 8) {
            long m = readLongLE(in, i);
            v3 ^= m;
            long[] s = round(v0, v1, v2, v3, 2);
            v0 = s[0]; v1 = s[1]; v2 = s[2]; v3 = s[3];
            v0 ^= m;
        }

        long b = ((long) len) << 56;
        for (int i = len - 1; i >= tail; i--) {
            b |= (in[i] & 0xffL) << (8 * (i - tail));
        }
        v3 ^= b;
        long[] s = round(v0, v1, v2, v3, 2);
        v0 = s[0]; v1 = s[1]; v2 = s[2]; v3 = s[3];
        v0 ^= b;

        v2 ^= 0xff;
        s = round(v0, v1, v2, v3, 4);
        return s[0] ^ s[1] ^ s[2] ^ s[3];
    }

    private static long[] round(long v0, long v1, long v2, long v3, int times) {
        for (int i = 0; i < times; i++) {
            v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32);
            v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2;
            v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0;
            v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
        }
        return new long[]{v0, v1, v2, v3};
    }

    private static long readLongLE(byte[] in, int off) {
        return (in[off] & 0xffL)
                | ((in[off + 1] & 0xffL) << 8)
                | ((in[off + 2] & 0xffL) << 16)
                | ((in[off + 3] & 0xffL) << 24)
                | ((in[off + 4] & 0xffL) << 32)
                | ((in[off + 5] & 0xffL) << 40)
                | ((in[off + 6] & 0xffL) << 48)
                | ((in[off + 7] & 0xffL) << 56);
    }

    public static String hex16(long v) {
        char[] out = new char[16];
        for (int i = 0; i < 16; i++) {
            out[15 - i] = Character.forDigit((int) ((v >>> (i * 4)) & 0xf), 16);
        }
        return new String(out);
    }

    /** 标准向量：key=000102...0f，空串应得 726fdb47dd0e0e31；0x00 应得 74f839c593dc67fd。 */
    public static boolean selfTest() {
        SipHash s = new SipHash(0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        boolean a = s.hash(new byte[0]) == 0x726fdb47dd0e0e31L;
        boolean b = s.hash(new byte[]{0}) == 0x74f839c593dc67fdL;
        return a && b;
    }
}
