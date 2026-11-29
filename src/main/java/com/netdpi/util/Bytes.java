package com.netdpi.util;

/** 字节与文本之间的底层工具：十六进制、IPv4/IPv6、MAC、Printable、熵、模式查找。 */
public final class Bytes {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private Bytes() {
    }

    public static String hex(byte[] b) {
        return hex(b, 0, b.length);
    }

    public static String hex(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder(len * 2);
        for (int i = 0; i < len; i++) {
            int v = b[off + i] & 0xff;
            sb.append(HEX[v >>> 4]).append(HEX[v & 0x0f]);
        }
        return sb.toString();
    }

    /** 可打印字符保留，其余替换为 '.'，用于载荷预览。 */
    public static String ascii(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            int v = b[off + i] & 0xff;
            sb.append(v >= 32 && v < 127 ? (char) v : '.');
        }
        return sb.toString();
    }

    public static int u8(byte[] b, int i) {
        return b[i] & 0xff;
    }

    public static int u16(byte[] b, int i) {
        return ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
    }

    public static int u16le(byte[] b, int i) {
        return ((b[i + 1] & 0xff) << 8) | (b[i] & 0xff);
    }

    public static long u32(byte[] b, int i) {
        return ((long) (b[i] & 0xff) << 24) | ((long) (b[i + 1] & 0xff) << 16)
                | ((long) (b[i + 2] & 0xff) << 8) | (long) (b[i + 3] & 0xff);
    }

    public static long u32le(byte[] b, int i) {
        return ((long) (b[i + 3] & 0xff) << 24) | ((long) (b[i + 2] & 0xff) << 16)
                | ((long) (b[i + 1] & 0xff) << 8) | (long) (b[i] & 0xff);
    }

    public static String ip4(byte[] b, int off) {
        return (b[off] & 0xff) + "." + (b[off + 1] & 0xff) + "." + (b[off + 2] & 0xff) + "." + (b[off + 3] & 0xff);
    }

    public static String ip6(byte[] b, int off) {
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) {
            g[i] = u16(b, off + i * 2);
        }
        // 找出最长的连续 0 段用于 :: 压缩
        int bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (g[i] == 0) {
                if (curStart < 0) {
                    curStart = i;
                    curLen = 0;
                }
                curLen++;
                if (curLen > bestLen) {
                    bestLen = curLen;
                    bestStart = curStart;
                }
            } else {
                curStart = -1;
                curLen = 0;
            }
        }
        StringBuilder sb = new StringBuilder();
        if (bestLen < 2) {
            for (int i = 0; i < 8; i++) {
                if (i > 0) sb.append(':');
                sb.append(Integer.toHexString(g[i]));
            }
            return sb.toString();
        }
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') sb.append(':');
            sb.append(Integer.toHexString(g[i]));
        }
        return sb.toString();
    }

    public static String mac(byte[] b, int off) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(':');
            int v = b[off + i] & 0xff;
            sb.append(HEX[v >>> 4]).append(HEX[v & 0x0f]);
        }
        return sb.toString();
    }

    /** 香农熵（bit/byte），用于识别 DNS 隧道 / 加密载荷。 */
    public static double entropy(byte[] b, int off, int len) {
        if (len <= 0) return 0;
        int[] f = new int[256];
        for (int i = 0; i < len; i++) f[b[off + i] & 0xff]++;
        double e = 0;
        for (int c : f) {
            if (c == 0) continue;
            double p = (double) c / len;
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    public static boolean anyByte(byte[] b, int off, int len, int... allowed) {
        for (int i = 0; i < len; i++) {
            int v = b[off + i] & 0xff;
            boolean hit = false;
            for (int a : allowed) if (a == v) { hit = true; break; }
            if (!hit) return false;
        }
        return true;
    }

    public static String humanBytes(long v) {
        if (v < 1024) return v + " B";
        double d = v;
        String[] u = {"KB", "MB", "GB", "TB"};
        int i = -1;
        while (d >= 1024 && i < u.length - 1) {
            d /= 1024;
            i++;
        }
        return String.format("%.2f %s", d, u[i]);
    }
}
