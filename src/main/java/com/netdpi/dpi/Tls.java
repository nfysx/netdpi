package com.netdpi.dpi;

import com.netdpi.util.Bytes;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * TLS 记录层 / 握手层解析（DPI 核心）。
 *
 * 除 SNI / ALPN / 版本外，额外提取"加密流量识别"需要的指纹特征：
 *  - JA3：版本,套件,扩展,曲线,点格式 的 MD5（老式指纹，生态最广）
 *  - JA4：t13d1516h2_<排序套件哈希>_<排序扩展+签名算法哈希>（FoxIO 规范，抗随机化更好）
 *  - ECH / ESNI 扩展（0xfe0d / 0xffce）：遇到即说明客户端试图隐藏 SNI
 *  - ClientHello 记录分片：握手长度大于单条记录容量时置位（常见于规避型代理）
 *  - GREASE 值、扩展顺序、会话票据、套件数量
 */
public final class Tls {

    public static final class Info {
        public int recordLen;
        public int handshakeType = -1;
        public String handshake = "";
        public String clientVersion = "";
        public String sni = "";
        public String negotiatedVersion = "";
        public final List<String> alpn = new ArrayList<>();
        public final List<String> supportedVersions = new ArrayList<>();
        public String ja3 = "";
        public String ja4 = "";
        public String ja4a = "";
        public String ja4b = "";
        public String ja4c = "";
        public String extOrder = "";
        public String sigAlgs = "";
        public final List<Integer> cipherIds = new ArrayList<>();
        public final List<Integer> extIds = new ArrayList<>();
        public final List<Integer> groupIds = new ArrayList<>();
        public int cipherCount;
        public String cipher = "";
        public boolean encrypted;
        public boolean grease;
        public boolean ech;
        public boolean fragmented;
        public int helloLen;
        public String error = "";
    }

    private Tls() {
    }

    public static boolean looksLikeTls(byte[] b, int off, int len) {
        if (len < 6) return false;
        int ct = b[off] & 0xff;
        if (ct != 0x14 && ct != 0x15 && ct != 0x16 && ct != 0x17) return false;
        return (b[off + 1] & 0xff) == 0x03 && (b[off + 2] & 0xff) <= 0x04;
    }

    /** TLS 记录长度（仅看记录头）。 */
    public static int recordLen(byte[] b, int off, int len) {
        if (len < 5) return -1;
        return Bytes.u16(b, off + 3);
    }

    /** GREASE 值：0x0a0a / 0x1a1a / … / 0xfafa，用于避开中间盒对未知值的处理差异。 */
    public static boolean isGrease(int v) {
        return (v & 0x0f0f) == 0x0a0a && ((v >> 8) & 0xff) == (v & 0xff);
    }

    public static String versionName(int v) {
        return switch (v) {
            case 0x0300 -> "SSL3.0";
            case 0x0301 -> "TLS1.0";
            case 0x0302 -> "TLS1.1";
            case 0x0303 -> "TLS1.2";
            case 0x0304 -> "TLS1.3";
            default -> String.format("0x%04x", v);
        };
    }

    private static String shortVersion(int v) {
        return switch (v) {
            case 0x0304 -> "13";
            case 0x0303 -> "12";
            case 0x0302 -> "11";
            case 0x0301 -> "10";
            default -> "00";
        };
    }

    public static Info parse(byte[] b, int off, int len) {
        if (!looksLikeTls(b, off, len)) return null;
        Info i = new Info();
        try {
            i.recordLen = Bytes.u16(b, off + 3);
            int version = Bytes.u16(b, off + 1);
            if ((b[off] & 0xff) != 0x16) {
                i.encrypted = (b[off] & 0xff) == 0x17;
                if (i.encrypted) i.handshake = "ApplicationData";
                return i;
            }
            if (len < 9) {
                i.error = "握手记录过短";
                return i;
            }
            int hs = b[off + 5] & 0xff;
            i.handshakeType = hs;
            i.helloLen = ((b[off + 6] & 0xff) << 16) | ((b[off + 7] & 0xff) << 8) | (b[off + 8] & 0xff);
            // 握手消息跨记录：单条记录装不下 → 分片（规避型代理常用手法）
            i.fragmented = i.helloLen > 0 && 4 + i.helloLen > i.recordLen;
            i.handshake = switch (hs) {
                case 1 -> "ClientHello";
                case 2 -> "ServerHello";
                case 4 -> "NewSessionTicket";
                case 8 -> "EncryptedExtensions";
                case 11 -> "Certificate";
                case 12 -> "ServerKeyExchange";
                case 13 -> "CertificateRequest";
                case 14 -> "ServerHelloDone";
                case 15 -> "CertificateVerify";
                case 16 -> "ClientKeyExchange";
                case 20 -> "Finished";
                default -> "Handshake(" + hs + ")";
            };
            int end = Math.min(off + len, off + 5 + 4 + i.recordLen);
            int p = off + 9;
            if (hs == 1) {
                i.clientVersion = versionName(Bytes.u16(b, p));
                p += 2 + 32;                                  // version + random
                int sid = Bytes.u8(b, p);
                p += 1 + sid;
                int csLen = Bytes.u16(b, p);
                i.cipherCount = csLen / 2;
                p += 2;
                for (int k = 0; k < csLen / 2 && p + 2 <= end; k++) {
                    i.cipherIds.add(Bytes.u16(b, p));
                    p += 2;
                }
                p = off + 9 + 2 + 32 + 1 + sid + 2 + csLen;
                int compLen = Bytes.u8(b, p);
                p += 1 + compLen;
                if (p + 2 <= end) {
                    int extTotal = Bytes.u16(b, p);
                    p += 2;
                    int extEnd = Math.min(end, p + extTotal);
                    while (p + 4 <= extEnd) {
                        int et = Bytes.u16(b, p);
                        int el = Bytes.u16(b, p + 2);
                        int ed = p + 4;
                        if (ed + el > extEnd) break;
                        i.extIds.add(et);
                        if (isGrease(et)) i.grease = true;
                        switch (et) {
                            case 0 -> { // server_name
                                int q = ed;
                                if (el >= 5) {
                                    int listLen = Bytes.u16(b, q);
                                    q += 2;
                                    int stop = Math.min(ed + el, q + listLen);
                                    while (q + 3 <= stop) {
                                        int ntype = Bytes.u8(b, q);
                                        int nlen = Bytes.u16(b, q + 1);
                                        q += 3;
                                        if (q + nlen > stop) break;
                                        if (ntype == 0 && i.sni.isEmpty()) {
                                            i.sni = new String(b, q, nlen, StandardCharsets.ISO_8859_1);
                                        }
                                        q += nlen;
                                    }
                                }
                            }
                            case 16 -> { // ALPN
                                int q = ed;
                                if (el >= 2) {
                                    int listLen = Bytes.u16(b, q);
                                    q += 2;
                                    int stop = Math.min(ed + el, q + listLen);
                                    while (q + 1 <= stop) {
                                        int plen = Bytes.u8(b, q);
                                        q += 1;
                                        if (q + plen > stop) break;
                                        i.alpn.add(new String(b, q, plen, StandardCharsets.ISO_8859_1));
                                        q += plen;
                                    }
                                }
                            }
                            case 35 -> {
                                // session_ticket 扩展：仅占位，当前未使用
                            }
                            case 43 -> { // supported_versions
                                int q = ed;
                                if (el >= 1) {
                                    int listLen = Bytes.u8(b, q);
                                    q += 1;
                                    for (int k = 0; k + 2 <= listLen && q + 2 <= ed + el; k += 2) {
                                        int v = Bytes.u16(b, q);
                                        if (!isGrease(v)) i.supportedVersions.add(versionName(v));
                                        q += 2;
                                    }
                                }
                            }
                            case 0x000d -> { // signature_algorithms
                                int q = ed;
                                List<String> sa = new ArrayList<>();
                                if (el >= 2) {
                                    int listLen = Bytes.u16(b, q);
                                    q += 2;
                                    for (int k = 0; k + 2 <= listLen && q + 2 <= ed + el; k += 2) {
                                        sa.add(String.format("%04x", Bytes.u16(b, q)));
                                        q += 2;
                                    }
                                }
                                i.sigAlgs = String.join(",", sa);
                            }
                            case 10 -> { // supported_groups
                                int q = ed;
                                if (el >= 2) {
                                    int listLen = Bytes.u16(b, q);
                                    q += 2;
                                    for (int k = 0; k + 2 <= listLen && q + 2 <= ed + el; k += 2) {
                                        i.groupIds.add(Bytes.u16(b, q));
                                        q += 2;
                                    }
                                }
                            }
                            case 0xfe0d, 0xffce -> i.ech = true;   // ECH / 旧 ESNI
                            default -> {
                            }
                        }
                        p = ed + el;
                    }
                }
                computeJa3(i);
                computeJa4(i);
            } else if (hs == 2) {
                p += 2 + 32;
                int sid = Bytes.u8(b, p);
                p += 1 + sid;
                if (p + 2 <= end) i.cipher = cipherName(Bytes.u16(b, p));
                p += 3;                                   // cipher(2) + compression(1)
                i.negotiatedVersion = versionName(version);
                if (p + 2 <= end) {
                    int extLen = Bytes.u16(b, p);
                    int q = p + 2;
                    int stop = Math.min(end, q + extLen);
                    while (q + 4 <= stop) {
                        int et = Bytes.u16(b, q);
                        int el = Bytes.u16(b, q + 2);
                        int ed = q + 4;
                        if (ed + el > stop) break;
                        if (et == 43 && el >= 2) {        // supported_versions：TLS1.3 的真实协商版本
                            int v = Bytes.u16(b, ed);
                            if (!isGrease(v)) i.negotiatedVersion = versionName(v);
                        }
                        q = ed + el;
                    }
                }
            } else if (hs == 11) {
                // Certificate：TLS1.3 下证书已加密，这里只记录握手类型
            }
        } catch (RuntimeException e) {
            i.error = "TLS 解析异常: " + e.getClass().getSimpleName();
        }
        return i;
    }

    private static void computeJa3(Info i) {
        StringBuilder sb = new StringBuilder();
        sb.append(i.clientVersion.isEmpty() ? 0 : versionCode(i.clientVersion));
        sb.append(',');
        for (int k = 0; k < i.cipherIds.size(); k++) {
            if (k > 0) sb.append('-');
            sb.append(i.cipherIds.get(k));
        }
        sb.append(',');
        for (int k = 0; k < i.extIds.size(); k++) {
            if (k > 0) sb.append('-');
            sb.append(i.extIds.get(k));
        }
        sb.append(',');
        for (int k = 0; k < i.groupIds.size(); k++) {
            if (k > 0) sb.append('-');
            sb.append(i.groupIds.get(k));
        }
        sb.append(',');
        i.ja3 = md5(sb.toString());
    }

    private static int versionCode(String name) {
        return switch (name) {
            case "TLS1.3" -> 772;
            case "TLS1.2" -> 771;
            case "TLS1.1" -> 770;
            case "TLS1.0" -> 769;
            case "SSL3.0" -> 768;
            default -> 0;
        };
    }

    /** JA4 = a_b_c，规范见 FoxIO：a 为可读头，b/c 为截断 12 位的 SHA-256。 */
    private static void computeJa4(Info i) {
        // ---- a 段：协议 + 最高版本 + SNI 类型 + 套件数 + 扩展数 + ALPN 首末字符
        String version = "00";
        for (String v : i.supportedVersions) {
            String s = switch (v) {
                case "TLS1.3" -> "13";
                case "TLS1.2" -> "12";
                case "TLS1.1" -> "11";
                case "TLS1.0" -> "10";
                default -> null;
            };
            if (s != null) {
                version = s;
                break;
            }
        }
        if ("00".equals(version)) version = shortVersion(versionCode(i.clientVersion));
        String sniFlag = i.sni.isEmpty() || i.sni.matches("[0-9.]+") || i.sni.contains(":") ? "i" : "d";
        int cipherCount = 0;
        for (int c : i.cipherIds) if (!isGrease(c)) cipherCount++;
        int extCount = 0;
        for (int e : i.extIds) if (!isGrease(e)) extCount++;
        String alpn = "00";
        if (!i.alpn.isEmpty()) {
            String first = i.alpn.get(0);
            if (first.length() >= 2) alpn = "" + first.charAt(0) + first.charAt(first.length() - 1);
            else if (!first.isEmpty()) alpn = first + first;
        }
        i.ja4a = "t" + version + sniFlag
                + String.format("%02d", Math.min(cipherCount, 99))
                + String.format("%02d", Math.min(extCount, 99))
                + alpn;

        // ---- b 段：套件列表（去 GREASE、按十六进制字符串升序）哈希
        List<String> cs = new ArrayList<>();
        for (int c : i.cipherIds) if (!isGrease(c)) cs.add(String.format("%04x", c));
        cs.sort(String::compareTo);
        i.ja4b = sha256Prefix(String.join(",", cs));

        // ---- c 段：扩展列表（去 GREASE、SNI、ALPN，按升序）+ "_" + 签名算法（保持原序）
        List<String> ex = new ArrayList<>();
        for (int e : i.extIds) {
            if (isGrease(e) || e == 0x0000 || e == 0x0010) continue;
            ex.add(String.format("%04x", e));
        }
        ex.sort(String::compareTo);
        String extPart = String.join(",", ex);
        if (extPart.isEmpty()) extPart = "";
        String c = i.sigAlgs.isEmpty() ? extPart : extPart + "_" + i.sigAlgs;
        i.ja4c = sha256Prefix(c);
        i.ja4 = i.ja4a + "_" + i.ja4b + "_" + i.ja4c;

        StringBuilder order = new StringBuilder();
        for (int k = 0; k < i.extIds.size(); k++) {
            if (k > 0) order.append('-');
            order.append(i.extIds.get(k));
        }
        i.extOrder = order.toString();
    }

    private static String sha256Prefix(String s) {
        if (s.isEmpty()) return "000000000000";
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.US_ASCII));
            return Bytes.hex(d).substring(0, 12);
        } catch (Exception e) {
            return "000000000000";
        }
    }

    public static String cipherName(int c) {
        return switch (c) {
            case 0x1301 -> "TLS_AES_128_GCM_SHA256";
            case 0x1302 -> "TLS_AES_256_GCM_SHA384";
            case 0x1303 -> "TLS_CHACHA20_POLY1305_SHA256";
            case 0xc02b -> "ECDHE_ECDSA_AES128_GCM_SHA256";
            case 0xc02c -> "ECDHE_ECDSA_AES256_GCM_SHA384";
            case 0xc02f -> "ECDHE_RSA_AES128_GCM_SHA256";
            case 0xc030 -> "ECDHE_RSA_AES256_GCM_SHA384";
            case 0x009c -> "RSA_AES128_GCM_SHA256";
            case 0x009d -> "RSA_AES256_GCM_SHA384";
            default -> String.format("0x%04x", c);
        };
    }

    public static String md5(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] d = md.digest(s.getBytes(StandardCharsets.US_ASCII));
            return Bytes.hex(d);
        } catch (Exception e) {
            return "";
        }
    }
}
