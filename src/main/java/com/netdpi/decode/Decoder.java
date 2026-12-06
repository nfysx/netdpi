package com.netdpi.decode;

import com.netdpi.util.Bytes;

/**
 * 链路层 / 网络层 / 传输层解析器（包检测层）。
 * 支持：Ethernet II、802.1Q VLAN、QinQ、IPv4（含选项与分片标记）、IPv6（含常见扩展头）、
 *       TCP、UDP、ICMP、ICMPv6、ARP、SLL / Raw IP 链路类型。
 */
public final class Decoder {

    public static final int LINK_NULL = 0;
    public static final int LINK_ETHERNET = 1;
    public static final int LINK_RAW = 101;
    public static final int LINK_SLL = 113;
    public static final int LINK_SLL2 = 276;

    private Decoder() {
    }

    public static String linkName(int lt) {
        return switch (lt) {
            case LINK_ETHERNET -> "Ethernet";
            case LINK_RAW -> "Raw IP";
            case LINK_SLL -> "Linux SLL";
            case LINK_SLL2 -> "Linux SLL2";
            case LINK_NULL -> "Null/Loopback";
            default -> "linktype=" + lt;
        };
    }

    public static PacketRecord decode(long no, long tsNanos, int capLen, int origLen, int linkType, byte[] b) {
        PacketRecord r = new PacketRecord();
        r.no = no;
        r.tsNanos = tsNanos;
        r.capLen = capLen;
        r.origLen = origLen;
        r.link = linkName(linkType);
        try {
            switch (linkType) {
                case LINK_ETHERNET -> ethernet(r, b, 0, b.length);
                case LINK_RAW -> network(r, b, 0, b.length, r.capLen);
                case LINK_SLL -> {
                    if (b.length >= 16) network(r, b, 16, b.length, r.capLen - 16);
                    else r.info = "SLL 头过短";
                }
                case LINK_SLL2 -> {
                    if (b.length >= 20) network(r, b, 20, b.length, r.capLen - 20);
                    else r.info = "SLL2 头过短";
                }
                case LINK_NULL -> {
                    // 4 字节地址族（host order 或 network order 都可能）
                    if (b.length >= 4) network(r, b, 4, b.length, r.capLen - 4);
                    else r.info = "Null 头过短";
                }
                default -> {
                    r.proto = "RAW";
                    setPayload(r, b, 0, b.length, b.length);
                    r.info = "未支持的链路类型 " + linkType;
                }
            }
        } catch (RuntimeException e) {
            r.info = "解析失败: " + e.getClass().getSimpleName() + " " + e.getMessage();
        }
        if (r.info == null || r.info.isEmpty()) r.info = defaultInfo(r);
        return r;
    }

    private static String defaultInfo(PacketRecord r) {
        if ("ARP".equals(r.proto)) return r.info;
        String arrow = (r.sport > 0 || r.dport > 0) ? (r.sport + " → " + r.dport) : "";
        return (arrow + " " + r.proto + " " + r.tcpFlags + " len=" + r.payloadLen).trim();
    }

    // ---------------------------------------------------------------- 链路层

    private static void ethernet(PacketRecord r, byte[] b, int off, int len) {
        if (len < 14) {
            r.info = "以太网帧过短 (" + len + "B)";
            return;
        }
        r.ethDst = Bytes.mac(b, off);
        r.ethSrc = Bytes.mac(b, off + 6);
        int type = Bytes.u16(b, off + 12);
        int l3 = off + 14;
        int l3len = len - 14;
        while (type == 0x8100 || type == 0x88a8 || type == 0x9100) {
            if (l3len < 4) return;
            int tci = Bytes.u16(b, l3);
            r.vlan = String.valueOf(tci & 0x0fff);
            type = Bytes.u16(b, l3 + 2);
            l3 += 4;
            l3len -= 4;
        }
        if (type == 0x0806) {
            arp(r, b, l3, l3len);
            return;
        }
        if (type == 0x86dd || type == 0x0800) {
            network(r, b, l3, l3len, l3len);
            return;
        }
        r.proto = "ETH/0x" + Integer.toHexString(type);
        setPayload(r, b, l3, l3len, l3len);
        r.info = "EtherType 0x" + Integer.toHexString(type);
    }

    // ---------------------------------------------------------------- 网络层

    private static void network(PacketRecord r, byte[] b, int off, int len, int declaredLen) {
        if (len < 1) {
            r.info = "空 IP 载荷";
            return;
        }
        int ver = (b[off] & 0xff) >>> 4;
        if (ver == 4) ipv4(r, b, off, len, declaredLen);
        else if (ver == 6) ipv6(r, b, off, len, declaredLen);
        else r.info = "未知 IP 版本 " + ver;
    }

    private static void ipv4(PacketRecord r, byte[] b, int off, int len, int declaredLen) {
        if (len < 20) {
            r.info = "IPv4 头过短";
            return;
        }
        int ihl = (b[off] & 0x0f) * 4;
        if (ihl < 20 || ihl > len) {
            r.info = "IPv4 IHL 非法 (" + ihl + ")";
            return;
        }
        int totalLen = Bytes.u16(b, off + 2);
        r.ipVersion = "IPv4";
        r.ttl = Bytes.u8(b, off + 8);
        int proto = Bytes.u8(b, off + 9);
        r.ipId = Bytes.u16(b, off + 4);
        r.src = Bytes.ip4(b, off + 12);
        r.dst = Bytes.ip4(b, off + 16);
        r.ipProtoName = ipProtoName(proto);
        int fragField = Bytes.u16(b, off + 6);
        boolean mf = (fragField & 0x2000) != 0;
        int fragOff = (fragField & 0x1fff) * 8;
        int l4off = off + ihl;
        int l4len = Math.min(totalLen - ihl, len - ihl);
        if (l4len < 0) l4len = len - ihl;

        if (mf || fragOff > 0) {
            r.proto = "IPv4-frag";
            r.payloadLen = Math.max(0, l4len);
            r.info = "IPv4 分片 (id=" + r.ipId + ", off=" + fragOff + (mf ? ", MF" : "") + ") " + r.ipProtoName;
            return;
        }
        l4(r, b, l4off, l4len, proto);
    }

    private static void ipv6(PacketRecord r, byte[] b, int off, int len, int declaredLen) {
        if (len < 40) {
            r.info = "IPv6 头过短";
            return;
        }
        r.ipVersion = "IPv6";
        int payloadLen = Bytes.u16(b, off + 4);
        int next = Bytes.u8(b, off + 6);
        r.ttl = Bytes.u8(b, off + 7);
        r.src = Bytes.ip6(b, off + 8);
        r.dst = Bytes.ip6(b, off + 24);
        int l4off = off + 40;
        int budget = Math.min(payloadLen, len - 40);
        // 遍历扩展头
        int guard = 0;
        while (guard++ < 8) {
            if (next == 0 || next == 43 || next == 60) {        // hop-by-hop / routing / dest opts
                if (budget < 8) { r.info = "IPv6 扩展头过短"; return; }
                int hdrExtLen = (Bytes.u8(b, l4off + 1) + 1) * 8;
                next = Bytes.u8(b, l4off);
                l4off += hdrExtLen;
                budget -= hdrExtLen;
                continue;
            }
            if (next == 51) {                                    // AH
                if (budget < 8) { r.info = "IPv6 AH 过短"; return; }
                int ahLen = (Bytes.u8(b, l4off + 1) + 2) * 4;
                next = Bytes.u8(b, l4off);
                l4off += ahLen;
                budget -= ahLen;
                continue;
            }
            break;
        }
        r.ipProtoName = ipProtoName(next);
        if (budget < 0) budget = 0;
        l4(r, b, l4off, budget, next);
    }

    private static void arp(PacketRecord r, byte[] b, int off, int len) {
        if (len < 28) {
            r.proto = "ARP";
            r.info = "ARP 帧过短";
            return;
        }
        int op = Bytes.u16(b, off + 6);
        String sha = Bytes.mac(b, off + 8);
        String spa = Bytes.ip4(b, off + 14);
        String tha = Bytes.mac(b, off + 18);
        String tpa = Bytes.ip4(b, off + 24);
        r.proto = "ARP";
        r.src = spa;
        r.dst = tpa;
        r.ethSrc = sha;
        r.ethDst = tha;
        r.dpi.put("arpOp", op == 1 ? "request" : op == 2 ? "reply" : "op" + op);
        r.dpi.put("arpSenderMac", sha);
        r.dpi.put("arpTargetMac", tha);
        r.app = "ARP";
        r.info = (op == 1 ? "ARP who-has " + tpa + " tell " + spa
                : op == 2 ? "ARP reply " + spa + " is-at " + sha
                : "ARP op=" + op + " " + spa + " → " + tpa);
    }

    // ---------------------------------------------------------------- 传输层

    private static void l4(PacketRecord r, byte[] b, int off, int len, int proto) {
        switch (proto) {
            case 6 -> tcp(r, b, off, len);
            case 17 -> udp(r, b, off, len);
            case 1 -> icmp(r, b, off, len, false);
            case 58 -> icmp(r, b, off, len, true);
            case 2 -> {
                r.proto = "IGMP";
                setPayload(r, b, off, len, len);
                r.info = "IGMP";
            }
            default -> {
                r.proto = "IP/" + proto;
                setPayload(r, b, off, len, len);
                r.info = "IP 协议 " + proto + " len=" + len;
            }
        }
    }

    /**
     * 解析 TCP 选项顺序（MSS / 窗口扩大 / SACK / 时间戳 / NOP / EOL），拼成指纹串。
     * 只取"顺序与关键取值"，与 p0f、nDPI 的思路一致：同一 TCP/IP 栈的实现顺序是稳定的。
     */
    private static void parseTcpOptions(PacketRecord r, byte[] b, int tcpOff, int dataOff, int len) {
        if (dataOff <= 20 || tcpOff + dataOff > len) return;
        StringBuilder sig = new StringBuilder();
        int i = tcpOff + 20;
        int end = tcpOff + dataOff;
        while (i < end) {
            int kind = Bytes.u8(b, i);
            if (kind == 0) { sig.append(sig.length() > 0 ? "," : "").append("E"); break; }   // EOL
            if (kind == 1) { sig.append(sig.length() > 0 ? "," : "").append("N"); i++; continue; }  // NOP
            if (i + 1 >= end) break;
            int olen = Bytes.u8(b, i + 1);
            if (olen < 2 || i + olen > end) break;
            switch (kind) {
                case 2 -> {                                   // MSS
                    if (olen == 4) {
                        r.mss = Bytes.u16(b, i + 2);
                        sig.append(sig.length() > 0 ? "," : "").append("M").append(r.mss);
                    } else sig.append(sig.length() > 0 ? "," : "").append("M?");
                }
                case 3 -> {                                   // 窗口扩大
                    int ws = olen == 3 ? Bytes.u8(b, i + 2) : -1;
                    sig.append(sig.length() > 0 ? "," : "").append("W").append(ws);
                }
                case 4 -> sig.append(sig.length() > 0 ? "," : "").append("S");    // SACK permitted
                case 5 -> sig.append(sig.length() > 0 ? "," : "").append("K");    // SACK
                case 8 -> {                                   // 时间戳：tsval(4) + tsecr(4)
                    sig.append(sig.length() > 0 ? "," : "").append("T");
                    if (olen == 10) {
                        r.tsVal = ((long) (b[i + 2] & 0xff) << 24) | ((b[i + 3] & 0xff) << 16)
                                | ((b[i + 4] & 0xff) << 8) | (b[i + 5] & 0xff);
                        r.tsEcr = ((long) (b[i + 6] & 0xff) << 24) | ((b[i + 7] & 0xff) << 16)
                                | ((b[i + 8] & 0xff) << 8) | (b[i + 9] & 0xff);
                    }
                }
                default -> sig.append(sig.length() > 0 ? "," : "").append("O").append(kind);
            }
            i += olen;
        }
        r.tcpOpt = sig.toString();
    }

    private static void tcp(PacketRecord r, byte[] b, int off, int len) {
        r.proto = "TCP";
        if (len < 20) {
            r.info = "TCP 头过短";
            return;
        }
        r.sport = Bytes.u16(b, off);
        r.dport = Bytes.u16(b, off + 2);
        r.seq = Bytes.u32(b, off + 4);
        r.ack = Bytes.u32(b, off + 8);
        int dataOff = (Bytes.u8(b, off + 12) >>> 4) * 4;
        if (dataOff < 20 || dataOff > len) dataOff = Math.min(20, len);
        r.tcpHeaderLen = dataOff;
        r.window = Bytes.u16(b, off + 14);
        int flags = Bytes.u8(b, off + 13);
        StringBuilder f = new StringBuilder();
        if ((flags & 0x01) != 0) f.append("FIN,");
        if ((flags & 0x02) != 0) f.append("SYN,");
        if ((flags & 0x04) != 0) f.append("RST,");
        if ((flags & 0x08) != 0) f.append("PSH,");
        if ((flags & 0x10) != 0) f.append("ACK,");
        if ((flags & 0x20) != 0) f.append("URG,");
        if ((flags & 0x40) != 0) f.append("ECE,");
        if ((flags & 0x80) != 0) f.append("CWR,");
        if (f.length() > 0) f.setLength(f.length() - 1);
        r.tcpFlags = f.toString();
        parseTcpOptions(r, b, off, dataOff, len);
        int payLen = len - dataOff;
        if (payLen < 0) payLen = 0;
        setPayload(r, b, off + dataOff, len - dataOff, payLen);
        r.info = r.sport + " → " + r.dport + " [" + r.tcpFlags + "] seq=" + r.seq + " ack=" + r.ack
                + " win=" + r.window + " len=" + payLen;
    }

    private static void udp(PacketRecord r, byte[] b, int off, int len) {
        r.proto = "UDP";
        if (len < 8) {
            r.info = "UDP 头过短";
            return;
        }
        r.sport = Bytes.u16(b, off);
        r.dport = Bytes.u16(b, off + 2);
        r.udpLen = Bytes.u16(b, off + 4);
        int payLen = Math.max(0, Math.min(r.udpLen - 8, len - 8));
        setPayload(r, b, off + 8, len - 8, payLen);
        r.info = r.sport + " → " + r.dport + " len=" + r.udpLen;
    }

    private static void icmp(PacketRecord r, byte[] b, int off, int len, boolean v6) {
        r.proto = v6 ? "ICMPv6" : "ICMP";
        if (len < 4) {
            r.info = r.proto + " 头过短";
            return;
        }
        r.icmpType = Bytes.u8(b, off);
        r.icmpCode = Bytes.u8(b, off + 1);
        setPayload(r, b, off + 4, len - 4, len - 4);
        String desc;
        if (v6) {
            desc = switch (r.icmpType) {
                case 128 -> "Echo Request";
                case 129 -> "Echo Reply";
                case 133 -> "Router Solicitation";
                case 134 -> "Router Advertisement";
                case 135 -> "Neighbor Solicitation";
                case 136 -> "Neighbor Advertisement";
                case 1 -> "Destination Unreachable";
                case 3 -> "Time Exceeded";
                default -> "type=" + r.icmpType + " code=" + r.icmpCode;
            };
        } else {
            desc = switch (r.icmpType) {
                case 0 -> "Echo Reply";
                case 3 -> "Destination Unreachable";
                case 5 -> "Redirect";
                case 8 -> "Echo Request";
                case 11 -> "Time Exceeded";
                default -> "type=" + r.icmpType + " code=" + r.icmpCode;
            };
        }
        r.app = "ICMP";
        r.info = desc + (r.icmpType == 8 || r.icmpType == 0 || r.icmpType == 128 || r.icmpType == 129
                ? " id=" + Bytes.u16(b, off + 4) + " seq=" + Bytes.u16(b, off + 6) : "");
        r.dpi.put("icmpType", r.icmpType);
        r.dpi.put("icmpCode", r.icmpCode);
        r.dpi.put("icmpDesc", desc);
    }

    private static void setPayload(PacketRecord r, byte[] b, int off, int avail, int declared) {
        if (off < 0 || off > b.length) {
            r.payloadLen = 0;
            r.payload = new byte[0];
            return;
        }
        int available = Math.min(b.length - off, Math.max(0, avail));
        int cap = Math.min(available, 8192);
        r.payloadLen = Math.max(declared, 0);
        r.payload = new byte[cap];
        System.arraycopy(b, off, r.payload, 0, cap);
        r.payloadTruncated = available < declared || cap < available;
    }

    public static String ipProtoName(int p) {
        return switch (p) {
            case 1 -> "ICMP";
            case 2 -> "IGMP";
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 41 -> "IPv6";
            case 43 -> "IPv6-Route";
            case 47 -> "GRE";
            case 50 -> "ESP";
            case 51 -> "AH";
            case 58 -> "ICMPv6";
            case 89 -> "OSPF";
            case 132 -> "SCTP";
            default -> "IP/" + p;
        };
    }
}
