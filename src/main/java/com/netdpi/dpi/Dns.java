package com.netdpi.dpi;

import com.netdpi.util.Bytes;

import java.util.ArrayList;
import java.util.List;

/** DNS 报文解析（含名称压缩指针），用于 DPI 中的域名提取与隧道识别。 */
public final class Dns {

    public static final class Info {
        public int id;
        public boolean response;
        public int opcode;
        public int rcode;
        public String qname = "";
        public int qtype;
        public final List<String> answers = new ArrayList<>();
        public boolean tcp;
        /** 最长的单个标签长度，DNS 隧道常用超长标签 */
        public int maxLabel = 0;

        public String typeName() {
            return qtypeName(qtype);
        }

        public String rcodeName() {
            return switch (rcode) {
                case 0 -> "NOERROR";
                case 1 -> "FORMERR";
                case 2 -> "SERVFAIL";
                case 3 -> "NXDOMAIN";
                case 5 -> "REFUSED";
                default -> "rcode" + rcode;
            };
        }
    }

    private Dns() {
    }

    public static String qtypeName(int t) {
        return switch (t) {
            case 1 -> "A";
            case 2 -> "NS";
            case 5 -> "CNAME";
            case 6 -> "SOA";
            case 12 -> "PTR";
            case 15 -> "MX";
            case 16 -> "TXT";
            case 28 -> "AAAA";
            case 33 -> "SRV";
            case 35 -> "NAPTR";
            case 43 -> "DS";
            case 46 -> "RRSIG";
            case 52 -> "TLSA";
            case 64 -> "SVCB";
            case 65 -> "HTTPS";
            case 255 -> "ANY";
            default -> "TYPE" + t;
        };
    }

    /** @param base DNS 报文起始下标（TCP 时为长度前缀之后），压缩指针相对 base。 */
    public static Info parse(byte[] b, int base, int off, int len) {
        if (len < 12) return null;
        int end = off + len;
        Info i = new Info();
        i.id = Bytes.u16(b, off);
        int flags = Bytes.u16(b, off + 2);
        i.response = (flags & 0x8000) != 0;
        i.opcode = (flags >> 11) & 0x0f;
        i.rcode = flags & 0x0f;
        int qd = Bytes.u16(b, off + 4);
        int an = Bytes.u16(b, off + 6);
        if (qd < 1) return i;
        Name n = readName(b, base, off + 12, end);
        if (n == null) return i;
        i.qname = n.name;
        i.maxLabel = n.maxLabel;
        int pos = n.next;
        if (pos + 4 <= end) {
            i.qtype = Bytes.u16(b, pos);
            pos += 4;
        }
        for (int k = 0; k < Math.min(an, 25) && pos + 10 <= end; k++) {
            Name rr = readName(b, base, pos, end);
            if (rr == null) break;
            pos = rr.next;
            if (pos + 10 > end) break;
            int type = Bytes.u16(b, pos);
            int rdlen = Bytes.u16(b, pos + 8);
            pos += 10;
            if (pos + rdlen > end) break;
            switch (type) {
                case 1 -> {
                    if (rdlen == 4) i.answers.add(Bytes.ip4(b, pos));
                    else i.answers.add("A(len" + rdlen + ")");
                }
                case 28 -> {
                    if (rdlen == 16) i.answers.add(Bytes.ip6(b, pos));
                    else i.answers.add("AAAA(len" + rdlen + ")");
                }
                case 5, 12 -> {
                    Name c = readName(b, base, pos, end);
                    i.answers.add(c != null ? c.name : "CNAME?");
                }
                case 16 -> i.answers.add("TXT:" + Bytes.ascii(b, pos, Math.min(rdlen, 48)));
                default -> i.answers.add(qtypeName(type));
            }
            pos += rdlen;
        }
        return i;
    }

    private static final class Name {
        String name;
        int next;
        int maxLabel;
    }

    private static Name readName(byte[] b, int base, int start, int end) {
        StringBuilder sb = new StringBuilder();
        int pos = start;
        int next = -1;
        int jumps = 0;
        int maxLabel = 0;
        while (pos >= 0 && pos < end) {
            int l = b[pos] & 0xff;
            if (l == 0) {
                pos++;
                if (next < 0) next = pos;
                Name n = new Name();
                n.name = sb.toString();
                n.next = next;
                n.maxLabel = maxLabel;
                return n;
            }
            if ((l & 0xc0) == 0xc0) {
                if (pos + 1 >= end) return null;
                int ptr = ((l & 0x3f) << 8) | (b[pos + 1] & 0xff);
                if (next < 0) next = pos + 2;
                pos = base + ptr;
                if (++jumps > 20) return null;
                continue;
            }
            if (pos + 1 + l > end) return null;
            if (sb.length() > 0) sb.append('.');
            sb.append(Bytes.ascii(b, pos + 1, l));
            maxLabel = Math.max(maxLabel, l);
            pos += 1 + l;
        }
        return null;
    }
}
