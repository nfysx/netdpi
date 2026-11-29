package com.netdpi.dpi;

import com.netdpi.util.Bytes;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 应用层协议识别：端口表 + 载荷指纹（签名）双重判定。
 * 端口只作为先验，最终以载荷特征为准，这正是 DPI 与传统包过滤的区别。
 */
public final class Classifier {

    private static final Map<Integer, String> TCP_PORTS = new LinkedHashMap<>();
    private static final Map<Integer, String> UDP_PORTS = new LinkedHashMap<>();

    static {
        TCP_PORTS.put(20, "FTP-DATA");
        TCP_PORTS.put(21, "FTP");
        TCP_PORTS.put(22, "SSH");
        TCP_PORTS.put(23, "Telnet");
        TCP_PORTS.put(25, "SMTP");
        TCP_PORTS.put(53, "DNS");
        TCP_PORTS.put(80, "HTTP");
        TCP_PORTS.put(110, "POP3");
        TCP_PORTS.put(143, "IMAP");
        TCP_PORTS.put(389, "LDAP");
        TCP_PORTS.put(443, "TLS");
        TCP_PORTS.put(445, "SMB");
        TCP_PORTS.put(587, "SMTP");
        TCP_PORTS.put(993, "IMAPS");
        TCP_PORTS.put(995, "POP3S");
        TCP_PORTS.put(1080, "SOCKS");
        TCP_PORTS.put(1433, "MSSQL");
        TCP_PORTS.put(1521, "Oracle");
        TCP_PORTS.put(3306, "MySQL");
        TCP_PORTS.put(3389, "RDP");
        TCP_PORTS.put(5432, "PostgreSQL");
        TCP_PORTS.put(5672, "AMQP");
        TCP_PORTS.put(6379, "Redis");
        TCP_PORTS.put(8080, "HTTP");
        TCP_PORTS.put(8443, "TLS");
        TCP_PORTS.put(8888, "HTTP");
        TCP_PORTS.put(9092, "Kafka");
        TCP_PORTS.put(9200, "Elasticsearch");
        TCP_PORTS.put(11211, "Memcached");
        TCP_PORTS.put(27017, "MongoDB");

        UDP_PORTS.put(53, "DNS");
        UDP_PORTS.put(67, "DHCP");
        UDP_PORTS.put(68, "DHCP");
        UDP_PORTS.put(69, "TFTP");
        UDP_PORTS.put(123, "NTP");
        UDP_PORTS.put(137, "NetBIOS");
        UDP_PORTS.put(138, "NetBIOS");
        UDP_PORTS.put(161, "SNMP");
        UDP_PORTS.put(500, "IKE");
        UDP_PORTS.put(1900, "SSDP");
        UDP_PORTS.put(3478, "STUN");
        UDP_PORTS.put(4500, "IPSec-NAT-T");
        UDP_PORTS.put(5353, "mDNS");
        UDP_PORTS.put(5355, "LLMNR");
    }

    private Classifier() {
    }

    public static String byPort(int port, boolean tcp) {
        return (tcp ? TCP_PORTS : UDP_PORTS).get(port);
    }

    /** 基于载荷首部特征的签名识别，返回 null 表示无法判断。 */
    public static String bySignature(byte[] b, int off, int len, boolean tcp) {
        if (len <= 0) return null;
        if (Tls.looksLikeTls(b, off, len)) return "TLS";
        if (starts(b, off, len, "HTTP/")) return "HTTP";
        if (starts(b, off, len, "GET ") || starts(b, off, len, "POST ") || starts(b, off, len, "HEAD ")
                || starts(b, off, len, "PUT ") || starts(b, off, len, "DELETE ") || starts(b, off, len, "OPTIONS ")
                || starts(b, off, len, "PATCH ") || starts(b, off, len, "CONNECT ")
                || starts(b, off, len, "PROPFIND ")) {
            return "HTTP";
        }
        if (starts(b, off, len, "SSH-")) return "SSH";
        if (starts(b, off, len, "EHLO ") || starts(b, off, len, "HELO ") || starts(b, off, len, "MAIL FROM")) return "SMTP";
        if (starts(b, off, len, "USER ") || starts(b, off, len, "PASS ")) return "FTP";
        if (starts(b, off, len, "RETR ")) return "FTP";
        if (starts(b, off, len, "220 ") && tcp) return "FTP";
        if (starts(b, off, len, "+OK")) return "POP3";
        if (starts(b, off, len, "* OK")) return "IMAP";
        if (starts(b, off, len, "+PONG") || starts(b, off, len, "*1\r\n") || starts(b, off, len, "$")) {
            if (starts(b, off, len, "+PONG")) return "Redis";
        }
        if (len >= 4 && (b[off] & 0xff) == 0xff && ((b[off + 1] & 0xff) == 0xfb || (b[off + 1] & 0xff) == 0xfd
                || (b[off + 1] & 0xff) == 0xfa)) {
            return "Telnet";
        }
        if (starts(b, off, len, "\u0000\u0000\u0000") && len > 5 && (b[off + 4] & 0xff) == 0x0a) return "MySQL";
        if (starts(b, off, len, "\u00feSMB") || starts(b, off, len, "\u00ffSMB")) return "SMB";
        if (len > 40 && (b[off] & 0xff) == 0x00 && (b[off + 1] & 0xff) == 0x00) return null;
        // QUIC：长首部标志位 + 固定位
        if (!tcp && len >= 5 && (b[off] & 0x80) != 0 && (b[off] & 0x40) != 0) {
            int ver = Bytes.u32(b, off + 1) > Integer.MAX_VALUE ? -1 : (int) Bytes.u32(b, off + 1);
            if (ver == 1 || ver == 0x6b3343cf || (ver >>> 24) == 0xff) return "QUIC";
        }
        return null;
    }

    /** @return 端口先验与指纹的融合结果，未知返回 "TCP"/"UDP"。 */
    public static String classify(byte[] b, int off, int len, int sport, int dport, boolean tcp) {
        String sig = bySignature(b, off, len, tcp);
        if (sig != null) return sig;
        // 没有载荷时无法做 DPI，"端口猜测"会污染统计（例如扫描的裸 SYN），因此只标传输层
        if (len <= 0) return tcp ? "TCP" : "UDP";
        String p = byPort(dport, tcp);
        if (p == null) p = byPort(sport, tcp);
        if (p != null) return p;
        return "DATA";
    }

    /** 明文协议集合：用于"明文传输风险"告警。 */
    public static boolean isCleartext(String app) {
        return app != null && switch (app) {
            case "HTTP", "FTP", "Telnet", "POP3", "IMAP", "SMTP", "LDAP" -> true;
            default -> false;
        };
    }

    private static boolean starts(byte[] b, int off, int len, String s) {
        if (len < s.length()) return false;
        for (int i = 0; i < s.length(); i++) {
            if ((b[off + i] & 0xff) != (s.charAt(i) & 0xff)) return false;
        }
        return true;
    }
}
