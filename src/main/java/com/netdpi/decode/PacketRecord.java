package com.netdpi.decode;

import com.netdpi.util.Bytes;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 一条被解析出来的报文记录，同时充当"包检测"结果的数据载体。 */
public final class PacketRecord {

    public long no;
    public long tsNanos;

    public int capLen;
    public int origLen;
    public String link = "";

    public String ethSrc = "";
    public String ethDst = "";
    public String vlan = "";

    public String ipVersion = "";
    public String src = "";
    public String dst = "";
    public int ttl = -1;
    public int ipId = -1;
    public String ipProtoName = "";

    public int sport;
    public int dport;
    public String proto = "?";
    public String tcpFlags = "";
    public long seq;
    public long ack;
    public int window = -1;
    /** TCP 选项签名（M1460,W10,S,TS 这种顺序串），用于统一指纹。 */
    public String tcpOpt = "";
    public int mss = -1;
    /** TCP 时间戳选项（RFC 7323，单位通常是毫秒），用于估算时钟偏移。 */
    public long tsVal = -1;
    public long tsEcr = -1;
    public int tcpHeaderLen = -1;
    public int udpLen = -1;
    public int icmpType = -1;
    public int icmpCode = -1;

    public int payloadLen;
    public boolean payloadTruncated;
    public byte[] payload = new byte[0];

    /** 应用层协议（DPI 结果）：HTTP / DNS / TLS / SSH / ... */
    public String app = "";
    /** 一行摘要 */
    public String info = "";
    /** 命中的人可读 DPI 结论 */
    public List<String> findings = new ArrayList<>();
    /** DPI 结构化字段 */
    public Map<String, Object> dpi = new LinkedHashMap<>();
    /** 明文凭据线索（若有） */
    public String credential = "";

    /** 流标识（由引擎填充） */
    public String flowKey = "";
    /** 告警词（由引擎填充） */
    public String verdict = "";

    private double entropyCache = -1;

    /** 载荷香农熵（bit/byte），首次调用时计算并缓存，避免同一包被多处重复计算。 */
    public double entropy() {
        if (entropyCache < 0) {
            entropyCache = payload.length == 0 ? 0 : Bytes.entropy(payload, 0, payload.length);
        }
        return entropyCache;
    }

    public String hexPreview(int max) {
        int n = Math.min(Math.min(payload.length, max), 512);
        return Bytes.hex(payload, 0, n);
    }

    public String asciiPreview(int max) {
        int n = Math.min(Math.min(payload.length, max), 512);
        return Bytes.ascii(payload, 0, n);
    }

    public Map<String, Object> toMap(boolean withPayload) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("no", no);
        m.put("ts", tsNanos / 1_000_000.0);
        m.put("len", origLen);
        m.put("capLen", capLen);
        m.put("proto", proto);
        m.put("app", app);
        m.put("src", src);
        m.put("sport", sport);
        m.put("dst", dst);
        m.put("dport", dport);
        m.put("info", info);
        m.put("flags", tcpFlags);
        m.put("payloadLen", payloadLen);
        m.put("verdict", verdict);
        if (withPayload) {
            m.put("link", link);
            m.put("ethSrc", ethSrc);
            m.put("ethDst", ethDst);
            m.put("vlan", vlan);
            m.put("ipVersion", ipVersion);
            m.put("ttl", ttl);
            m.put("ipId", ipId);
            m.put("seq", seq);
            m.put("ack", ack);
            m.put("window", window);
        m.put("tcpOpt", tcpOpt);
        m.put("mss", mss);
        m.put("tsVal", tsVal);
            m.put("tcpHeaderLen", tcpHeaderLen);
            m.put("udpLen", udpLen);
            m.put("icmpType", icmpType);
            m.put("icmpCode", icmpCode);
            m.put("flowKey", flowKey);
            m.put("findings", findings);
            m.put("dpi", dpi);
            m.put("credential", credential);
            m.put("hex", hexPreview(512));
            m.put("ascii", asciiPreview(512));
            m.put("payloadTruncated", payloadTruncated);
        }
        return m;
    }
}
