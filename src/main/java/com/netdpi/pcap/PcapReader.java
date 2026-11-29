package com.netdpi.pcap;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

/**
 * 纯 Java 的抓包文件读取器，同时支持：
 *  - libpcap 经典格式（含纳秒变体）
 *  - pcapng（dumpcap / Wireshark 默认写出的格式），含 IDB / EPB / SPB 三类块
 *
 * 不依赖任何本地库，因此可以直接读取 dumpcap 的输出流，实现"实时抓包"。
 */
public final class PcapReader implements Closeable {

    /** 一帧原始数据。 */
    public record RawFrame(long tsNanos, int capLen, int origLen, int linkType, byte[] data) {
    }

    private static final int PCAP_MAGIC_BE = 0xa1b2c3d4;      // 该字段按大端读
    private static final int PCAP_MAGIC_BE_NANO = 0xa1b23c4d;
    private static final int PCAPNG_MAGIC = 0x0a0d0d0a;

    private final InputStream in;
    private int format;            // 0=pcap, 1=pcapng
    private boolean littleEndian;
    private boolean nano;
    private int linkType;
    private int snaplen = 262144;
    private long syntheticTs;
    private long framesRead;
    private final java.util.List<Integer> pcapngLinkTypes = new java.util.ArrayList<>();
    private final java.util.List<Integer> ifTsResol = new java.util.ArrayList<>();

    public PcapReader(InputStream raw) throws IOException {
        this.in = raw instanceof BufferedInputStream ? raw : new BufferedInputStream(raw, 1 << 16);
        readMagic();
    }

    private void readMagic() throws IOException {
        byte[] b = new byte[4];
        readFully(b, 4);
        int magic = ((b[0] & 0xff) << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff);
        if (magic == PCAPNG_MAGIC) {
            readPcapngSectionHeader();
            return;
        }
        format = 0;
        // magic 按大端读出后：文件本身可能是大端也可能是小端写入的
        switch (magic) {
            case 0xa1b2c3d4 -> { littleEndian = false; nano = false; }   // 大端 + 微秒
            case 0xd4c3b2a1 -> { littleEndian = true; nano = false; }    // 小端 + 微秒
            case 0xa1b23c4d -> { littleEndian = false; nano = true; }    // 大端 + 纳秒
            case 0x4d3cb2a1 -> { littleEndian = true; nano = true; }     // 小端 + 纳秒
            default -> throw new IOException("不是 pcap/pcapng 文件，magic=0x" + Integer.toHexString(magic));
        }
        byte[] h = new byte[20];
        readFully(h, 20);
        // 全局头：version(2+2)、thiszone(4)、sigfigs(4)、snaplen(4)、network(4)
        snaplen = (int) (littleEndian ? u32le(h, 12) : u32(h, 12));
        int net = (int) (littleEndian ? u32le(h, 16) : u32(h, 16));
        linkType = net & 0x0fffffff;
    }

    /** 跳过 pcapng 的 Section Header Block（块结构见 https://www.ietf.org/staging/draft-tuexen-opsawg-pcapng/）。 */
    private void readPcapngSectionHeader() throws IOException {
        format = 1;
        byte[] lenBytes = new byte[4];
        readFully(lenBytes, 4);
        byte[] bom = new byte[4];
        readFully(bom, 4);
        if (bom[0] == 0x4d && bom[1] == 0x3c && bom[2] == 0x2b && bom[3] == 0x1a) {
            littleEndian = true;
        } else if (bom[0] == 0x1a && bom[1] == 0x2b && bom[2] == 0x3c && bom[3] == 0x4d) {
            littleEndian = false;
        } else {
            throw new IOException("pcapng 字节序标记非法");
        }
        int blockLen = (int) (littleEndian ? u32le(lenBytes, 0) : u32(lenBytes, 0));
        if (blockLen < 28 || blockLen > (1 << 26)) throw new IOException("pcapng SHB 长度非法: " + blockLen);
        // 已读 12 字节（type + len + bom），剩余 body + 尾部重复长度
        int remaining = blockLen - 12;
        skipFully(remaining);
    }

    public int linkType() {
        return linkType;
    }

    public String formatName() {
        return format == 0 ? "pcap" : "pcapng";
    }

    public long framesRead() {
        return framesRead;
    }

    /** 读取下一帧；返回 null 表示流结束（含被截断的尾部）。 */
    public RawFrame next() throws IOException {
        try {
            return format == 0 ? nextPcap() : nextPcapng();
        } catch (EOFException e) {
            // 文件尾部被截断：当作读完，而不是让整个采集流程报错
            return null;
        }
    }

    private RawFrame nextPcap() throws IOException {
        byte[] h = new byte[16];
        int got = readUpTo(h, 16);
        if (got <= 0) return null;
        if (got < 16) throw new EOFException("pcap 记录头不完整");
        long tsSec = littleEndian ? u32le(h, 0) : u32(h, 0);
        long tsFrac = littleEndian ? u32le(h, 4) : u32(h, 4);
        int capLen = (int) (littleEndian ? u32le(h, 8) : u32(h, 8));
        int origLen = (int) (littleEndian ? u32le(h, 12) : u32(h, 12));
        if (capLen < 0 || capLen > 262144 * 4) throw new IOException("capLen 异常: " + capLen);
        byte[] data = new byte[capLen];
        int r = readUpTo(data, capLen);
        if (r < capLen) throw new EOFException("pcap 帧数据被截断");
        long tsNanos = tsSec * 1_000_000_000L + (nano ? tsFrac : tsFrac * 1000L);
        framesRead++;
        return new RawFrame(tsNanos, capLen, origLen, linkType, data);
    }

    private RawFrame nextPcapng() throws IOException {
        while (true) {
            byte[] bh = new byte[8];
            int got = readUpTo(bh, 8);
            if (got <= 0) return null;
            if (got < 8) throw new EOFException("pcapng 块头不完整");
            int type = (int) (littleEndian ? u32le(bh, 0) : u32(bh, 0));
            int totalLen = (int) (littleEndian ? u32le(bh, 4) : u32(bh, 4));
            if (totalLen < 12 || totalLen > (1 << 26)) throw new IOException("pcapng 块长度异常: " + totalLen);
            byte[] body = new byte[totalLen - 8];
            int r = readUpTo(body, body.length);
            if (r < body.length) throw new EOFException("pcapng 块数据被截断");
            switch (type) {
                case 0x0A0D0D0A -> { /* 新的 SHB，忽略 */ }
                case 0x00000001 -> { // IDB: linktype(2) reserved(2) snaplen(4) options...
                    int lt = (int) (littleEndian ? u32le(body, 0) : u32(body, 0)) & 0xffff;
                    pcapngLinkTypes.add(lt);
                    ifTsResol.add(readTsResol(body));
                    if (pcapngLinkTypes.size() == 1) linkType = lt;
                }
                case 0x00000006 -> { // EPB: iface(4) tsHigh(4) tsLow(4) capLen(4) origLen(4) data...
                    long iface = littleEndian ? u32le(body, 0) : u32(body, 0);
                    long hi = littleEndian ? u32le(body, 4) : u32(body, 4);
                    long lo = littleEndian ? u32le(body, 8) : u32(body, 8);
                    int capLen = (int) (littleEndian ? u32le(body, 12) : u32(body, 12));
                    int origLen = (int) (littleEndian ? u32le(body, 16) : u32(body, 16));
                    if (capLen < 0 || 20 + capLen > body.length) continue;
                    byte[] data = new byte[capLen];
                    System.arraycopy(body, 20, data, 0, capLen);
                    long raw = (hi << 32) | (lo & 0xffffffffL);
                    int res = tsResolOf((int) iface);
                    long tsNanos = scaleToNanos(raw, res);
                    int ifaceIdx = (int) iface;
                    int lt = ifaceIdx < pcapngLinkTypes.size() ? pcapngLinkTypes.get(ifaceIdx) : linkType;
                    framesRead++;
                    return new RawFrame(tsNanos, capLen, origLen, lt, data);
                }
                case 0x00000003 -> { // SPB: origLen(4) data...
                    int origLen = (int) (littleEndian ? u32le(body, 0) : u32(body, 0));
                    int capLen = Math.min(origLen, body.length - 4);
                    if (capLen <= 0) continue;
                    byte[] data = new byte[capLen];
                    System.arraycopy(body, 4, data, 0, capLen);
                    int lt = pcapngLinkTypes.isEmpty() ? linkType : pcapngLinkTypes.get(0);
                    framesRead++;
                    return new RawFrame(syntheticTs++ * 1000L, capLen, origLen, lt, data);
                }
                default -> { /* 其它块忽略 */ }
            }
        }
    }

    /** 读取 IDB 的 if_tsresol 选项（缺省 6 = 微秒）；9 表示纳秒。 */
    private int readTsResol(byte[] body) {
        int res = 6;
        int p = 8;                       // linktype(2) + reserved(2) + snaplen(4)
        while (p + 4 <= body.length - 4) {
            int code = littleEndian ? u16le(body, p) : u16(body, p);
            int olen = littleEndian ? u16le(body, p + 2) : u16(body, p + 2);
            if (code == 0 || olen < 0) break;
            if (p + 4 + olen > body.length) break;
            if (code == 9 && olen >= 1) {
                int v = body[p + 4] & 0xff;
                if ((v & 0x80) == 0 && v <= 18) res = v;   // 最高位为 1 表示二进制分辨率，暂不支持
            }
            p += 4 + olen + ((4 - (olen % 4)) % 4);
        }
        return res;
    }

    private int tsResolOf(int iface) {
        return iface >= 0 && iface < ifTsResol.size() ? ifTsResol.get(iface) : 6;
    }

    private static final long[] POW10 = {
            1L, 10L, 100L, 1000L, 10_000L, 100_000L, 1_000_000L, 10_000_000L,
            100_000_000L, 1_000_000_000L, 10_000_000_000L, 100_000_000_000L};

    /** 按 if_tsresol 把原始时间戳换算成纳秒，避免溢出。 */
    private static long scaleToNanos(long raw, int res) {
        if (res == 9) return raw;
        if (res < 9) return raw * POW10[9 - res];
        return raw / POW10[Math.min(res - 9, 11)];
    }

    private int u16(byte[] b, int i) {
        return ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
    }

    private int u16le(byte[] b, int i) {
        return ((b[i + 1] & 0xff) << 8) | (b[i] & 0xff);
    }

    private long u32(byte[] b, int i) {
        return ((long) (b[i] & 0xff) << 24) | ((long) (b[i + 1] & 0xff) << 16) | ((long) (b[i + 2] & 0xff) << 8) | (b[i + 3] & 0xff);
    }

    private long u32le(byte[] b, int i) {
        return ((long) (b[i + 3] & 0xff) << 24) | ((long) (b[i + 2] & 0xff) << 16) | ((long) (b[i + 1] & 0xff) << 8) | (b[i] & 0xff);
    }

    private void readFully(byte[] b, int n) throws IOException {
        int r = readUpTo(b, n);
        if (r < n) throw new EOFException("期望 " + n + " 字节，实际 " + r);
    }

    private void skipFully(int n) throws IOException {
        long left = n;
        while (left > 0) {
            long skipped = in.skip(left);
            if (skipped > 0) {
                left -= skipped;
                continue;
            }
            if (in.read() < 0) throw new EOFException("跳过 " + n + " 字节时到达流末尾");
            left--;
        }
    }

    private int readUpTo(byte[] b, int n) throws IOException {
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) break;
            off += r;
        }
        return off;
    }

    @Override
    public void close() throws IOException {
        in.close();
    }
}
