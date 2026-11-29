package com.netdpi.dpi;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;

/**
 * 单向 TCP 流重组：按序列号把乱序/重传的段拼回字节流，供 HTTP、TLS 等 DPI 解析使用。
 * 这是一个"教学级"实现：不做窗口流量控制、不支持 32 位序号回绕，但足以覆盖课堂实验。
 */
public final class Reassembler {

    private static final int MAX_PENDING_BYTES = 512 * 1024;

    private final TreeMap<Long, byte[]> pending = new TreeMap<>();
    private long pendingBytes;
    private long nextSeq = -1;
    private long delivered;

    /**
     * 收到 SYN：一条新的 TCP 连接开始，丢弃旧流状态，并让首个数据段落在 seq+1
     * （SYN 本身占用 1 个序号）。
     */
    public void syn(long seq) {
        pending.clear();
        pendingBytes = 0;
        delivered = 0;
        nextSeq = (seq + 1) & 0xffffffffL;
    }

    /** 投入一个 TCP 段，返回本次可交付的、按序的字节块。 */
    public List<byte[]> add(long seq, byte[] data, int off, int len) {
        List<byte[]> out = new ArrayList<>(1);
        if (len <= 0) return out;
        long s = seq & 0xffffffffL;
        if (nextSeq < 0) nextSeq = s;
        if (s < nextSeq) {
            long skip = nextSeq - s;
            if (skip >= len) return out;            // 纯重传
            off += (int) skip;
            len -= (int) skip;
            s += skip;
        }
        if (s == nextSeq) {
            byte[] chunk = Arrays.copyOfRange(data, off, off + len);
            out.add(chunk);
            delivered += chunk.length;
            nextSeq += chunk.length;
            while (true) {
                byte[] next = pending.remove(nextSeq);
                if (next == null) break;
                out.add(next);
                delivered += next.length;
                nextSeq += next.length;
                pendingBytes -= next.length;
            }
        } else {
            if (pendingBytes + len > MAX_PENDING_BYTES) {
                pending.clear();
                pendingBytes = 0;
            }
            pending.put(s, Arrays.copyOfRange(data, off, off + len));
            pendingBytes += len;
        }
        return out;
    }

    public long deliveredBytes() {
        return delivered;
    }

    public void reset() {
        pending.clear();
        pendingBytes = 0;
        nextSeq = -1;
        delivered = 0;
    }
}
