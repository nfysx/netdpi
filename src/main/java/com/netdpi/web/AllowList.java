package com.netdpi.web;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * 终端白名单：CIDR 列表，默认只允许本机回环。
 *
 * <p>比"只绑 127.0.0.1"灵活：要给同网段某台机器用时，加一条 {@code 192.168.1.7/32} 即可，
 * 而不是把整个服务暴露出去。
 */
public final class AllowList {

    private record Cidr(byte[] network, int prefix) {
    }

    private AllowList() {
    }

    /** 解析逗号/空格分隔的 CIDR 列表；非法项忽略。 */
    public static List<Cidr> parse(String spec) {
        List<Cidr> out = new ArrayList<>();
        if (spec == null) return out;
        for (String part : spec.split("[,;\\s]+")) {
            if (part.isBlank()) continue;
            String addr = part;
            int prefix = -1;
            int slash = part.indexOf('/');
            if (slash > 0) {
                addr = part.substring(0, slash);
                try {
                    prefix = Integer.parseInt(part.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    continue;
                }
            }
            try {
                byte[] raw = InetAddress.getByName(addr).getAddress();
                if (prefix < 0) prefix = raw.length * 8;
                if (prefix < 0 || prefix > raw.length * 8) continue;
                out.add(new Cidr(raw, prefix));
            } catch (Exception ignore) {
            }
        }
        return out;
    }

    /** 判断地址是否命中任意一条（同族比较，不跨 IPv4/IPv6）。 */
    public static boolean contains(List<Cidr> list, InetAddress addr) {
        if (addr == null || list.isEmpty()) return false;
        byte[] a = addr.getAddress();
        for (Cidr c : list) {
            if (c.network.length != a.length) continue;
            int bits = c.prefix;
            boolean ok = true;
            for (int i = 0; i < a.length && ok; i++) {
                int take = Math.min(8, Math.max(0, bits - i * 8));
                if (take == 0) break;
                int mask = (0xff << (8 - take)) & 0xff;
                if ((a[i] & mask) != (c.network[i] & mask)) ok = false;
            }
            if (ok) return true;
        }
        return false;
    }
}
