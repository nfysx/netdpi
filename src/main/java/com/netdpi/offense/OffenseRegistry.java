package com.netdpi.offense;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 攻击侧模块登记处。
 *
 * 是否“能用”完全由运行时决定：--offense 是否开启、外部工具是否真的存在。
 * 不存在“写死的 reserved”——工具装上了就是 ready，能 start/stop 并回收进程。
 */
public final class OffenseRegistry {

    private static final boolean ENABLED = !"false".equalsIgnoreCase(System.getProperty("netdpi.offense"));
    private static final List<OffenseModule> MODULES = List.of(
            new TcpScanModule(), new HttpReplayModule(), new DnsTunnelModule(),
            new ReplayModule(), new ArpMitmModule(), new DnsSpoofModule(), new WifiCaptureModule(), new EchProbeModule(), new FlowReplayModule());

    private OffenseRegistry() {
    }

    public static boolean enabled() {
        return ENABLED;
    }

    public static List<OffenseModule> modules() {
        return MODULES;
    }

    public static OffenseModule find(String id) {
        for (OffenseModule m : MODULES) {
            if (m.id().equalsIgnoreCase(id)) return m;
        }
        return null;
    }

    public static Map<String, Object> describe() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", ENABLED);
        m.put("note", ENABLED
                ? "攻击侧已启用：可 plan（只规划）/ start（真正执行）/ stop，动作写入 data/offense-audit.log"
                : "攻击侧已关闭（启动时加了 --no-offense）；去掉该参数即可规划与执行");
        java.util.List<Map<String, Object>> rows = new java.util.ArrayList<>();
        for (OffenseModule mod : MODULES) rows.add(mod.info());
        m.put("modules", rows);
        return m;
    }

    /** 停止所有模块（进程退出前调用）。 */
    public static void stopAll() {
        for (OffenseModule m : MODULES) {
            if (m.running()) m.stop();
        }
    }
}
