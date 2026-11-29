package com.netdpi.offense;

import java.util.List;
import java.util.Map;

/**
 * 攻击侧模块接口。
 *
 * 设计约定：
 *   · 默认不启用（需 --offense），未启用时 status=disabled；
 *   · 是否“可执行”由外部工具实际存在与否决定，不写死；
 *   · start/stop 真正启动/结束外部进程，输出进环形缓冲，动作写审计日志。
 */
public interface OffenseModule {

    String id();

    String name();

    String risk();

    String requires();

    /** disabled / unavailable / ready / running / stopped。 */
    String status();

    String reason();

    /** 只生成命令清单（不执行），用于评审与留痕。 */
    List<String> plan(Map<String, String> args);

    /** 真正启动；返回 {ok, message, pid, cmd}。 */
    Map<String, Object> start(Map<String, String> args);

    /** 停止并回收进程。 */
    Map<String, Object> stop();

    /** 最近输出（最多 200 行）。 */
    List<String> output();

    boolean running();

    /** 给界面/接口的完整状态。 */
    Map<String, Object> info();
}
