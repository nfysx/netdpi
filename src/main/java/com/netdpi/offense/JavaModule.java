package com.netdpi.offense;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 纯 Java 攻击侧模块基类：不依赖外部工具，跨平台可用。
 *
 * 与 {@link ProcessModule}（调外部程序）区分：
 *   · 状态只看「是否在跑」，没有工具路径问题；
 *   · 动作在守护线程里执行，stop() 置标志位后由线程自行收尾；
 *   · 输出仍进同一个环形缓冲，界面与审计的表现一致。
 */
abstract class JavaModule implements OffenseModule {

    private static final int LOG_LINES = 200;

    private final Deque<String> log = new ArrayDeque<>();
    private volatile Thread worker;
    private volatile boolean stopping;
    private volatile long startedAt;
    private volatile long stopAt;
    private volatile String lastError = "";
    private volatile int done;
    private volatile int total;
    private final java.util.concurrent.atomic.AtomicLong lineCount =
            new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong droppedCount =
            new java.util.concurrent.atomic.AtomicLong();

    /** 线程主体；实现里循环检查 {@link #stopping()}。 */
    protected abstract void run(Map<String, String> args) throws Exception;

    protected boolean stopping() {
        return stopping;
    }

    protected void log(String line) {
        lineCount.incrementAndGet();
        synchronized (log) {
            log.addLast(line);
            while (log.size() > LOG_LINES) {
                log.pollFirst();
                droppedCount.incrementAndGet();
            }
        }
        FindingsBridge.offer(id(), line);   // 联动：纯 Java 模块的发现同样进告警
    }

    protected void progress(int finished, int all) {
        this.done = finished;
        this.total = all;
    }

    @Override
    public boolean running() {
        Thread t = worker;
        return t != null && t.isAlive() && !stopping;
    }

    @Override
    public String status() {
        if (!OffenseRegistry.enabled()) return "disabled";
        if (running()) return "running";
        if (stopAt > 0) return "stopped";
        return "ready";
    }

    @Override
    public String reason() {
        if (!OffenseRegistry.enabled()) return "未启用：启动时加 --offense";
        if (running()) {
            return (total > 0 ? ("进行中 " + done + "/" + total) : "运行中") + "，启动于 " + startedAt;
        }
        if (!lastError.isEmpty()) return lastError;
        if (stopAt > 0) return "已停止（" + (done) + " 项完成）";
        return "就绪（纯 Java 实现，无外部依赖）";
    }

    @Override
    public Map<String, Object> start(Map<String, String> args) {
        Map<String, Object> res = new LinkedHashMap<>();
        if (!OffenseRegistry.enabled()) {
            res.put("ok", false);
            res.put("message", "攻击侧未启用：启动时加 --offense");
            return res;
        }
        if (running()) {
            res.put("ok", false);
            res.put("message", "该模块已在运行，先 stop");
            return res;
        }
        stopping = false;
        stopAt = 0;
        lastError = "";
        done = 0;
        total = 0;
        startedAt = System.currentTimeMillis();
        Map<String, String> copy = new LinkedHashMap<>(args);
        threadSafeLogClear();
        Thread t = new Thread(() -> {
            try {
                run(copy);
                log("[done] 完成");
                if (!stopping) stopAt = System.currentTimeMillis();   // 自然结束也标记为已停止
            } catch (Exception e) {
                lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
                log("[error] " + lastError);
            }
        }, "offense-" + id());
        t.setDaemon(true);
        worker = t;
        t.start();
        OffenseAudit.log(id(), "start", describeArgs(args));
        res.put("ok", true);
        res.put("message", "已启动（纯 Java 模块）");
        res.put("cmd", describeArgs(args));
        return res;
    }

    private void threadSafeLogClear() {
        synchronized (log) {
            log.clear();
        }
    }

    private static String describeArgs(Map<String, String> args) {
        StringBuilder sb = new StringBuilder();
        args.forEach((k, v) -> {
            if (sb.length() > 0) sb.append(' ');
            sb.append(k).append('=').append(v);
        });
        return sb.toString();
    }

    @Override
    public Map<String, Object> stop() {
        Map<String, Object> res = new LinkedHashMap<>();
        stopping = true;
        Thread t = worker;
        if (t != null) {
            try {
                t.join(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        stopAt = System.currentTimeMillis();
        OffenseAudit.log(id(), "stop", "done=" + done + "/" + total);
        res.put("ok", true);
        res.put("message", "已停止（完成 " + done + "/" + total + "）");
        return res;
    }

    @Override
    public List<String> output() {
        synchronized (log) {
            return new ArrayList<>(log);
        }
    }

    @Override
    public List<String> plan(Map<String, String> args) {
        List<String> out = new ArrayList<>();
        out.add("# 纯 Java 模块，无需外部工具；以下为将要执行的动作");
        for (String s : describe(args)) out.add(s);
        return out;
    }

    /** 每个模块给出自己的“动作说明”。 */
    protected abstract List<String> describe(Map<String, String> args);

    @Override
    public Map<String, Object> info() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id());
        m.put("name", name());
        m.put("risk", risk());
        m.put("requires", requires());
        m.put("status", status());
        m.put("reason", reason());
        m.put("running", running());
        m.put("tool", "内置（纯 Java）");
        m.put("cmd", describeArgs(lastArgs));
        m.put("startedAt", startedAt);
        m.put("elapsedMs", startedAt > 0 ? Math.max(0, System.currentTimeMillis() - startedAt) : 0);
        m.put("progress", total > 0 ? (done + "/" + total) : (done + ""));
        m.put("lines", lineCount.get());
        m.put("dropped", droppedCount.get());
        m.put("output", output());
        return m;
    }

    private Map<String, String> lastArgs = new LinkedHashMap<>();

    /** 记录最近一次参数，供 info() 展示。 */
    protected void remember(Map<String, String> args) {
        lastArgs = new LinkedHashMap<>(args);
    }
}
