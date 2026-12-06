package com.netdpi.offense;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 基于外部进程的攻击侧模块基类。
 *
 * 选择“调外部工具”而不是 JNI：零依赖、跨平台、每个动作都能被审计；
 * 想换成纯 Java 发送原始帧时，只要覆写 {@link #launch} 即可，接口不用动。
 */
abstract class ProcessModule implements OffenseModule {

    /** 输出环形缓冲上限：长期跑（nuclei/httpx）可调大，默认 400 行。 */
    private static final int LOG_LINES = Math.max(50,
            Integer.getInteger("netdpi.offense.maxOutput", 400));
    /** 自动超时（秒）：0 表示不限制，适合“跑完为止”的扫描类模块。 */
    private static final int TIMEOUT_SEC = Math.max(0,
            Integer.getInteger("netdpi.offense.timeoutSec", 0));

    private final Deque<String> log = new ArrayDeque<>();
    private final List<Process> procs = new ArrayList<>();
    private volatile String state = "";
    private volatile String reason = "";
    private volatile String cmdline = "";
    private volatile long startedAt;
    private final java.util.concurrent.atomic.AtomicLong lineCount =
            new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong droppedCount =
            new java.util.concurrent.atomic.AtomicLong();
    /** 运行代际：每 start 自增，看门狗只对同代运行生效（防止旧定时器停掉新任务）。 */
    private final java.util.concurrent.atomic.AtomicLong generation =
            new java.util.concurrent.atomic.AtomicLong();

    /** 候选可执行文件（绝对路径），按顺序尝试。 */
    /** 模块自己写一行输出（不经过外部进程），走同一套缓冲与联动。 */
    protected void note(String line) {
        lineCount.incrementAndGet();
        synchronized (log) {
            log.addLast(line);
            while (log.size() > LOG_LINES) {
                log.pollFirst();
                droppedCount.incrementAndGet();
            }
        }
        FindingsBridge.offer(id(), line);
    }

    protected abstract List<String> toolCandidates();

    /** 生成要执行的命令列表（可能多条，例如 ARP 双向）。 */
    protected abstract List<List<String>> commands(Map<String, String> args) throws IOException;

    /** 文件形式的工具（.bat/.cmd 在 Windows 上需要 cmd /c 包装）。 */
    protected List<String> wrap(List<String> cmd) {
        String exe = cmd.get(0).toLowerCase();
        if (exe.endsWith(".bat") || exe.endsWith(".cmd")) {
            List<String> out = new ArrayList<>();
            out.add("cmd");
            out.add("/c");
            out.addAll(cmd);
            return out;
        }
        return cmd;
    }

    /** 解析工具路径：-Dnetdpi.tool.<id> 优先，其次候选路径，最后 PATH。 */
    protected String tool() {
        String override = System.getProperty("netdpi.tool." + id());
        if (override != null && !override.isBlank()) {
            File f = new File(override);
            if (f.isFile()) return f.getAbsolutePath();
            return override;             // 允许命令名（走 PATH）
        }
        for (String c : toolCandidates()) {
            File f = new File(c);
            if (f.isFile()) return f.getAbsolutePath();
        }
        String path = System.getenv("PATH");
        if (path != null) {
            for (String dir : path.split(File.pathSeparator)) {
                for (String name : new String[]{id(), id() + ".exe", id() + ".bat"}) {
                    File f = new File(dir, name);
                    if (f.isFile()) return f.getAbsolutePath();
                }
            }
        }
        return null;
    }

    @Override
    public boolean running() {
        synchronized (procs) {
            boolean had = !procs.isEmpty();
            procs.removeIf(p -> !p.isAlive());     // 顺手回收已退出的句柄
            if (had && procs.isEmpty() && startedAt > 0) {
                state = "stopped";                 // 自然跑完：状态与输出保持一致
            }
            return !procs.isEmpty();
        }
    }

    @Override
    public String status() {
        if (running()) return "running";
        if (!OffenseRegistry.enabled()) return "disabled";
        if ("stopped".equals(state)) return "stopped";
        return tool() != null ? "ready" : "unavailable";
    }

    @Override
    public String reason() {
        if (running()) return "运行中，启动于 " + startedAt;
        if (!OffenseRegistry.enabled()) return "未启用：启动时加 --offense";
        String t = tool();
        if (t == null) return "缺少外部工具：" + String.join(" / ", toolCandidates().subList(
                0, Math.min(2, toolCandidates().size())));
        if ("stopped".equals(state)) return "已停止（工具 " + t + "）";
        return "就绪（工具 " + t + "）";
    }

    @Override
    public List<String> plan(Map<String, String> args) {
        List<String> out = new ArrayList<>();
        String t = tool();
        out.add("# 工具: " + (t == null ? "未找到（plan 仍按默认命令给出）" : t));
        try {
            for (List<String> cmd : commands(args)) out.add(String.join(" ", cmd));
        } catch (IOException e) {
            out.add("# 参数构建失败: " + e.getMessage());
        }
        return out;
    }

    @Override
    public Map<String, Object> start(Map<String, String> args) {
        Map<String, Object> res = new LinkedHashMap<>();
        if (!OffenseRegistry.enabled()) {
            res.put("ok", false);
            res.put("message", "攻击侧未启用：启动时加 --offense");
            return res;
        }
        String t = tool();
        if (t == null) {
            res.put("ok", false);
            res.put("message", "缺少外部工具：" + toolCandidates());
            return res;
        }
        if (running()) {
            res.put("ok", false);
            res.put("message", "该模块已在运行，先 stop");
            return res;
        }
        try {
            List<List<String>> cmds = commands(args);
            if (cmds.isEmpty()) {
                res.put("ok", false);
                res.put("message", "参数不足，无法生成命令");
                return res;
            }
            List<String> first = wrap(cmds.get(0));
            ProcessBuilder pb = new ProcessBuilder(first);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            synchronized (procs) {
                procs.add(p);
            }
            pump(p, first);
            for (int i = 1; i < cmds.size(); i++) {
                List<String> c = wrap(cmds.get(i));
                ProcessBuilder pb2 = new ProcessBuilder(c);
                pb2.redirectErrorStream(true);
                Process p2 = pb2.start();
                synchronized (procs) {
                    procs.add(p2);
                }
                pump(p2, c);
            }
            cmdline = String.join(" ", first);
            startedAt = System.currentTimeMillis();
            lineCount.set(0);
            droppedCount.set(0);
            state = "running";
            armTimeout(generation.incrementAndGet());
            OffenseAudit.log(id(), "start", cmdline);
            res.put("ok", true);
            res.put("message", "已启动");
            res.put("pid", p.pid());
            res.put("cmd", cmdline);
            return res;
        } catch (IOException e) {
            stop();                                   // 可能是第 2、3 条命令失败，先回收已起的进程
            reason = e.getClass().getSimpleName() + ": " + e.getMessage();
            OffenseAudit.log(id(), "start-failed", reason);
            res.put("ok", false);
            res.put("message", "启动失败：" + reason);
            return res;
        }
    }

    /** 长期跑的兜底：到点自动 stop，并写一条 timeout 审计；只对同一代运行生效。 */
    private void armTimeout(long gen) {
        if (TIMEOUT_SEC <= 0) return;
        Thread w = new Thread(() -> {
            try {
                Thread.sleep(TIMEOUT_SEC * 1000L);
            } catch (InterruptedException e) {
                return;
            }
            if (generation.get() != gen) return;      // 已经换了新一次运行，旧看门狗退出
            if (running()) {
                stop();
                OffenseAudit.log(id(), "timeout", TIMEOUT_SEC + "s");
            }
        }, "offense-timeout-" + id());
        w.setDaemon(true);
        w.start();
    }

    private void pump(Process p, List<String> cmd) {
        Thread t = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    lineCount.incrementAndGet();
                    synchronized (log) {
                        log.addLast(line);
                        while (log.size() > LOG_LINES) {
                            log.pollFirst();
                            droppedCount.incrementAndGet();
                        }
                    }
                    try {
                        FindingsBridge.offer(id(), line);   // 联动：命中即入告警
                    } catch (RuntimeException ignore) {
                        // 单行解析失败不能中断输出读取
                    }
                }
            } catch (IOException ignore) {
            }
        }, "offense-" + id());
        t.setDaemon(true);
        t.start();
    }

    @Override
    public Map<String, Object> stop() {
        Map<String, Object> res = new LinkedHashMap<>();
        int killed = 0;
        synchronized (procs) {
            for (Process p : procs) {
                if (p.isAlive()) {
                    try {
                        p.descendants().forEach(ProcessHandle::destroyForcibly);
                    } catch (RuntimeException ignore) {
                        // 子进程可能刚好退出（IllegalStateException/UnsupportedOperationException）
                    }
                    p.destroyForcibly();
                    killed++;
                }
            }
            procs.clear();
        }
        state = "stopped";
        OffenseAudit.log(id(), "stop", "killed=" + killed + " lines=" + lineCount.get());
        res.put("ok", true);
        res.put("message", "已停止 " + killed + " 个进程");
        return res;
    }

    @Override
    public List<String> output() {
        synchronized (log) {
            return new ArrayList<>(log);
        }
    }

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
        m.put("tool", tool());
        m.put("cmd", cmdline);
        long now = System.currentTimeMillis();
        m.put("startedAt", startedAt);
        m.put("elapsedMs", startedAt > 0 ? Math.max(0, now - startedAt) : 0);
        m.put("lines", lineCount.get());
        m.put("dropped", droppedCount.get());
        m.put("maxOutput", LOG_LINES);
        m.put("timeoutSec", TIMEOUT_SEC);
        m.put("output", output());
        return m;
    }
}
