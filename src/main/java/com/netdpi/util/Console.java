package com.netdpi.util;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;

/**
 * 控制台输出编码。
 *
 * Windows 的 cmd / Windows Terminal 默认代码页常常不是 UTF-8，若把 UTF-8 字节直接写进去就是满屏问号。
 * 策略：
 *   1) 启动脚本显式传 -Dnetdpi.console=utf8（并执行 chcp 65001），这是推荐路径；
 *   2) 未指定时跟随控制台代码页（sun.stdout.encoding），GBK 控制台显示中文正常；
 *   3) 若该代码页根本无法表示中文（如 CP437），标记 asciiOnly，由调用方改用纯 ASCII 提示，
 *      避免用户看到一堆无法诊断的问号。
 */
public final class Console {

    private static boolean asciiOnly;
    private static String encoding = "UTF-8";

    private Console() {
    }

    public static void init() {
        try {
            encoding = resolveEncoding();
            PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, encoding);
            PrintStream err = new PrintStream(new FileOutputStream(FileDescriptor.err), true, encoding);
            System.setOut(out);
            System.setErr(err);
        } catch (Exception ignore) {
            // 编码不可用时保持 JVM 默认输出
        }
    }

    /** 当前控制台无法显示中文时为 true，调用方应改用 ASCII 文案。 */
    public static boolean asciiOnly() {
        return asciiOnly;
    }

    public static String encoding() {
        return encoding;
    }

    private static String resolveEncoding() {
        String forced = System.getProperty("netdpi.console");
        if (forced != null && !forced.isBlank()) {
            if ("utf8".equalsIgnoreCase(forced)) return "UTF-8";
            if ("gbk".equalsIgnoreCase(forced)) return "GBK";
            if ("ascii".equalsIgnoreCase(forced)) {
                asciiOnly = true;
                return "US-ASCII";
            }
        }
        if (System.console() == null) {
            return "UTF-8";                 // 重定向到文件/管道：统一 UTF-8
        }
        String nativeEnc = System.getProperty("sun.stdout.encoding");
        if (nativeEnc == null || nativeEnc.isBlank()) nativeEnc = System.getProperty("native.encoding");
        if (nativeEnc == null || nativeEnc.isBlank()) return "UTF-8";
        try {
            Charset cs = Charset.forName(nativeEnc);
            if (!cs.newEncoder().canEncode("中文")) {
                asciiOnly = true;
            }
            return cs.name();
        } catch (Exception e) {
            return "UTF-8";
        }
    }
}
