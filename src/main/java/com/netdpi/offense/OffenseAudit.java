package com.netdpi.offense;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/** 攻击侧动作审计：每次 start/stop 都落一行，便于事后复盘与自证。 */
public final class OffenseAudit {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private OffenseAudit() {
    }

    public static void log(String module, String action, String detail) {
        String line = TS.format(LocalDateTime.now()) + "\t" + module + "\t" + action + "\t" + detail + "\n";
        try {
            Path p = Path.of(System.getProperty("netdpi.offense.audit", "data/offense-audit.log"));
            Path parent = p.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.writeString(p, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignore) {
            // 审计写失败不影响主流程
        }
    }
}
