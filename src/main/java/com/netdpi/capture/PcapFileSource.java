package com.netdpi.capture;

import com.netdpi.pcap.PcapReader;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/** 从本地 pcap / pcapng 文件读取（离线分析模式）。 */
public final class PcapFileSource implements CaptureSource {

    private final PcapReader reader;
    private final String label;
    private final InputStream raw;

    public PcapFileSource(Path path) throws IOException {
        this.raw = Files.newInputStream(path);
        this.reader = new PcapReader(raw);
        this.label = "文件 " + path.getFileName() + "（" + reader.formatName() + "，linktype=" + reader.linkType() + "）";
    }

    @Override
    public String describe() {
        return label;
    }

    @Override
    public PcapReader.RawFrame next() throws IOException {
        return reader.next();
    }

    @Override
    public void close() throws IOException {
        raw.close();
    }
}
