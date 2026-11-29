package com.netdpi.capture;

import com.netdpi.pcap.PcapReader;

import java.io.Closeable;
import java.io.IOException;

/** 抓包数据源抽象：实时网卡 / pcap 文件，两种实现共用一套解析与 DPI 流水线（不合成任何模拟流量）。 */
public interface CaptureSource extends Closeable {

    String describe();

    /** 返回下一帧，null 表示数据已结束。 */
    PcapReader.RawFrame next() throws IOException;
}
