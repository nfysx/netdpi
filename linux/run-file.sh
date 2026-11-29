#!/usr/bin/env bash
# 回放 pcap / pcapng 文件
# 用法： ./run-file.sh [文件路径]
set -e
cd "$(dirname "$0")/.."

[ -f linux/out/com/netdpi/Main.class ] || bash linux/build.sh

FILE="${1:-samples/demo.pcap}"
if [ ! -f "$FILE" ]; then
    echo "文件不存在：$FILE，正在生成演示文件 samples/demo.pcap ..."
    java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.Main --sample
fi

exec java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.Main --web web --mode file --file "$FILE"
