#!/usr/bin/env bash
# 启动 NetDPI（默认演示流量 + 自动打开浏览器）
# 用法： ./run.sh [--port 8770] [--host 0.0.0.0] [--mode live --iface eth0]
set -e
cd "$(dirname "$0")/.."

[ -f linux/out/com/netdpi/Main.class ] || bash linux/build.sh

exec java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.Main --web web "$@"
