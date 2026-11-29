#!/usr/bin/env bash
# 实时抓包（需要 root 或给抓包工具授予 CAP_NET_RAW/CAP_NET_ADMIN）
# 用法： sudo ./run-live.sh [接口名] [BPF 过滤]
#   sudo ./run-live.sh eth0 "tcp port 443"
#   sudo ./run-live.sh any  "udp port 53"
set -e
cd "$(dirname "$0")/.."

[ -f linux/out/com/netdpi/Main.class ] || bash linux/build.sh

IFACE="${1:-any}"
FILTER="${2:-}"

echo "== 可用抓包接口 =="
if command -v dumpcap >/dev/null 2>&1; then
    dumpcap -D 2>/dev/null || true
elif command -v tcpdump >/dev/null 2>&1; then
    tcpdump -D 2>/dev/null || true
else
    echo "[warn] 未找到 dumpcap / tcpdump（apt install tcpdump）"
fi
echo

if [ "$(id -u)" -ne 0 ]; then
    echo "[提示] 当前不是 root。Linux 下抓包需要："
    echo "       sudo ./run-live.sh $IFACE"
    echo "       或一次性授权： sudo setcap cap_net_raw,cap_net_admin+eip \$(command -v dumpcap)"
    echo
fi

if [ -z "$FILTER" ]; then
    exec java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.Main --web web --mode live --iface "$IFACE"
else
    exec java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.Main --web web --mode live --iface "$IFACE" --filter "$FILTER"
fi
