#!/usr/bin/env bash
# 三套检查：能力自检 / 协议边界用例 / 健壮性模糊测试
set -e
cd "$(dirname "$0")/.."

[ -f linux/out/com/netdpi/Main.class ] || bash linux/build.sh

echo "=== 1/3 SelfTest: capability check ==="
java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.tools.SelfTest

echo
echo "=== 2/3 EdgeCaseProbe: protocol edges ==="
java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.tools.EdgeCaseProbe

echo
echo "=== 3/3 FuzzCheck: robustness ==="
java -Dnetdpi.console=utf8 -cp linux/out com.netdpi.tools.FuzzCheck

echo
echo "[PASS] all checks passed"
