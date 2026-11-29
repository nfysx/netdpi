#!/usr/bin/env bash
# 编译共享源码到 linux/out（在 Linux / macOS 上运行）
set -e
cd "$(dirname "$0")/.."                     # 回到仓库根目录

command -v javac >/dev/null 2>&1 || { echo "[FAIL] 未找到 javac，请先安装 JDK 17+"; exit 1; }

mkdir -p linux/out
find src/main/java -name '*.java' > linux/src_list.txt
javac -encoding UTF-8 -d linux/out @linux/src_list.txt
rm -f linux/src_list.txt

echo "[OK] 编译完成：linux/out"
java -version 2>&1 | head -n 1
