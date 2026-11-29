# NetDPI · Windows 版

本目录只放**Windows 专属的启动/编译脚本**，Java 源码与前端页面在仓库根的 `src/`、`web/`（两个平台共用一份，避免两份代码各自修改后不一致）。
编译产物输出到 `windows\out\`，与 `linux/out\` 互不干扰。

```
netdpi/
├─ src/          共享源码
├─ web/          共享前端
├─ samples/      演示 pcap
├─ windows/      ← 你在这里（脚本 + out\）
└─ linux/        Linux/macOS 脚本 + out\
```

## 1. 环境要求

| 项 | 要求 | 检查命令 |
| --- | --- | --- |
| JDK | 17 或更高（开发用 21） | `java -version`、`javac -version` |
| 抓包驱动 | 仅"实时网卡"模式需要：Npcap（Wireshark 自带） | `dumpcap -D` 能列出接口即可 |
| 浏览器 | Edge / Chrome / Firefox 任意新版 | — |

程序**没有第三方 Java 依赖**，不需要 Maven/Gradle。

## 2. 快速开始（演示模式，不需要任何权限）

双击 **`run.bat`** → 自动编译 + 启动 + 打开 <http://127.0.0.1:8770/>。
演示模式会在程序内部合成 DNS / HTTP / TLS 握手 / FTP 明文口令 / DNS 隧道 / 端口扫描 / 加密隧道等报文，
走完整解析与 DPI 流水线，因此机房没装 Npcap、没有管理员权限也能演示全部功能。

## 3. 三个脚本

| 脚本 | 作用 | 说明 |
| --- | --- | --- |
| `run.bat` | 演示模式启动 | 默认端口 8770，自动开浏览器 |
| `run-live.bat [接口序号] ["BPF"]` | 实时抓网卡 | **需要管理员**；不带参数时先打印 `dumpcap -D` 列表 |
| `run-file.bat [文件]` | 回放 pcap/pcapng | 默认 `samples\demo.pcap`，不存在会自动生成 |
| `build.bat` | 只编译 | 输出 `windows\out\` |
| `test.bat` | 跑三套检查 | 能力自检 / 边界用例 / 模糊测试 |

示例：

```bat
run-live.bat 15 "tcp port 443"
run-file.bat D:\captures\demo.pcapng
run.bat --port 9000 --host 0.0.0.0
```

## 4. 实时抓包注意点

1. **以管理员身份运行**（右键 → 以管理员身份运行）。非管理员时 Npcap 可能拒绝打开网卡。
2. 安装 Npcap 时如果勾选了 "Restrict Npcap driver's access to Administrators only"，普通用户一定抓不到。
3. 接口序号来自 `dumpcap -D`，例如 `15. \Device\NPF_{...} (以太网)`，`run-live.bat 15` 即可。
4. 抓本机回环流量需要 Npcap 安装时勾选 **Support loopback traffic capture**，接口名为
   `Adapter for loopback traffic capture`。
5. 只监听 `127.0.0.1` 是默认行为，不会触发 Windows 防火墙提示；需要局域网访问时用 `--host 0.0.0.0`。

## 5. 常见问题

| 现象 | 处理 |
| --- | --- |
| `java` 不是内部或外部命令 | 装 JDK 并把 `bin` 加入 PATH，重新打开命令行 |
| 实时模式报"抓包进程启动失败：... access denied" | 用管理员运行；或重装 Npcap 取消"仅管理员" |
| 抓不到包但状态是"抓包中" | 接口序号不对，或 BPF 过滤写错（先用空过滤试） |
| 端口被占用 | 程序会自动顺延 8771/8772…；也可 `--port 9000` |
| 控制台中文乱码 | 脚本已 `chcp 65001`；IDE 里运行请把控制台编码设为 UTF-8 |
| 页面打不开 | 看命令行打印的"服务地址"；端口可能被顺延了 |

## 6. 清理

删除 `windows\out\` 即可，源码与前端不受影响；重新 `build.bat` 会再生成。
