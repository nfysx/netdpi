# NetDPI · Linux / macOS 版

本目录只放 **Linux / macOS 专属脚本**，Java 源码与前端在仓库根的 `src/`、`web/`（两平台共用，避免代码漂移）。
编译产物输出到 `linux/out/`。

```
netdpi/
├─ src/          共享源码
├─ web/          共享前端
├─ samples/      演示 pcap
├─ windows/      Windows 脚本 + out\
└─ linux/        ← 你在这里（脚本 + out/）
```

## 1. 环境要求

```bash
java -version      # 需要 17+
javac -version
# 实时抓包二选一：
sudo apt install tcpdump          # Debian/Ubuntu
sudo dnf install tcpdump          # Fedora/RHEL
# 或 dumpcap（wireshark-common）
```

## 2. 首次运行

```bash
cd netdpi/linux
chmod +x *.sh        # 从 Windows 拷贝过来时需要一次
./run.sh             # 演示模式，自动编译 + 打开 http://127.0.0.1:8770/
```

## 3. 脚本一览

| 脚本 | 作用 |
| --- | --- |
| `./build.sh` | 只编译到 `linux/out/` |
| `./run.sh` | 演示模式启动（可追加 `--port`、`--host`、`--mode`） |
| `./run-live.sh [接口] ["BPF"]` | 实时抓包（默认接口 `any`） |
| `./run-file.sh [文件]` | 回放 pcap/pcapng，默认 `samples/demo.pcap` |
| `./test.sh` | 三套检查：SelfTest / EdgeCaseProbe / FuzzCheck |

示例：

```bash
sudo ./run-live.sh eth0 "tcp port 443"
sudo ./run-live.sh any  "udp port 53"
./run-file.sh /tmp/capture.pcapng
./run.sh --host 0.0.0.0 --port 9000
```

## 4. 抓包权限（Linux 的关键点）

实时抓包需要 `CAP_NET_RAW` + `CAP_NET_ADMIN`。三种做法，任选其一：

```bash
# ① 直接用 sudo（最省事）
sudo ./run-live.sh eth0

# ② 给 dumpcap 一次性授权，之后普通用户即可抓包
sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v dumpcap)"

# ③ tcpdump 同样可以授权
sudo setcap cap_net_raw,cap_net_admin+eip "$(command -v tcpdump)"
```

注意：

- 用 `-i any` 时内核给出的链路类型是 `LINKTYPE_LINUX_SLL` / `SLL2`（带 16/20 字节伪首部），
  本项目已支持这两种链路类型，界面"链路层"一栏会显示 `Linux SLL`。
- 在容器里抓宿主机流量需要 `--network host` 且具备相应 capabilities。
- WSL2 里抓的是 WSL 虚拟网卡，宿主流量需要在 Windows 侧抓。

## 5. 常见问题

| 现象 | 处理 |
| --- | --- |
| `Permission denied` / `socket: Operation not permitted` | 用 sudo，或按上面 `setcap` 授权 |
| `未找到 dumpcap / tcpdump` | 安装 tcpdump；`run-live.sh` 会打印检测结果 |
| 接口名不确定 | `sudo dumpcap -D` 或 `tcpdump -D` |
| 端口被占用 | 自动顺延；或 `--port 9000` |
| 局域网访问不到 | 默认只监听 `127.0.0.1`，加 `--host 0.0.0.0` 并放行防火墙 |
| 中文乱码 | 终端 `LANG` 设为 `*.UTF-8`（一般是默认） |

## 6. 清理

```bash
rm -rf linux/out
```
