# 变更请求：NetDPI 1.0（本会话交付 + pcap 文件上传）

| 项 | 内容 |
| --- | --- |
| 变更编号 | CR-1.0 |
| 提出人 | nfysx |
| 影响范围 | 采集模式、Web 接口、前端交互、文档与发布物 |
| 目标版本 | 1.0（已在 main 交付）／1.1（本次上传功能） |
| 状态 | 待评审（本 PR） |

## 1. 背景

课程实验需要一个「能抓包、能解析、能解释」的网络流量检测程序。本会话把项目从骨架做到可交付：
实时/文件两种采集、L2–L7 解析、加密流量判定、告警预分析、Web 可视化、四套自动化检查、三份文档与可下载发布包。

本次变更（CR 主体）把 pcap 文件模式的交互从「手填服务器路径」改为「浏览器上传文件」，
并附上本会话的整体交付记录，便于评审与回溯。

## 2. 变更清单

### 2.1 本次新增（本 PR）

| # | 变更 | 文件 |
| --- | --- | --- |
| 1 | `POST /api/upload`：接收 pcap/pcapng，落盘 `data/uploads/`，返回路径 | `web/WebServer.java` |
| 2 | 上传改用**流式落盘**（不再把请求体读进堆），上限 256 MB | `web/WebServer.java` |
| 3 | 双重校验：扩展名（.pcap/.pcapng）+ 文件头魔数（pcap 四种 + pcapng） | `web/WebServer.java` |
| 4 | 上传文件保留 20 个，超出按时间清理 | `web/WebServer.java` |
| 5 | 前端改为 `<input type="file">`，带上传进度、已选文件信息、「用样例」快捷入口 | `web/index.html`、`web/app.js`、`web/style.css` |
| 6 | 文件模式启动前校验「已上传」，未上传给出明确提示 | `web/app.js` |
| 7 | 帮助页、README、架构文档接口表同步 | `web/index.html`、`README.md`、`docsrc/doc2_architecture.py`、`docs/NetDPI-1.0-architecture.docx` |

### 2.2 本会话已合并到 main 的交付（记录）

- 采集：dumpcap/tcpdump 子进程 + pcap/pcapng 回放；移除内置演示流量（`--mode` 仅 live/file）。
- 解析：Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP/ARP/SLL；TCP 重组；HTTP/TLS(SNI/JA3/JA4/ECH)/DNS。
- 加密流量：封装握手、分片、高熵、DoH、JA4 指纹库、环境基线（时间衰减 + TSV 持久化）。
- 告警：16 条规则 + 3 条基线规则；预分析输出结论/多因子置信度/依据/相关报文/IOC/ATT&CK/建议。
- 攻击侧：4 个模块（报文重放/ARP 中间人/DNS 伪造/Wi-Fi 握手），`--offense` 启用，进程式执行 + 审计。
- 工具：SelfTest、EdgeCaseProbe(42)、FuzzCheck(12 万帧)、Bench。
- 交付物：三份 Word 文档 + `docsrc` 生成脚本；`release.ps1` 打包 Windows/Linux/源码三件套；MIT 许可。

## 3. 影响分析

| 维度 | 影响 | 说明 |
| --- | --- | --- |
| 兼容性 | **有** | 前端不再接受手填路径；脚本/命令行 `--file` 行为不变 |
| 接口 | 新增 | `/api/upload`；其余接口不变 |
| 依赖 | 无 | 仍为零第三方依赖，仅用 JDK 标准库 |
| 数据 | 新增目录 | `data/uploads/`，已在 `.gitignore` 中排除 |
| 安全 | 增强 | 文件头校验挡住伪装扩展名；路径做归一化与目录约束 |
| 性能 | 无回退 | 上传走流式写盘；解析路径未改动 |

## 4. 验证

| 用例 | 步骤 | 期望 | 实际 |
| --- | --- | --- | --- |
| 上传-正常 | `POST /api/upload?name=demo.pcap`（26 600 B） | 200 + 落盘路径 | `data/uploads/<ts>-demo.pcap`，`format=pcap` |
| 回放-上传文件 | `/api/start {mode:file, file:<路径>}` | 回放完成 | 140 包 / 9 告警 / 0 错误 |
| 拒绝-扩展名 | `name=x.txt` | 400 | 400 |
| 拒绝-伪装 | README 改名 `.pcap` | 400（魔数不符） | 400 |
| 清理 | 超过 20 个上传文件 | 保留最新 20 | 逻辑已实现（pruneUploads） |
| 回归 | `windows/test.bat` | 三套全绿 | SelfTest / EdgeCaseProbe / FuzzCheck 全 PASS |

界面：pcap 模式显示「选择文件 / 未选择文件」+ 服务端当前文件 + 「用样例」按钮（截图见 PR 描述）。

## 5. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| 大文件上传占满磁盘 | 256 MB 上限 + 只保留最近 20 个 + 每次上传后清理 |
| 恶意文件名（`../`） | 文件名白名单替换非法字符 + `normalize()` 后校验仍在 `data/uploads` 内 |
| 浏览器并发上传 | 前端单文件串行；服务端按请求独立落盘 |
| 端口被占用 | 沿用原有 20 次顺延 |

## 6. 回滚

```bash
git revert <本 PR 合并提交>      # 仅回滚上传功能
```

回滚后 pcap 模式恢复为手填路径（`web/app.js` 旧逻辑），服务端 `/api/upload` 路由可保留不调用。
发布物回滚到 `v1.0`（`dist/` 与 Release 附件仍在）。

## 7. 后续

- 合并后重新打包发布 `v1.1`（`release.ps1`），附 SHA256SUMS。
- 可选：上传目录改为可配置（`--upload-dir`）、断点续传、压缩 pcap 支持。
