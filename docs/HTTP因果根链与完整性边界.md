# HTTP 因果根链、DOM/WebCrypto 插桩与完整性边界

作者：Alcohol | 编码：UTF-8 中文 | 适用版本：v2.5.0

本文整合 Professional 专业版 HTTP 首栈全链因果模型、DOM/WebCrypto 检查点、文件级运行日志规范、后台 HTTP 排空、常驻 Job 工作批次模型及 Perfetto 有界持续落盘协议。

---

## 1. HTTP 首栈因果链与检查点（预设 ㉑ `http-root-chain`）

### 1.1 请求前因链的真实起止

请求前因链为：**实际触发入口 → 同步调用与异步登记/触发 → DOM 依赖 → WebCrypto 加密输入/输出 → 参数与 payload 组装 → 编码/序列化 → HTTP 发送位置**。

- HTTP 发送时的同步调用栈仅是其中一个观察点；采集必须在触发动作前启动，事后开启无法补回历史。
- 上游只沿真实父任务、异步登记/触发关系与唯一匹配的原生 IPC 身份回溯，绝不按 URL、时间邻近或同 OS 线程拼凑无关请求；请求发出后的回调与资源结束在独立的 `downstream` 方向查看。
- 三个关联开关均默认关闭，仅走原生通道（无 CDP/JS 包装兜底），预检核验浏览器描述符的协议与补丁哈希：
  - `httpRootTrace`：原生任务、微任务、资源、Worker、IPC 消息与 HTTP 首栈账本。
  - `cryptoTrace`（需配合 `httpRootTrace`）：WebCrypto 规范化后实际复制输入与原生完成点结果/异常（非导出 `CryptoKey` 内部原始密钥材料仍按边界披露）。
  - `domTrace`（需配合 `httpRootTrace`）：每 document/录制 epoch 建一次原生 DOM 基线并增量记录增删改查；HTTP 点按精确 `document`/`baseline`/`revision` 引用，不执行 JS/getter，不强制布局，不含计算样式/UA Shadow。

### 1.2 因果存储与逐函数调试

- 新配套内核使用 `v8trace/causal-event/2` 直接写入 Perfetto 注解字段，宿主兼容旧字符串封装并将原生 `uint64` 身份无损恢复为十进制字符串。
- 在 UI **`05   HTTP 根链 / 插桩`** 建只读磁盘图索引，选中根后可查看：上游触发链、参数/DOM/HTTP 检查点、下游后代结束，以及 **逐函数 / 方法插桩**（可选 `jscall`/`native`/`opcode`/`wasm`/`http` 通道，支持 `includeAfterRequest` 切换，单次读取上限 64 KiB，读至 `hasMore=false`）。
- 图根 `rootId` 与图 `generation` 为当前只读索引会话标识，与证据行内 `generation` 分开使用。

### 1.3 文件直写运行日志（退出码 `74`）

- 原生插桩直写 trace/JSONL，不经页面 `console.log` 或终端刷屏；浏览器 stdout/stderr 重定向至 `native-output/browser-stdout.log` 与 `browser-stderr.log`。
- CLI `capture`/`import` 的运行状态、摘要与错误直写 UTF-8 `<输出路径>.runtime.jsonl`（未读出配置时写当前目录 `v8trace-runtime.jsonl`）；日志文件写入失败返回退出码 **`74`** 并停止采集，无终端打印兜底。

---

## 2. 因果模型 /3：同步消息续段、Promise 聚合与常驻 Job

- **同步 IPC 消费续段**：同步回复仅在消费点（`message-consume-point`）创建 `message-consume-continuation` 执行段，不追溯篡改旧任务父边。
- **Promise 结算与聚合来源**：弱 Promise 身份追踪先结算后 `then`/`await` 与 `all`/`allSettled`/`any` 的每个实际输入回调；`promise-provenance` 仅作来源引用（`executionObligation: false`），不阻塞已结束创建者，计入 `passiveProvenanceCount`。
- **常驻工作池 Job 拆分为“工作批次”与“任务源生命期”**：
  - 真实入队/唤醒/Join 建立 `job` 工作批次，调度通知记为 `job-notification-provenance`（独立计入 `passiveJobNotificationCount`，虚假唤醒不伪造批次）；
  - 批次结束只认原生调度点零工作/取消完成证明；`job-source-lifetime-end` 仅在真实析构时记录。
- **三项未决计数严格区分**：
  - `pendingCount`：未观测结束的执行义务或资源（含仍未结束的 Job）；
  - `startedWithoutEndCount`：已开始但尚无结束记录的作用域；
  - `localClosureMissingCount`：已结束但尚缺本地子树闭合回执的节点数。
- **严格完整度门禁**：任何常驻 Job 未闭合、启动确认超时（`native-tracing-start-ack-timeout`）、丢包、截断或未知消息桥均如实保留 `completeCausality=false` 与 `partial`。

---

## 3. 后台 HTTP 父绑定与有见证结束顺序

- **父请求与早取消绑定（`v8trace/http-parent/1`）**：Network 层在请求建立即绑定父请求 ID；重定向通知前取消时仍归属真实父请求，保留 `bodyPrefix`、原始 SHA-256、失败错误与 `ERR_ABORTED` 终态（`complete: false`、`failed`）。
- **有见证排空（`v8trace/http-drain/1`）**：同时启用 Native HTTP + NetLog 且非手动暂停模式时，时长结束后先导航至 `about:blank` 阻止新请求，增量监测原生 NetLog `REQUEST_ALIVE`（`URL_REQUEST`）至已观测请求结束并经 ≥ 1500 ms 安静窗口后再停录 flush，统计写入 `http-drain.json`；超时或未结束请求保留关键缺口。
- **自动启动前缀接管**：无暂停控制且具备排空协议时，使用 Chromium 原生 startup buffer 由唯一受控 consumer 接管，完整保留启动期已发出、受控窗口内才完成的请求头与正文（`recording-summary.json` 显式标明 startup handoff）。

---

## 4. 高吞吐 Perfetto 传输、持续落盘与字符串驻留协议

| 协议能力标识 | 解决的问题与核心约束 |
| --- | --- |
| `v8trace/trace-transport/1` | 声明支持 32 MiB 有界共享内存上限时，高量通道（详录/Opcode/VM/根链）启用 32 MiB SHM + 32 KiB 页；未声明或 Community 保持 8 MiB + 4 KiB 页，绝不越界触发断言 |
| `v8trace/perfetto-file-export/1` | 受控采集先保留完整 `trace-N.pftrace`，避免 TracingService 构建超大 JSON OOM；随后可由纯 C++ 流式解码器（`nativeFastDecode` / `convert-pftrace`）或固定 SHA-256 的上游 v56.1 `trace_processor_shell`（`SELECT EXPORT_JSON`）无损转为 `trace-N.decoded.json` |
| `v8trace/perfetto-file-export/2` | Perfetto 原生 `write_into_file` 每 1000 ms 持续排空到单一原始文件，文件上限严格绑定 `maxBytes`，最终 drain 前重发统计快照防止 `final_flush_outcome` 丢失；`nativeLiveFileWitness` 记录录制中真实文件增长 |
| `v8trace/perfetto-file-config-ipc/1` | 显式透传文件周期、uint64 文件上限与 128 位随机 owned-session 命名空间；服务端校验并可从原始 `TracePacket.trace_config` 复核 |
| `v8trace/perfetto-flush-timeout-ipc/1` | 透传 `flush_timeout_ms` 与 `data_source_stop_timeout_ms`（`100..3600000` ms）至 tracing service |
| `v8trace/perfetto-producer-commit/1` | 高流量采集显式请求 `v8trace_batch_commits_ms=0` 及时提交 SMB 块，降低 `DATA_LOSS_SMB_FULL` 丢包 |
| `v8trace/perfetto-file-io/1` | Windows 持续文件写出采用固定 64 KiB 合并写，并在 1 MiB 读取块间让出调度保证 CommitData IPC 公平性 |
| `v8trace/native-script-source/2` & `v8trace/native-script-interning/1` | 原生脚本 UTF-8 与无损 UTF-16LE 走内容寻址 blob，Perfetto 序列级 256 项 LRU 字符串驻留去重公共协议字段与重复脚本字面量，IID 单调不复用，缺失或哈希不符直接报错 |

> 诚实边界：以上任何传输/协议参数配置正确均不自动等同于零丢包或因果闭合；最终一律以原始 TraceStats（`final_flush_outcome`、`chunks_discarded`、`patches_failed`）、`gaps.jsonl` 与逐根证明报告为准。
