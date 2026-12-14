# V8 Trace MCP 搜索与武器库分析说明

作者：Alcohol | 编码：UTF-8 中文 | 适用版本：v2.10.0

MCP 查询、采集编排、因果分析与逆向武器库全部在独立 C++20 进程 `runtime\v8trace-runtime.exe mcp` 中执行，不依赖 Node.js / Python / Rust；分析与检索工具对原始采集目录保持严格只读，且不执行日志中的任何字符串。

- **Community 社区版**：共 **39 个工具**（6 个大文件行搜索 + 5 个采集包结构检索 + 28 个社区武器库、零索引发现、异步采集编排与验真闭环工具）。
- **Professional 专业版**：共 **46 个工具**（在社区版 39 个基础上，新增 `v8trace_vmp_analyze`、`v8trace_taint_slice` 与 5 个 HTTP 因果根链工具）。

---

## 1. 在软件界面中使用

1. 点击左侧导航栏 **`06   MCP 搜索 / 分析`**。
2. 设置以下相对路径（均以 `V8Trace.exe` 所在目录为基准，亦支持中文长路径而无需改写系统注册表）：
   - **日志根目录**（`--source-root`）：允许只读读取的日志根目录（默认 `.\logs`）。
   - **索引目录**（`--index-dir`）：可复用磁盘索引缓存目录（默认 `.\mcp\index`）。
   - **导出目录**（`--export-root`）：唯一允许写入导出文件的受限目录（默认 `.\mcp\exports`）。
   - **令牌文件**（`--token-file`）：HTTP Bearer 令牌文件（默认 `.\mcp\token.txt`，自动写入当前用户 ACL）。
   - **本地端口**：默认 `17881`（仅绑定 `127.0.0.1`）。
3. **HTTP 模式**：点击 **启动 MCP**，等待状态行显示 `已监听 http://127.0.0.1:17881/mcp` 及实际工具数（`39` 或 `46`）；再点 **复制 HTTP 配置**。
   - **令牌安全策略**：界面预览框会将 Bearer Token 掩码显示为 `********`，剪贴板中复制的为完整明文配置，避免截屏泄露。
4. **stdio 模式**：无需先点击“启动 MCP”，直接点 **复制 stdio 配置** 粘贴到 MCP 客户端配置中；由客户端按需拉起独立 `v8trace-runtime.exe mcp` 子进程。复制操作只生成文本，绝不自动修改本机全局客户端配置。

---

## 2. 命令行启动

**严禁将 GUI 主程序 `V8Trace.exe` 配置为 MCP 进程**，必须调用 `.\runtime\v8trace-runtime.exe mcp`：

```powershell
# 1) 本地 stdio 模式（推荐供 Codex / Claude / Cursor 等客户端直接拉起）
.\runtime\v8trace-runtime.exe mcp `
  --transport stdio `
  --source-root .\logs `
  --index-dir .\mcp\index-stdio `
  --export-root .\mcp\exports

# 2) 本地 Streamable HTTP 模式（仅监听回环地址 127.0.0.1）
.\runtime\v8trace-runtime.exe mcp `
  --transport http `
  --bind 127.0.0.1 `
  --port 17881 `
  --source-root .\logs `
  --index-dir .\mcp\index `
  --export-root .\mcp\exports `
  --token-file .\mcp\token.txt
```

客户端配置模板见随包 [mcp-client.example.json](mcp-client.example.json)。可用选项还包含 `--checkpoint-bytes`、`--search-threads`（`0..32`）、`--query-concurrency`（`1..64`）、`--max-content-bytes`。未知启动参数会被直接拒绝。

### HTTP 端点与协议版本

- 同时支持 MCP `2026-07-28`（`server/discover` + 每请求 `_meta` / `Mcp-Protocol-Version` / `Mcp-Method` / `Mcp-Name` 头）与传统 `initialize` 协议版本（`2025-11-25`、`2025-06-18`、`2025-03-26`）。
- 仅 `GET /healthz` 无需鉴权，返回运行时身份、版本、工具总数、目录边界及并发计数；`POST /mcp` 必须携带 `Authorization: Bearer <TOKEN>`，且校验 `Origin` 仅放行回环来源；触发并发上限时返回真实 `HTTP 429 Too Many Requests` JSON-RPC 错误。
- 大结果优化：当 `v8trace_*` 工具响应超过 `64 KiB` 时，`structuredContent` 保留完整对象，`content[0].text` 输出轻量摘要以降低近半线缆体积（`read_lines` 等大文件行工具原样保留）。
- 每个工具的 `arguments` 均经过严格 Schema 校验：**传入未声明的未知参数键或越界枚举值会立即返回 JSON-RPC `-32602` 错误**，不会静默忽略。

---

## 3. 完整工具清单（46 专业版 / 39 社区版）

### 3.1 大文件逐行搜索（6 个，Community & Professional）

每个服务进程维护一个显式活动文件；切换文件前须先 `close_file`。行号均为 **1 基**，不跨行匹配。

| 工具名 | 必填参数 | 可选参数与说明 |
| --- | --- | --- |
| `open_file` | `path` | `force_rebuild`（bool）；打开 `source-root` 下不可变日志文件并后台建立稀疏行索引 |
| `get_file_status` | — | 轮询索引状态（`ready`/`indexing`/`failed`）、字节数、总行数、速度与 ETA |
| `close_file` | — | 取消待建索引并释放活动文件，保留磁盘可复用缓存 |
| `read_lines` | `start_line`, `line_count` | 读取精确行区间，保留原 CRLF/LF；含非严格 UTF-8 字节时明确标记 `lossy_utf8` |
| `search_lines` | `pattern`, `start_line`, `max_scan_lines` | `max_matches`、`regex`（RE2 正则，不支持反向引用/环视）、`case_sensitive`；通过 `next_line` 续扫 |
| `export_lines` | `start_line`, `line_count`, `output_path` | `overwrite`（bool）；原子导出精确原始字节到 `export-root` 下文件（父目录须已存在） |

### 3.2 结构化采集包检索（5 个，Community & Professional）

每个服务进程维护一个显式活动采集包；切换采集包前须先 `v8trace_close_capture`。**`capture` 必须指向含 `summary.json` 的已完成采集目录，不可传入案例复现目录。**

| 工具名 | 必填参数 | 关键参数与说明 |
| --- | --- | --- |
| `v8trace_open_capture` | `capture` | 为 `source-root` 下的采集目录建立只读磁盘投影索引；支持取消 |
| `v8trace_capture_status` | — | 轮询至 `state="ready"`，查看已索引记录数与索引边界 |
| `v8trace_close_capture` | — | 释放活动采集包并取消未完成索引 |
| `v8trace_query` | — | 精确元数据分页查询 + SQLite FTS5 全文搜索（查看端过滤 `filteringStage="viewer-only"`，不是生产端过滤）：`category`、`script`、`function`、`request`、`window`、`call`、`operation`、`activation`、`process`、`isolate`、`producer`、`session`、`context`、`url`、`identity`、`causalProducer`、`causalEpoch`、`causalTask`、`callExact`、`parentCall`、`httpResource`、`text`（FTS5 全文关键词）、`after`（续页游标）、`limit`（`1..200`）、`direction`（`forward`/`backward`） |
| `v8trace_read_evidence` | `rowId`+`generation` 或 `reference`（二选一） | `offset`（默认 0）、`limit`（`1..65536`）；按精确字节返回 `base64`，持续按 `nextOffset` 读至 `hasMore=false`，严禁把截断的 `preview` 当完整值 |

`v8trace_query` 的 `category` 仅接受真实日志/目录/报告类别枚举：`http`、`script`、`env`、`jscall`、`native`、`opcode`、`wasm`、`wasm-module`、`vmp`、`websocket`、`indexeddb`、`cookie`、`storage`、`console`、`exception`、`lifecycle`、`pointer`、`causality`、`snapshot`、`gap`、`notices`、`catalog/scripts`、`catalog/resources`、`catalog/calls`、`catalog/correlations`、`catalog/state-correlations`、`report/summary`、`report/gaps`、`report/detail-filter-summary`。

### 3.3 逆向武器库、零索引发现、采集编排与验真闭环工具（28 个社区版 + 2 个专业版）

**全部 16 个采集包级武器库与专业分析工具均支持可选参数 `capture`**（传 `--source-root` 下相对或绝对采集目录名即可直接只读分析，**无需先调 `v8trace_open_capture` 等待 SQLite 索引**；省略 `capture` 时自动作用于当前活动采集包）。若需把产物落盘，传入可选参数 `output_path`（必须落在 `--export-root` 内且目标尚不存在，否则拒绝）。涉及第二采集包的参数（`target_capture` / `other_capture` / `compare_capture`）必须落在 `--source-root` 内；`v8trace_run_capture` / `v8trace_start_capture` 的 `output_name` 必须为 `--source-root` 下尚不存在的单级安全目录名。

| 工具名 | 版本 | 参数与作用 |
| --- | --- | --- |
| `v8trace_list_captures` | Community & Pro | `limit`（`1..500`）；零索引列出 `--source-root` 下所有含 `summary.json` 的采集包及其 URL、结论、完整性与事件总数 |
| `v8trace_list_presets` | Community & Pro | 无参数；读取 `scenario_presets.json` 列出全部 21 个内置采集预设及说明 |
| `v8trace_list_scripts` | Community & Pro | `capture`（可选）、`filter`、`limit`（`1..2000`）；零索引按 SHA-256 去重列出 `catalog/scripts.jsonl` 已采集脚本清单 |
| `v8trace_get_script` | Community & Pro | `capture`（可选）、`scriptId`/`url`/`sha256`、`offset`、`limit`（`1..262144`）；零索引按偏移直读指定脚本的 UTF-8 源码片段 |
| `v8trace_list_requests` | Community & Pro | `capture`（可选）、`url`、`method`、`status`（`100..599`）、`limit`（`1..2000`）；零索引列出 `events/http.jsonl`（回退 `catalog/resources.jsonl`）请求概览与体量 |
| `v8trace_convert_pftrace` | Community & Pro | `input_path`、`output_path`（必填）、`maxBytes`（≥1024）；将 `--source-root` 下 `.pftrace` 通过纯 C++ 流式解码转为 Chrome Trace JSON 落盘至 `--export-root` |
| `v8trace_run_capture` | Community & Pro | `url`、`output_name`（必填），同步有界零-CDP 采集，全量开放高级采集选项：`preset`/`chromePath`/`headless`/`durationSeconds`/`selectiveJit`/`http`/`scripts`/`hooks`/`envAbsentProbe`/`envInterfaceProbe`/`envHostMutation`/`envInventory`/`jsCallDetail`/`nativeDetail`/`cookies`/`storage`/`indexedDB`/`webSocket`/`closureBindings`/`vmpProbe`/`contextEvents`/`normalizeHeadlessUa`/`uaBrandProfile`/`proxyServer`（含带认证 HTTP/SOCKS5 自动回环桥与凭据脱敏）/`userAgent`/`language`/`acceptLanguage`/`timezone`/`geoProfile`/`viewport`/`webrtcPolicy`/`profileDir`/`profileSeed`/`pointerInjection`/`pointerClickAuto`/坐标与拟人轨迹/`actions`/`scriptOverrides`/`wasmOverrides`/`networkOverrides`（v3 含 256 规则/16 MiB/多规则串联/`autoCors`/离线 Mock/POST 精准改写/WS 文本二进制与 Blob 拦截）/脚本函数过滤及 `extraOptions`（按 `supported_options()` 严格白名单校验） |
| `v8trace_start_capture` | Community & Pro | 同 `v8trace_run_capture` 参数；非阻塞异步启动后台采集作业并立即返回 `jobId` |
| `v8trace_job_status` | Community & Pro | `jobId`（可选，省略则列出全部作业）；查询异步采集作业状态、进度、录制状态与最终 `summary` |
| `v8trace_cancel_job` | Community & Pro | `jobId`（必填）；请求安全取消正在运行的后台采集作业 |
| `v8trace_pause_recording` | Community & Pro | `jobId`（必填）；动态暂停运行中后台采集作业的录制（需 `recordingControl=true`） |
| `v8trace_resume_recording` | Community & Pro | `jobId`（必填）；动态恢复已暂停后台采集作业的录制（需 `recordingControl=true`） |
| `v8trace_stealth_selfcheck` | Community & Pro | `chromePath`（可选，默认自动发现同级定制浏览器）、`headless`（默认 `true`）、`output_path`；运行内置 **16 项**离线回环隐身与零-CDP 全能力自检（含原生 ICU 时区跨 Worker 对齐、网络层 v3 离线短路 Mock 与 POST 请求体改写验收） |
| `v8trace_verify_purecalc` | Community & Pro | `capture`（可选）、`scriptFile` 或 `code`、`language`（`python`/`js`）、`engine`（`auto`/`python`/`node`/`d8`）、`enginePath`、`functionName`、`url`、`sinkHeader`、`sinkQueryParam`、`sinkBodyField`（支持嵌套 JSON 点路径与 `x-www-form-urlencoded`）、`sinkCookie`、`samples`、`maxSamples`（`1..200`）、`timeoutMs`（`1000..60000`）、`output_path`；自动执行本地纯算脚本（自动识别 `reconstruct_signature` 等入口并传入 `prevResponses` 与环境真值）比对多样本真值，输出匹配率、`firstDivergence` 与 `firstDiffOffset`（`v8trace/verify-purecalc/1`） |
| `v8trace_verify_replay` | Community & Pro | `capture`（可选）、`other_capture`（必填）、`url`、`expectedStatus`（`100..599`）、`output_path`；将重放/对照采集包与基线包做状态码一致性、环境首分叉与异常零容忍自动验收（`v8trace/verify-replay/1`） |
| `v8trace_decode_payload` | Community & Pro | `capture`（可选）、`hex` / `base64`（内联，无需开包）或 `requestId`/`url`/`bodyKind`（`auto`/`post`/`response`）、`format`（`auto`/`protobuf`/`grpc`/`msgpack`/`cbor`/`jwt`/`compressed`）、`output_path`；零 Schema 递归二进制协议解码（`v8trace/binary-decode/1`，支持 Protobuf `sint64`/`sfixed32`/`sfixed64`/packed varints、压缩 gRPC + `grpc-web-text`、MsgPack Ext/Timestamp、CBOR float16 与不定长字节串、JWT/JWE 与独立 `gzip`/`zstd`/`deflate`/`br` 解压） |
| `v8trace_export_env_bundle` | Community & Pro | `capture`（可选）、`script`、`limit`（`1..1000000`）、`output_path`；导出标准化补环境真值包（`env-bundle.json`）并同目录生成可直接运行的 `verify-env-bundle.js`（`v8trace/env-bundle/1`） |
| `v8trace_triage` | Community & Pro | `capture`（可选）、`output_path`；一键逆向分诊（`v8trace/triage/1`），汇总完整度、关键缺口、指纹雷达、12 种商业反爬家族、高价值 POST/鉴权请求、高阶密码常量、混淆脚本与下一步动作建议 |
| `v8trace_search_scripts` | Community & Pro | `capture`（可选）、`pattern`（必填）、`regex`、`caseSensitive`、`script`、`maxMatches`（`1..2000`）、`maxMatchesPerScript`（`1..200`）、`output_path`；跨全部已采集脚本 blob 流式全文检索（支持 RE2 正则与前后文行号） |
| `v8trace_extract_crypto` | Community & Pro | `capture`（可选）、`script`、`limit`（`1..5000`）、`output_path`；提取 WebCrypto 配对测试向量、白盒 T-Box、标准/魔改 AES S-Box 差分与 RSA/ECC（PEM/DER/JWK/模数）密钥材料 |
| `v8trace_preflight` | Community & Pro | `options`（必填 JSON 对象）；无需打开采集包，直接校验拟采配置与浏览器身份契约 |
| `v8trace_deobfuscate` | Community & Pro | `capture`（可选）、`script`、`scriptId`、`inlineComments`、`runtimeAssisted`（默认 `true`）、`output_path`；动静结合深度 AST（数值分隔符/嵌套模板字符串/`#private`/可选链保护/OB `parseInt` 旋转安全校验、数值数组/`split` CFF、不透明谓词与三元常量剪枝、OB 函数表达式代理内联、Base64/RC4 解码、自保护中和）+ `jscall` 运行时真值替换 |
| `v8trace_diff_env` | Community & Pro | `capture`（可选）、`target_capture`（可选）、`script`、`limit`（`1..1000000`）、`output_path`；WebIDL 精确 EnvDiff（`v8trace/env-diff/2`，覆盖 12 指纹面 36+ 接口），融合真实 `env-inventory` 描述符与实例/原型归属，合成 `env-patch-skeleton.js` |
| `v8trace_diff_captures` | Community & Pro | `capture`（可选）、`other_capture`（必填）、`url`、`output_path`；跨次对比 HTTP 状态/头/`postBody` SHA-256、异常与环境分叉 |
| `v8trace_export_replay` | Community & Pro | `capture`（可选）、`requestId`、`url`、`format`（`har`/`python`/`both`）、`pythonClient`（`chrome_tls`/`curl_cffi`/`requests`）、`limit`（`1..2000`）、`output_path`；导出 HAR 1.2（含 `response.content.text` 与 `mimeType`）或 `v8trace/http-replay/2` 可运行 Python 协议回放脚本（读取真实 `body`、精确 `headers_order` + 同字符串多 Token 链式串联 `chainedDependencies` + 异步 `replay_websocket()` 代码） |
| `v8trace_slice_root` | Community & Pro | `capture`（可选）、`rootId`、`url`、`requestId`、`output_path`；切片目标 HTTP 请求的最小调用 DAG、脚本清单与 WebCrypto 向量（社区版为请求窗口切片） |
| `v8trace_fingerprint_radar` | Community & Pro | `capture`（可选）、`script`、`limit`（`1..1000000`）、`output_path`；12 类风控指纹探测面覆盖度统计、12 种商业反爬家族自动识别与推荐预设 |
| `v8trace_export_html_report` | Community & Pro | `capture`（可选）、`other_capture`（可选）、`script`、`url`、`sinkValue`、`output_path`；生成零外链离线交互式单文件 HTML v2 报告（7 页签：雷达、HTTP 瀑布流、Diff、源码反混淆对比、SVG 污点 DAG、WebIDL 骨架与真值包、Hex/二进制解码） |
| `v8trace_vmp_analyze` | **仅 Professional** | `capture`（可选）、`script`、`maxIrSteps`（`1..5000`）、`maxRecords`（`1..2000000`）、`output_path`；多分发器 JSVMP 簇发现、按簇隔离虚拟 Opcode 直方图（含 `charCodeAt`/`DataView.getUint8` 与已确认 `events/vmp.jsonl`）、Handler 语义聚类、`stack-machine`/`register-machine`/`hybrid` 架构分类、基本块 CFG 与结构化 `while (__bb >= 0) { switch (__bb) }` 伪 JS 反编译（`v8trace/vmp-decompiler/4`） |
| `v8trace_taint_slice` | **仅 Professional** | `capture`（可选）、`script`、`compare_capture`（可选，双样本差分污点）、`sinkKind`、`sinkUrl`、`sinkRequestId`、`sinkHeader`、`sinkValue`、`sinkFunction`、`sinkCallId`、`sinkSlot`、`sinkSeq`、`sinkOffset`、`sinkByteOffset`、`sinkByteLength`、`taintIndexOnLookup`、`taintControlOnBranch`、`maskVmpDispatcher`、`emitCode`、`maxSliceSteps`（`1..20000`）、`maxRecords`（`1..4000000`）、`output_path`；离线语义反向污点 v4.1（跨帧 `Call*` 时序出口桥接 + BigInt/WASM `i64` 64 位无损代码生成 + `ArrayBuffer`/`DataView`/`TypedArray` 字节偏移别名 + `jscall.jsonl` 嵌入式闭包链 + WASM 模块内存隔离/`calleeFunctionIndex==0`/`call_indirect` + 64 步长与展开加密轮循环折叠 + 跨异步 Promise/WebCrypto/`SuspendGenerator` 桥接 + 标量内置与 `Proxy`/`Reflect` 陷阱转发 + WASM `v128` SIMD 与 `memory.copy`/`memory.fill` + 双样本差分 + 兼容 `verify_purecalc` 的 JS/Python `reconstruct_signature` 代码生成） |

### 3.4 HTTP 因果根链工具（5 个，仅 Professional）

需先 `v8trace_open_capture` 打开含 `http-root-chain` 原生因果记录的采集包：

| 工具名 | 必填参数 | 可选参数与作用 |
| --- | --- | --- |
| `v8trace_causal_roots` | — | `limit`（`1..500`）、`cursor`、`offset`、`generation`；分页列出已观察的 HTTP 请求根及真实闭合状态 |
| `v8trace_causal_root` | `rootId`, `generation` | 查看单个 HTTP 根的起点、未决节点数（`pendingCount`）与证明原因 |
| `v8trace_causal_nodes` | `rootId`, `generation` | `direction`（`upstream`/`downstream`）、分页参数；遍历同步/异步/资源/消息桥节点 |
| `v8trace_causal_checkpoints` | `rootId`, `generation` | `direction`、`kindPrefix`（空/`crypto-`/`dom-`/`http-`）；读取加密复制输入/输出、DOM 变更与 HTTP 检查点 |
| `v8trace_request_functions` | `rootId`, `generation` | `channel`（`jscall`/`native`/`opcode`/`wasm`/`http`）、`direction`、`includeAfterRequest`、`script`、`function`、`limit`（`1..200`）；逐次列出请求路径上的函数激活，配合返回的 `rowId` 与行内 `generation` 交给 `v8trace_read_evidence` 读完整参数 |

---

## 4. 推荐工作流与显式预算边界

### 推荐调用顺序

1. **打开并先查健康度**：`v8trace_open_capture` → `v8trace_capture_status` 至 `ready` → `v8trace_query(category="report/summary")` 与 `category="report/gaps"`。
2. **定位请求与脚本**：`v8trace_query(category="http", url="...")` 锁定目标请求与目标签名值；有需要时走 `v8trace_causal_*` 与 `v8trace_request_functions`。
3. **直上武器库提纯**：
   - 补环境路线：`v8trace_taint_slice`（专业版收敛最小环境集）→ `v8trace_diff_env`（生成骨架/定位首差异）→ `v8trace_export_replay`（生成回放脚本）→ `v8trace_diff_captures`（200 vs 403 排障）。
   - 纯算路线：`v8trace_deobfuscate`（去混淆）→ `v8trace_slice_root`（最小根切片与 WebCrypto 向量）→ `v8trace_vmp_analyze` + `v8trace_taint_slice`（专业版 VMP 穿透与反向污点 SSA/DAG）。
4. **回查原值核验**：对任何关键 `rowId` 或 `blobRef`，用 `v8trace_read_evidence` 读到 `hasMore=false`，或对超大原文用 `open_file` + `search_lines` + `read_lines` / `export_lines` 验证精确原始字节。

### 硬预算与安全边界

- 单次读取最多 `100000` 行，默认内容预算 `16 MiB`、单行上限 `64 MiB`；单次搜索最多 `10000` 个命中。
- 单条 JSON-RPC 请求上限 `1 MiB`，响应上限 `32 MiB`，`v8trace_read_evidence` 单片上限 `65536` 字节。触限返回明确错误，不静默截断，缩小分页或改用 `export_lines` / `output_path` 落盘。
- 所有路径规范化后严格禁闭在 `--source-root` 与 `--export-root` 内，拒绝目录穿越与越界符号链接。
- 结构化投影、因果图与武器库输出均为只读分析结果；日志不完整导致的 `partial` / `completeCausality=false` / `byteDataflowProven=false` 一律原样保留。
