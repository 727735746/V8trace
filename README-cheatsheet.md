# V8 Trace 开关与武器库速查表

作者：Alcohol | 编码：UTF-8 中文 | 适用版本：v2.10.0

完整流程见 [操作手册.md](操作手册.md)，武器库与反向污点详解见 [逆向武器库与反向污点使用说明.md](逆向武器库与反向污点使用说明.md)，46/39 工具 MCP 见 `MCP搜索分析说明.md`。

---

## 1. 先选对工具链与路线

| 场景 | 推荐入口与路径 |
| --- | --- |
| 日常取证与分析（无调试端口） | 配套定制 Chromium + 原生无 CDP（首选；原生支持 `scriptOverrides`/`wasmOverrides`/`networkOverrides` v3 含 256 规则/`autoCors`/本地 Mock+POST 精准改写+WS 文本二进制与 Blob 帧拦截、`selectiveJit` 选择性 JIT、带认证代理回环桥、UA/UA-CH 归一、原生 ICU 时区/地域对齐 `geoProfile`/`timezone`/`viewport`、动作剧本 `actions[]` 与持久化 `profileDir`、统一 `deterministicSeed`、多请求关联 `trigger/2`、`contextEvents` 与 16 项 `stealth-selfcheck`） |
| 仅有系统 Chrome / 需 CPU 采样 | 安装版 Chrome + CDP（无原生逐次 JSCall/Native/Opcode/WASM） |
| 常规补环境 + 纯协议 | ① `capture-baseline` → ② `env-protocol` → 武器库 `EnvDiff` + `ExportReplay` → 缺参补 ④/⑤/⑥/⑦ |
| 强风控站点补环境（Turnstile / Kasada / Akamai） | ① `capture-baseline` → ⑭ `env-native-probes`（零 JS wrapper）→ 专业版 `taint-slice` 收敛最小环境 → `EnvDiff` → `ExportReplay` → 403 跑 `diff-captures` |
| 纯算还原 / JSVMP / WASM | ① → ③ `jscall-structure` → ⑤ `sign-call`（专业版可配 ㉑ `http-root-chain`）→ 单脚本短窗 ⑧ `jsvmp-opcode` / ⑲ `wasm-modules` / ⑨ `wasm-execution` → 武器库四阶流水线（`deobfuscate` → `slice-root` → `vmp-analyze` → `taint-slice`） |

---

## 2. 21 个场景预设速查（统一默认预算 `4096 MiB`）

左侧“场景组合”选择仅预览，点击 **一键应用** 才整套替换通道、过滤与预算；高吞吐原生预设默认 `nativeFlushPeriodMs=250`。标记 **[定向]** 的 5 个预设必须填具体脚本 URL/文件名 glob（拒绝空白与单独 `*`）；标记 **[专业版]** 的 4 个预设在社区版被预检拒绝，不会静默降级。

| # | 预设 ID | 属性 | 默认开启的核心通道 | 典型用途 |
| --- | --- | --- | --- | --- |
| ① | `capture-baseline` | 社区 | HTTP、脚本、Console、异常 | 首次勘察低开销基线 |
| ② | `env-protocol` | 社区 | ① + Env Hook（21 类原型）+ 重定向正文 | 常规站补环境取证（不叠加 JSCall/Native/快照） |
| ③ | `jscall-structure` | 社区 | ① + 逐次 JSCall（`jsCallValues=false`） | 低开销锁定调用链与目标函数名 |
| ④ | `env-target-detail` | 社区 [定向] | ② + 定向 JSCall/Native 完整值 | 常规站环境 + 目标函数全量入参/返回 |
| ⑤ | `sign-call` | 社区 [定向] | ① + 定向 JSCall/Native 完整值 | 签名/加密函数完整入参、this、返回与异常 |
| ⑥ | `native-target` | 社区 [定向] | ① + 定向 Native 参数（不含 JSCall） | 独立采 DOM 读写、Runtime 或 WebAPI 实参 |
| ⑦ | `snapshot-target` | 社区 [定向] | ⑤ + 对象浅快照（depth 2 / nodes 256） | 需对象内部属性结构时定向加开 |
| ⑧ | `jsvmp-opcode` | **[专业版]** | ① + Ignition Opcode（5 秒短窗） | 收敛到单一脚本后采 V8 解释器指令流 |
| ⑨ | `wasm-execution` | **[专业版]** | ① + DrumBrake WASM 内部指令与类型栈 | WASM 内部逐指令与线性内存取证 |
| ⑩ | `http-protocol` | 社区 | HTTP + 重定向正文 + NetLog | 专注网络正文、头序与重放证据 |
| ⑪ | `exception-call` | 社区 | 脚本、Console、异常 + JSCall 结构 | 追反调试/环境异常触发链 |
| ⑫ | `cdp-performance` | 社区 | CDP + CPU 采样 + 性能时间线 + 生命周期 | 系统 Chrome 对照与性能采样 |
| ⑬ | `all-short` | **[专业版]** | 全通道短窗诊断（高开销） | 仅作短时诊断对照，不做新站默认 |
| ⑭ | `env-native-probes` | 社区 | ① + 原生环境 4 探针（无 JS wrapper） | 强反爬站零原型污染环境真值取证 |
| ⑮ | `closure-target` | 社区 [定向] | ① + 定向 JSCall + `closureBindings` | 捕获闭包 Context 词法槽真值 |
| ⑯ | `session-state` | 社区 | ① + Cookie + Storage | 会话态 Cookie / localStorage / sessionStorage |
| ⑰ | `websocket-state` | 社区 | ① + WebSocket 双向帧内容 | 长连接二进制/文本帧协议取证 |
| ⑱ | `indexeddb-state` | 社区 | ① + IndexedDB 事务与游标值 | 客户端持久化状态取证 |
| ⑲ | `wasm-modules` | 社区 | ① + WASM 模块 wire bytes（不关 JIT） | 无损提取网络或动态编译 WASM 字节 |
| ⑳ | `large-log-spool` | 社区 | ① + `chunkSpool` 持久 zstd 分块 | 大日志边落盘边无损封块 |
| ㉑ | `http-root-chain` | **[专业版]** | ① + 定向 JSCall/Native + `httpRootTrace` + `domTrace` + `cryptoTrace` | HTTP 首栈触发 → DOM/WebCrypto → 发送全因果链（默认关 Opcode/深快照） |

---

## 3. 核心通道、过滤与预算开关

### 3.1 Env Hook（`hooks=true`）实际覆盖的 21 类接口

由源码 `hooks.js` 提取生成 `app/v8-trace/diagnostic-hooks.js`（页面内 `v8trace://diagnostic-hooks`，无 Node 依赖）：
- 原型接口：`Navigator`、`WorkerNavigator`、`Screen`、`Document`（含 `cookie`）、`Element`、`HTMLCanvasElement`、`CanvasRenderingContext2D`、`WebGLRenderingContext`、`WebGL2RenderingContext`、`AudioContext`、`OfflineAudioContext`、`RTCPeerConnection`、`BroadcastChannel`、`ServiceWorkerContainer`、`Worker`、`SharedWorker`、`Performance`、`Storage`、`XMLHttpRequest`、`Crypto`、`SubtleCrypto`。
- 全局与内置：`WindowOrWorkerGlobalScope`（`fetch`、`setTimeout`、`setInterval`、`queueMicrotask`、`atob`、`btoa`、`eval`）及 `Math.random`。
- 若目标站校验 `Function.prototype.toString` 或原生原型链，请关闭 `hooks` 改用 **⑭ `env-native-probes`**。

### 3.2 生产端过滤规则（左侧“调用过滤”页）

- **区分大小写 glob**（不是正则）：`*` 匹配任意长度、`?` 匹配单个 UTF-16 码元，整串匹配。
- 脚本规则**不含 `/`** 时匹配去掉 `?`/`#` 后的文件名；**含 `/`** 时匹配完整 URL（含查询串）。
- 同列表多行为“或”，不同维度取“且”，**黑名单优先**。
- `jsValueScriptInclude` / `jsValueFunctionInclude` 与调用范围取交集，实现“宽结构 + 窄全值”；`opcodeScriptInclude/Exclude` 与 `opcodeFunctionInclude/Exclude` 独立约束专业版 Ignition Opcode 录制范围（不要求同时勾选 `detailFiltering`）；Native 过滤独立，受 `nativeKinds` 7 子类控制：`api-getter`、`api-setter`、`api-operation`、`api-constructor`、`builtin`、`runtime`、`other`。
- 右侧“实时事件”筛选仅作用于界面显示，不降低采集开销。

### 3.3 关键预算与原生调优参数

| JSON 字段 | 默认 / 范围 | 说明 |
| --- | --- | --- |
| `durationSeconds` | 默认 `30` | 录制有效时长（含启动与导航；随停随开仅计开启窗口） |
| `maxEvents` | UI `1..5000000` | 最大规范化事件数 |
| `maxBytes` | 预设默认 `4096 MiB` | 最大日志字节预算（耗尽保 `partial` 不静默截断） |
| `maxBodyBytes` | UI `1..1024 MiB`（默认 `16`） | 单体 HTTP 正文预算 |
| `writeBufferBytes` / `writeBatchBytes` | `8 MiB` / `1 MiB` | 宿主 `JournalWriter` 内存缓冲与批量合并上限 |
| `nativeFlushPeriodMs` | 高吞吐预设 `250` | Perfetto 周期排空间隔（ms） |
| `interpretOnly` | `false` | 仅关 JS 分层 JIT（不关 WASM、不开详录），用于白屏归因对照 |
| `objectDepth` / `objectNodes` / `objectProperties` | `2` / `256` / `4096` | 定向对象快照图预算 |
| `maxTrackedObjects` | `65536`（`1024..524288`） | 稳定对象 ID 追踪表容量上限（通过 `--v8-trace-max-tracked-objects` 下发，含死弱引用压缩与 FIFO 1/8 淘汰） |

---

## 4. `隐身 / 触发录制` 开关速查（左侧第 7 配置子页）

| JSON 字段 | 默认值 | 用途 |
| --- | --- | --- |
| `nativeFastDecode` | `true`（v2.8.0 默认开启） | 启用纯 C++ `.pftrace` 流式直读解码，异常自动无缝回退 `trace_processor_shell.exe` |
| `normalizeHeadlessUa` | 无头原生默认 `true` | 原生 `v8trace/ua-consistency/1`：自动去除 `HeadlessChrome` 痕迹并保持 HTTP `User-Agent` / `Sec-CH-UA` 与 JS `navigator.userAgent` / `userAgentData` 一致 |
| `uaBrandProfile` | 原生默认 `"Google Chrome"` | 统一 UA-CH 品牌档位（可选 `Google Chrome` / `Chromium` / `Microsoft Edge`），同步 `Sec-CH-UA` 与 `navigator.userAgentData.brands` |
| `selectiveJit` | `false` | 原生 `v8trace/selective-jit/1`：仅对命中的目标脚本阻断 Sparkplug/Maglev/TurboFan 分层 JIT，页面其余非目标脚本继续全速运行 |
| `networkOverrides` | `[]` | 原生零-CDP 网络层 v3 + WebSocket 覆写（最多 256 条，`v8trace/network-override/3` + `v8trace/ws-override/1`）：NetworkService 级支持多规则串联、`urlPattern`、`autoCors` 自动合成跨域 `OPTIONS` 预检、零上游触达离线短路 `mockResponse`、`delayMs`（≤ 60000 ms）、POST/PUT 请求体改写（`replacementRequestBody*` + 并发安全 `request-upload-rebind`）、`stripCsp`、请求/响应头增删改、`overrideStatusCode`/`overrideContentType`/`replacementBody*`（≤ 16 MiB），以及 Blink `DOMWebSocket` 双向帧拦截（`wsDirection` / `matchPayload` / `matchPayloadHex` / `replacementPayload*` / `dropFrame`，覆盖文本、二进制与 `Blob`） |
| `geoProfile` / `timezone` / `acceptLanguage` / `viewport` | 空 | 原生地域/时区/视口一致性（`v8trace/env-consistency/1`）：8 套预设（`us-ny`/`us-la`/`uk-ldn`/`de-fra`/`jp-tyo`/`sg-sin`/`hk`/`cn-sh`），Blink 原生 ICU `--v8-trace-timezone` 锁死主线程与全部 Worker，零原型 Hook；随包附带 12 种 `locales/*.pak` |
| `profileDir` | 空 | 持久化浏览器会话目录（透传 `--user-data-dir`，保留 Cookie/localStorage/IDB/扩展登录态跨次复用；不可与 `profileSeed` 同时启用） |
| `actions` | `[]` | 零-CDP 声明式交互动作剧本（最多 64 步）：支持 `sleep`/`waitMs`、`moveClick`、`pressHold`、`typeText`、`keyPress`、`scroll`、`navigate`、`screenshot`（真 PNG）、`pauseRecording`、`resumeRecording`、`reload`（Win32 键鼠步限 Windows 前台有头模式，未设 `headless` 时宿主自动关闭无头） |
| `disableQuic` / `forceQuicOrigins` | `true` / `[]` | 默认禁 H3/QUIC；设 `disableQuic=false` 时自动加 `--enable-quic`，可配 `forceQuicOrigins`（`host:port` 列表）强制目标源走 HTTP/3 QUIC |
| `disableExtensions` / `extensions` | `false` / `[]` | 支持通过 `extensions` 挂载最多 8 个未打包 Chrome 扩展目录（自动校验 `manifest.json`、授予 LPAC 只读权限并透传 `--load-extension`），不可与 `disableExtensions=true` 同设 |
| `ignoreCertErrors` | `false` | 忽略 TLS 证书校验（仅本地代理调试） |
| `language` | `"en-US"` | 浏览器 `--lang` 语言标签 |
| `proxyServer` / `proxyBypassList` | 空 | `--proxy-server`（支持无认证及带认证 `http://user:pass@host:port` / `socks5://user:pass@host:port`，带认证时宿主自动拉起回环认证转发桥并在落盘日志中脱敏凭据，且未指定 `webrtcPolicy` 时默认应用 `disable_non_proxied_udp`）与分号分隔绕过列表 |
| `userAgent` | 空 | 自定义 `--user-agent`（留空保留定制内核默认） |
| `webrtcPolicy` | 空 | `disable_non_proxied_udp` / `default_public_interface_only` / `default_public_and_private_interfaces` / `default` |
| `startTrigger` | `null` | 前置启录门控（`urlPattern` / `headerName` / `cookieName` / `statusCodes` / `scriptPattern`、`preRollTimeoutMs`）；原生无 CDP 下经 `v8trace/trigger/2` 在浏览器进程零 `netLog` 实时监听 |
| `trigger` / `stopTrigger` | `null` | 后置停录门控（二选一不可同设，支持多条件 AND 与 `postTriggerMs` 延迟停录，默认 `2000` ms）；原生无 CDP 经 `v8trace/trigger/2` 在浏览器进程直连触发 |
| `deterministicSeed` | `null` | 确定性复现种子（`seed` / `baseEpochMs` / `stepMs` / `freezePerformanceNow`）；原生无 CDP 经 `v8trace/deterministic-seed/1` 统一覆盖 per-Isolate `Date.now`、Blink `performance.now`/`timeOrigin`/`Event.timeStamp`/`requestAnimationFrame`/`DocumentTimeline` 与 `Math.random`/`crypto` |
| `scriptOverrides` | `[]` | 脚本热替换与自动去 `debugger;`（最多 256 条规则）；原生无 CDP 经 `v8trace/script-override/1` 支持外链 `urlPattern`、内联/外链/流式 `sourceSha256`、`eval`/`new Function` `evalPattern` 与 Ignition 字节码层按脚本隔离静默跳过 `debugger;` |
| `wasmOverrides` | `[]` | 原生零-CDP WASM 模块热替换（最多 32 条规则，单文件 ≤ 16 MiB，`v8trace/wasm-override/1`）；支持 `urlPattern` / `moduleSha256` 与 `replacementFile` / `replacementBytesBase64`，覆盖 Sync / Async / Streaming 编译 |
| `contextEvents` | `false` | 执行上下文生命周期事件；原生无 CDP 经 `v8trace/lifecycle/1` 记录主文档 / iframe / Worker 的 `context-created` 与 `context-destroyed` |

---

## 5. 常用 C++ 命令行速查（无 Node.js）

全部从发行根目录执行（源码树内运行加 `--assets .\v8-trace`）：

```powershell
# 配置校验、采集与摘要检查
.\runtime\v8trace-runtime.exe preflight --config .\cfg.json
.\runtime\v8trace-runtime.exe plan --config .\cfg.json
.\runtime\v8trace-runtime.exe capture --config .\cfg.json
.\runtime\v8trace-runtime.exe inspect --capture .\logs\cap-01
.\runtime\v8trace-runtime.exe export --capture .\logs\cap-01 --output .\cases\site-01
.\runtime\v8trace-runtime.exe query --capture .\logs\cap-01 --category report/detail-filter-summary

# 逆向武器库与自检命令（只读原包；--output 必须为新文件）
.\runtime\v8trace-runtime.exe stealth-selfcheck --chromePath .\chromium\chrome.exe --headless 1
.\runtime\v8trace-runtime.exe triage --capture .\logs\cap-01 --output .\out\triage.json
.\runtime\v8trace-runtime.exe search-scripts --capture .\logs\cap-01 --pattern "x-sig" --regex 1 --output .\out\hits.json
.\runtime\v8trace-runtime.exe extract-crypto --capture .\logs\cap-01 --output .\out\crypto.json
.\runtime\v8trace-runtime.exe deobfuscate --capture .\logs\cap-01 --script target.js --output .\out\deobf.js
.\runtime\v8trace-runtime.exe diff-env --baseline .\logs\chrome-01 [--target .\logs\v8-01] --output .\out\env-skeleton.js
.\runtime\v8trace-runtime.exe diff-captures --left .\logs\ok-200 --right .\logs\err-403 --url /api/submit --output .\out\diff.json
.\runtime\v8trace-runtime.exe export-replay --capture .\logs\cap-01 --url /api/submit --format python --client chrome_tls --output .\out\replay.py
.\runtime\v8trace-runtime.exe slice-root --capture .\logs\cap-01 --url /api/submit --output .\out\slice.json
.\runtime\v8trace-runtime.exe decode-payload --capture .\logs\cap-01 --url /api/rpc --format auto
.\runtime\v8trace-runtime.exe export-env-bundle --capture .\logs\cap-01 --output .\out\env-bundle.json
.\runtime\v8trace-runtime.exe verify-purecalc --capture .\logs\cap-01 --scriptFile .\pure\sign.py --engine python --sinkHeader x-sign
.\runtime\v8trace-runtime.exe convert-pftrace --input .\logs\cap-01\native-output\trace-0.pftrace --output .\out\trace.json
.\runtime\v8trace-runtime.exe vmp-analyze --input .\logs\vm-01 --script vm.js --maxIrSteps 1000 --output .\out\vmp-ir.json        # [专业版] 支持采集目录或 trace.json
.\runtime\v8trace-runtime.exe taint-slice --input .\logs\vm-01 [--compareCapture .\logs\vm-02] --sinkValue "SIGN_VAL" --maxSliceSteps 2000 --output .\out\taint.json # [专业版] 支持采集目录或 trace.json

# 传统 JSVMP 索引候选与探针模板（专业版）
.\runtime\v8trace-runtime.exe vmp-discover --trace .\logs\vm-01\native-output\trace.json --output .\out\vm-cand
.\runtime\v8trace-runtime.exe vmp-spec --source .\target.js --url https://site.test/target.js --output .\out\target.vmp.json

# MCP 与 TCP/分块搬运
.\runtime\v8trace-runtime.exe mcp --transport stdio --source-root .\logs --index-dir .\mcp\index --export-root .\mcp\exports
.\runtime\v8trace-runtime.exe receive --root .\received --bind 127.0.0.1 --port 17880
.\runtime\v8trace-runtime.exe send --capture .\logs\cap-01 --host 127.0.0.1 --port 17880
```

---

## 6. 高频踩坑速查

| 现象 | 原因与直接解法 |
| --- | --- |
| 下拉框选了预设但通道没变 | 选择只预览，必须点 **一键应用** |
| 填了过滤规则但没生效 | 检查“调用过滤”总闸是否勾选；或确认规则是否误填到了“仅 JS 详情范围” |
| 社区版启用 `opcode`/`wasm`/`httpRootTrace` 报错 | 编译期版本边界，社区版显式拒绝且不静默降级 |
| MCP 调用报 `-32602 Unknown argument` | MCP 严格校验 Schema，核对工具参数名（例如用 `output_path` 而非 `output`） |
| 武器库 `反向污点` 返回 `byteDataflowProven=false` | 检查 `criticalGapCount` 与 `gaps`：是否漏开 `opcode`/`wasm`/`jscall` 或目标签名不在已录制窗口内 |
| `V8Trace.exe` 被误配为 MCP 进程导致报错 | MCP 必须调用 `runtime\v8trace-runtime.exe mcp`，不可调用 GUI 主程序 |
| `v8trace_open_capture` 打开案例目录失败 | 必须传入含 `summary.json` 的 `<采集目录>`，而非复现交付目录 `case/...` |
