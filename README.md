# V8 Trace Community（v2.11.0）

作者：Alcohol | 许可：Apache-2.0 | 编码：UTF-8 中文

社区版公开纯 C++20 采集/索引/逆向武器库/41 工具 MCP 内核、共享 WinForms 8 工作区界面，以及社区专用定制 Chromium 的完整源码差异与独立构建工具。运行产物不依赖 Node.js 或 Python。

媒体构建统一启用 H.264/AAC、Chrome FFmpeg、OpenH264 软件编码及 VP8/VP9；编译配置与采集期实际播放/编码分开验收，DRM 与硬件专属格式按实测单列。

当前为完整社区源码候选；配套浏览器编译/运行验收仍在进行，尚未标记为稳定整包发行。

## 功能边界

- 完整保留补环境取证（Env Hook 21 类原型 + V8 原生环境 4 探针）、HTTP 原始正文与重定向、认证代理本地转发桥、源码、Console/异常、上下文生命周期（原生无 CDP `lifecycle/1`）、定向 JSCall/Native 完整原值、对象/闭包与会话状态证据、原生无 CDP 双门控触发（`trigger/2` 按 `request_key` 关联）、零-CDP 动作剧本（`actions[]`）与持久化 `profileDir`、统一确定性复现时钟与随机源、选择性 JIT（`selectiveJit`）、多规则脚本/WASM/网络层 v3 热替换（`scriptOverrides` + `wasmOverrides` + `networkOverrides` 含本地短路 Mock/自动 CORS 预检/精确 `request-upload-rebind` POST 体改写/延迟模拟/去 CSP/改头/改响应体/WebSocket 双向文本二进制 Blob 帧拦截改写）、Headless UA 归一化与 UA-CH 品牌一致性（`ua-consistency/1`）、原生 ICU 时区/语言/视口地域对齐（`env-consistency/1`）、拟人贝塞尔指针轨迹、16 项离线隐身自检（`stealth-selfcheck`）、默认纯 C++ `.pftrace` 直读、随停随开、持久分块/TCP。
- 完整保留 **14 项社区武器库与验真**（`triage` 一键分诊 / `search-scripts` 全文检索 / `extract-crypto` 高阶加密分析含白盒表与 S-Box 差分 / `decode-payload` 无 Schema Protobuf+ZigZag/压缩 gRPC/grpc-web-text/MsgPack+Ext/CBOR+float16/JWT/压缩体解码 / `export-env-bundle` 补环境真值包 / `verify-purecalc` 纯算自动验真 / `stealth-selfcheck` 16 项零-CDP 隐身自检 / `deobfuscate` 动静结合+AST 控制流去平坦化 CFF/不透明谓词/代理内联/OB Base64-RC4 反混淆 / `diff-env` 36+ WebIDL EnvDiff / `diff-captures` 200 vs 403 / `export-replay` v2 跨请求链式+headers_order+WebSocket 异步回放 / `slice-root` / `fingerprint-radar` 12 类 12 家族风控指纹画像 / `export-report` v2 离线交互式 HTML 报告）与 **41 工具 C++ MCP**（含目录发现/异步采集/随停随开/直达分析/自检/回放验证/纯算自动验真/已有 `.v8jt` 逐指令反汇编解码，stdio / Streamable HTTP）。
- 零分配二进制 JIT 采集（`--trace-jit`）、Ignition Opcode、DrumBrake WASM 内部指令与状态追踪、JSVMP 多分发器 IR、离线语义反向污点切片（`taint-slice`）、全指令集可靠位级正向污点（`taint-forward`）、双向交集核心算法提取（`taint-intersect`）与高级 HTTP 因果根图属于独立 Professional 闭源实现，未进入本公开源码。

## 编译软件与配套浏览器（Windows x64）

先按 `native/README.md` 准备固定版本 Chromium/V8/Perfetto 源码并编译社区定制浏览器，再按完整运行清单暂存浏览器并在源码树外输出软件目录：

```powershell
python -B .\editions\stage-native-runtime.py --source <COMMUNITY_SRC>\src\out\V8TraceCommunity --output <STAGED_CHROME_DIR> --edition community
.\build.ps1 -Edition community -NativeChromePath <STAGED_CHROME_DIR>\chrome.exe -BuildRoot <BUILD_ROOT>\community -OutputPath <OUT_ROOT>\V8Trace-Community -Jobs 1
```

完整解压后运行 `V8Trace.exe`，保留同级 `runtime/`、`app/`、`chromium/`、`docs/` 与 `licenses/`，切勿单独复制 EXE。

## macOS arm64 构建与发布

- Community C++ CLI 内核可在 macOS arm64 直接用 CMake + Ninja 原生编译（无 WinForms UI，运行全部公开 CTest）。
- 仓库已随附 macOS ARM64 定制 Chromium 构建参数与打包脚本（`native/args-macos-arm64.gn` 与 `native/package_macos_community.py`），历史完整发行与 SHA-256 资产见 [macOS-RELEASE.md](macOS-RELEASE.md)。

## 文档、验证与许可

- 核心文档：[操作手册.md](操作手册.md)、[README-cheatsheet.md](README-cheatsheet.md)、[逆向武器库与反向污点使用说明.md](逆向武器库与反向污点使用说明.md)、[runtime-cpp/MCP搜索分析说明.md](runtime-cpp/MCP搜索分析说明.md)、[UI主题与日志管理说明.md](UI主题与日志管理说明.md)、`docs/`。
- `SOURCE-MANIFEST.json` 记录显式导出白名单与文件 SHA-256；`native/community-source.json` 固定原生源码版本及补丁哈希。
- 社区共享源码使用 Apache-2.0；Chromium、V8、Perfetto 等第三方组件保留各自许可证。
