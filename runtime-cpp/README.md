# V8 Trace C++20 采集与分析内核

作者：Alcohol | 编码：UTF-8 中文 | 适用版本：v2.10.0

本目录实现 V8 Trace 的独立 C++20 核心运行时 `v8trace-runtime`：涵盖浏览器进程管理、带认证 HTTP/SOCKS5 本地回环代理转发桥、原生无 CDP 与 CDP 采集、选择性 JIT、双门控条件触发录制与确定性复现、流式 Protobuf/JSON trace 解码、逐次调用/Opcode/WASM/环境探针归一化、内容寻址正文与源码、SQLite（含 FTS5）大日志索引与案例导出、17 项逆向武器库（含真 JS 词法 AST 反平坦化、WebIDL EnvDiff、12 家族风控指纹画像雷达、零 Schema 二进制协议解码、纯算与重放自动验真、离线交互式 HTML v2 报告、专业版 JSVMP v4 结构化反编译与反向污点 v4.1 SSA 纯算代码生成）、46/39 工具 MCP 服务（stdio 与 Streamable HTTP，含免索引 `capture=` 直读与异步采集作业编排）及 Zstd 无损 TCP/分块收发。运行时不依赖 Node.js 或 Python。

---

## 编译与单元测试

### Windows x64（推荐走顶层打包入口，含 CTest + WinForms UI）

在 VS x64 Native Tools Developer PowerShell 中于 `v8-trace` 目录执行（输出目录与缓存须位于源码树外）：

```powershell
# Community 社区版（38 项 CTest，39 个 MCP 工具）
.\build-cpp.ps1 -Edition community -BuildRoot <BUILD_ROOT>\community-host -OutputPath <OUT_ROOT>\V8Trace-Community -Jobs 1

# Professional 专业版（49 项 CTest，46 个 MCP 工具）
.\build-cpp.ps1 -Edition professional -BuildRoot <BUILD_ROOT>\professional-host -OutputPath <OUT_ROOT>\V8Trace-Professional -Jobs 1
```

### macOS arm64 / 纯 CMake CLI 构建

```sh
cmake -S runtime-cpp -B <BUILD_ROOT>/macos-arm64-community -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=12.0 -DV8TRACE_EDITION=community
cmake --build <BUILD_ROOT>/macos-arm64-community --parallel 4
ctest --test-dir <BUILD_ROOT>/macos-arm64-community --output-on-failure
```

---

## 核心命令行一览

从发行根目录执行（源码目录直接调用时附加 `--assets .\v8-trace`）：

| 分组 | 子命令 | 说明 |
| --- | --- | --- |
| 采集与配置 | `preflight` / `plan` / `config-preview` / `capture` / `import` | 能力预检、配置归一/合并预览、浏览器采集与离线导入（`capture`/`import` 状态直写 `<output>.runtime.jsonl`，写日志失败返回退出码 `74`） |
| 检索与导出 | `inspect` / `query` / `export` / `share-preview` / `share-copy` | 摘要核验、精确元数据分页查询、案例导出与脱敏分享副本 |
| 逆向武器库（17 项） | `triage` / `search-scripts` / `extract-crypto` / `stealth-selfcheck` / `verify-purecalc` / `decode-payload` / `export-env-bundle` / `deobfuscate` / `diff-env` / `fingerprint-radar` / `diff-captures` / `export-replay` / `slice-root` / `export-report` / `convert-pftrace` / `vmp-analyze` [专业版] / `taint-slice` [专业版] | 一键分诊、流式全文检索、高阶加密提取、16 项零-CDP 自检、纯算多样本自动验真、零 Schema 二进制解码、补环境真值包、真 JS 词法 AST 反混淆与反平坦化、WebIDL EnvDiff、12 类风控指纹画像、200 vs 403 对比、HAR/Python v2 回放、纯算根切片、零外链 HTML v2 报告、纯 C++ `.pftrace` 直读、JSVMP v4 结构化反编译、离线反向污点 v4.1 与 SSA 纯算代码生成 |
| 传统 JSVMP 工具 | `vmp-discover` / `vmp-spec` [专业版] | 原始 trace 索引读取候选发现与 `confirmed=false` 原生探针模板生成 |
| MCP 与 Worker | `mcp` / `--worker` / `--version` | 46/39 工具 stdio/HTTP MCP 服务、UI 隐藏 JSON-Line Worker、编译期版本与能力身份查询 |
| 无损搬运 | `receive` / `send` / `stream-pack` / `stream-send` / `stream-unpack` / `stream-decode` | Zstd 4 MiB / 1 MiB 校验分块、断线续传与接收端原子提交 |

---

## 配套文档

- 总览与快速上手：[../README.md](../README.md)
- 完整操作手册：[../操作手册.md](../操作手册.md) 与 [../README-cheatsheet.md](../README-cheatsheet.md)
- 逆向武器库与反向污点：[../逆向武器库与反向污点使用说明.md](../逆向武器库与反向污点使用说明.md)
- MCP 46/39 工具手册：[MCP搜索分析说明.md](MCP搜索分析说明.md)
- 深度专题参考：[../docs/高级采集通道与过滤指南.md](../docs/高级采集通道与过滤指南.md)、[../docs/HTTP因果根链与完整性边界.md](../docs/HTTP因果根链与完整性边界.md)、[../docs/配置索引与分享副本.md](../docs/配置索引与分享副本.md)、[../docs/构建绑定与发行规范.md](../docs/构建绑定与发行规范.md)
