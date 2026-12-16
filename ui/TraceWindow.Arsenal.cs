using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;

namespace V8Trace {
    public sealed partial class TraceWindow {
        readonly TextBox arsenalPrimaryCapture = new TextBox { Name = "ArsenalPrimaryCaptureInput", MaxLength = 4096 };
        readonly TextBox arsenalCompareCapture = new TextBox { Name = "ArsenalCompareCaptureInput", MaxLength = 4096 };
        readonly TextBox arsenalFilterInput = new TextBox { Name = "ArsenalFilterInput", MaxLength = 2048 };
        readonly ComboBox arsenalReplayMode = new ComboBox { Name = "ArsenalReplayModeInput", DropDownStyle = ComboBoxStyle.DropDownList };
        readonly NumericUpDown arsenalVmpSteps = Number("ArsenalVmpStepsInput", 500, 50, 20000);
        readonly CheckBox arsenalRegexCheck = new CheckBox { Name = "ArsenalRegexCheck", Text = "正则", AutoSize = true };
        readonly CheckBox arsenalCaseCheck = new CheckBox { Name = "ArsenalCaseCheck", Text = "区分大小写", AutoSize = true };
        readonly Button arsenalCancelButton = new Button { Name = "ArsenalCancelButton", Text = "取消任务", AutoSize = true, Height = 26, Enabled = false };
        readonly Label arsenalStatus = new Label { Name = "ArsenalStatus", Dock = DockStyle.Fill, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft, Text = "选择已完成采集包即可一键分析，只读处理不改写原采集包。" };
        readonly RichTextBox arsenalOutput = new RichTextBox { Name = "ArsenalOutputText", Dock = DockStyle.Fill, ReadOnly = true, WordWrap = false, Font = new Font("Consolas", 9.5F), MaxLength = 4194304 };
        readonly TextBox arsenalFindInput = new TextBox { Name = "ArsenalFindInput", Width = 220, MaxLength = 512 };
        readonly Label arsenalFindStatus = new Label { Name = "ArsenalFindStatus", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft, Text = "Ctrl+F 查找" };
        readonly Button arsenalOpenHtmlButton = new Button { Name = "ArsenalOpenHtmlButton", Text = "浏览器打开 HTML", AutoSize = true, Height = 26, Enabled = false };
        readonly Button arsenalCopyButton = new Button { Name = "ArsenalCopyOutputButton", Text = "复制结果", AutoSize = true, Height = 30, Enabled = false };
        readonly Button arsenalSaveButton = new Button { Name = "ArsenalSaveOutputButton", Text = "另存为…", AutoSize = true, Height = 30, Enabled = false };
        string arsenalLastRawText = "";
        string arsenalLastExt = "txt";
        string arsenalLastSuggestedName = "arsenal-output.txt";
        int arsenalLastFindPos = -1;

        // Stealth / Network / Dual-Gate Trigger / Determinism / Script Override / Pointer controls
        readonly CheckBox stealthFastDecode = new CheckBox { Name = "StealthFastDecodeCheck", Text = "直读 .pftrace 快速解码（默认开启，纯 C++ 毫秒级解码，异常自动回退）", Checked = true, AutoSize = true };
        readonly CheckBox stealthDisableQuic = new CheckBox { Name = "StealthDisableQuicCheck", Text = "禁用 HTTP/3 QUIC（默认开启；取消以采集 QUIC/H3）", Checked = true, AutoSize = true };
        readonly CheckBox stealthIgnoreCert = new CheckBox { Name = "StealthIgnoreCertCheck", Text = "忽略 TLS 证书错误（本地代理调试用）", AutoSize = true };
        readonly CheckBox stealthNormalizeHeadlessUa = new CheckBox { Name = "StealthNormalizeHeadlessUaCheck", Text = "Headless UA 归一化（自动抹除 HeadlessChrome 特征，无 CDP 原生生效）", Checked = true, AutoSize = true };
        readonly CheckBox stealthSelectiveJit = new CheckBox { Name = "StealthSelectiveJitCheck", Text = "选择性 JIT（--trace-selective-jit，仅对命中目标脚本禁用 Tier-Up，大幅降低整页开销）", AutoSize = true };
        readonly CheckBox stealthJitTrace = new CheckBox { Name = "StealthJitTraceCheck", Text = "零分配二进制 JIT 逐指令追踪（--trace-jit，捕获 Wasm Liftoff/Turboshaft 与 JS Sparkplug/Maglev/TurboFan 寄存器与内存值）", AutoSize = true };
        readonly CheckBox stealthJitGuardPage = new CheckBox { Name = "StealthJitGuardPageCheck", Text = "JIT Guard-Page 零分支刷盘（默认开启；取消以退回非 VEH 显式边界检查）", Checked = true, AutoSize = true };
        readonly TextBox stealthJitFilter = new TextBox { Name = "StealthJitFilterInput", MaxLength = 1024 };
        readonly TextBox stealthUaBrandProfile = new TextBox { Name = "StealthUaBrandInput", Text = "Google Chrome", MaxLength = 128 };
        readonly ComboBox stealthGeoProfile = new ComboBox { Name = "StealthGeoProfileInput", DropDownStyle = ComboBoxStyle.DropDownList };
        readonly TextBox stealthTimezone = new TextBox { Name = "StealthTimezoneInput", MaxLength = 128 };
        readonly TextBox stealthLanguage = new TextBox { Name = "StealthLanguageInput", Text = "en-US", MaxLength = 64 };
        readonly TextBox stealthAcceptLanguage = new TextBox { Name = "StealthAcceptLanguageInput", MaxLength = 128 };
        readonly TextBox stealthViewport = new TextBox { Name = "StealthViewportInput", MaxLength = 64 };
        readonly TextBox stealthProfileDir = new TextBox { Name = "StealthProfileDirInput", MaxLength = 2048 };
        readonly TextBox stealthExtensions = new TextBox { Name = "StealthExtensionsInput", MaxLength = 4096 };
        readonly TextBox stealthForceQuicOrigins = new TextBox { Name = "StealthForceQuicInput", MaxLength = 2048 };
        readonly TextBox stealthProxyServer = new TextBox { Name = "StealthProxyInput", MaxLength = 1024 };
        readonly TextBox stealthProxyBypass = new TextBox { Name = "StealthProxyBypassInput", MaxLength = 2048 };
        readonly TextBox stealthUserAgent = new TextBox { Name = "StealthUserAgentInput", MaxLength = 1024 };
        readonly ComboBox stealthWebRtc = new ComboBox { Name = "StealthWebRtcInput", DropDownStyle = ComboBoxStyle.DropDownList };
        readonly TextBox networkOverrideJson = new TextBox { Name = "NetworkOverrideJsonInput", Multiline = true, ScrollBars = ScrollBars.Vertical, MaxLength = 65536 };
        readonly TextBox actionScriptJson = new TextBox { Name = "ActionScriptJsonInput", Multiline = true, ScrollBars = ScrollBars.Vertical, MaxLength = 65536 };

        readonly TextBox startTriggerUrl = new TextBox { Name = "StartTriggerUrlInput", MaxLength = 1024 };
        readonly TextBox startTriggerHeader = new TextBox { Name = "StartTriggerHeaderInput", MaxLength = 256 };
        readonly TextBox startTriggerCookie = new TextBox { Name = "StartTriggerCookieInput", MaxLength = 256 };
        readonly TextBox startTriggerScript = new TextBox { Name = "StartTriggerScriptInput", MaxLength = 1024 };
        readonly TextBox startTriggerStatus = new TextBox { Name = "StartTriggerStatusInput", MaxLength = 128 };
        readonly NumericUpDown startTriggerTimeoutMs = Number("StartTriggerTimeoutMsInput", 60000, 1000, 600000);

        readonly TextBox triggerUrlPattern = new TextBox { Name = "TriggerUrlInput", MaxLength = 1024 };
        readonly TextBox triggerHeaderName = new TextBox { Name = "TriggerHeaderInput", MaxLength = 256 };
        readonly TextBox triggerCookieName = new TextBox { Name = "TriggerCookieInput", MaxLength = 256 };
        readonly TextBox triggerStatusCodes = new TextBox { Name = "TriggerStatusInput", MaxLength = 128 };
        readonly NumericUpDown triggerPostMs = Number("TriggerPostMsInput", 2000, 100, 120000);

        readonly CheckBox detSeedEnabled = new CheckBox { Name = "DetSeedEnabledCheck", Text = "启用确定性复现种子（per-Isolate Date / performance.now / Event.timeStamp / rAF / DocumentTimeline / PRNG）", AutoSize = true };
        readonly TextBox detSeedValue = new TextBox { Name = "DetSeedValueInput", Text = "1337", MaxLength = 32 };
        readonly TextBox detSeedBaseEpochMs = new TextBox { Name = "DetSeedBaseEpochMsInput", Text = "1700000000000", MaxLength = 32 };
        readonly NumericUpDown detSeedStepMs = Number("DetSeedStepMsInput", 16, 0, 60000);
        readonly CheckBox detSeedFreezePerf = new CheckBox { Name = "DetSeedFreezePerfCheck", Text = "同步冻结 performance.now() / Event.timeStamp / rAF 统一单调步进", Checked = true, AutoSize = true };

        readonly TextBox scriptOverrideUrl = new TextBox { Name = "ScriptOverrideUrlInput", MaxLength = 1024 };
        readonly TextBox scriptOverrideSha256 = new TextBox { Name = "ScriptOverrideSha256Input", MaxLength = 128 };
        readonly TextBox scriptOverrideEval = new TextBox { Name = "ScriptOverrideEvalInput", MaxLength = 1024 };
        readonly CheckBox scriptOverrideStripDbg = new CheckBox { Name = "ScriptOverrideStripDbgCheck", Text = "自动剥离目标脚本中的 debugger; 反调试陷阱（支持原生无 CDP 编译期替换与 CDP Fetch）", Checked = true, AutoSize = true };
        readonly TextBox scriptOverrideFile = new TextBox { Name = "ScriptOverrideFileInput", MaxLength = 2048 };
        readonly TextBox scriptOverrideInline = new TextBox { Name = "ScriptOverrideInlineInput", Multiline = true, ScrollBars = ScrollBars.Vertical, MaxLength = 65536 };
        readonly ListBox scriptOverrideList = new ListBox { Name = "ScriptOverrideListBox", IntegralHeight = false };
        readonly List<Dictionary<string, object>> scriptOverrideRules = new List<Dictionary<string, object>>();

        readonly TextBox wasmOverrideUrl = new TextBox { Name = "WasmOverrideUrlInput", MaxLength = 1024 };
        readonly TextBox wasmOverrideSha256 = new TextBox { Name = "WasmOverrideSha256Input", MaxLength = 128 };
        readonly TextBox wasmOverrideFile = new TextBox { Name = "WasmOverrideFileInput", MaxLength = 2048 };
        readonly ListBox wasmOverrideList = new ListBox { Name = "WasmOverrideListBox", IntegralHeight = false };
        readonly List<Dictionary<string, object>> wasmOverrideRules = new List<Dictionary<string, object>>();

        readonly CheckBox pointerHumanTrajectory = new CheckBox { Name = "PointerHumanTrajectoryCheck", Text = "启用拟人三次贝塞尔曲线 + Fitts 定律轨迹（规避直线瞬移风控）", Checked = true, AutoSize = true };
        readonly NumericUpDown pointerHoldMs = Number("PointerHoldMsInput", 0, 0, 15000);
        readonly TextBox pointerClientXY = new TextBox { Name = "PointerClientXYInput", MaxLength = 64 };
        readonly NumericUpDown pointerDelayMs = Number("PointerDelayMsInput", 4000, 0, 600000);

        TabPage BuildArsenalTab() {
            var tab = new TabPage("逆向武器库") { Name = "ArsenalTab", BackColor = Color.White };
            var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Padding = new Padding(16, 12, 16, 10) };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 108));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
            panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            panel.Controls.Add(new Label { Dock = DockStyle.Fill, Font = new Font("Microsoft YaHei UI", 15F, FontStyle.Bold), Text = "V8 TRACE 逆向武器库", TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true }, 0, 0);

            var paths = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 3, Margin = new Padding(0, 4, 0, 2) };
            paths.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 124));
            paths.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            paths.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 96));
            paths.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 88));
            for (int r = 0; r < 3; ++r) paths.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));

            paths.Controls.Add(new Label { Text = "主采集包目录", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
            arsenalPrimaryCapture.Dock = DockStyle.Fill; arsenalPrimaryCapture.Margin = new Padding(0, 4, 8, 4); arsenalPrimaryCapture.AccessibleName = "武器库主采集包目录";
            paths.Controls.Add(arsenalPrimaryCapture, 1, 0);
            var bCur = StudioButton("ArsenalUseCurrentButton", "当前包", () => {
                if (String.IsNullOrWhiteSpace(captureDirectory)) throw new InvalidOperationException("尚未载入或完成采集包，请先点击“浏览…”选择采集目录。");
                arsenalPrimaryCapture.Text = DisplayLocalPath(captureDirectory);
            }); bCur.Dock = DockStyle.Fill; bCur.Margin = new Padding(0, 2, 6, 2); paths.Controls.Add(bCur, 2, 0);
            var bBr1 = StudioButton("ArsenalBrowsePrimaryButton", "浏览…", () => {
                using (var d = new FolderBrowserDialog { Description = "选择主采集包目录（需含 summary.json）" })
                    if (d.ShowDialog(this) == DialogResult.OK) arsenalPrimaryCapture.Text = DisplayLocalPath(d.SelectedPath);
            }); bBr1.Dock = DockStyle.Fill; bBr1.Margin = new Padding(0, 2, 0, 2); paths.Controls.Add(bBr1, 3, 0);

            paths.Controls.Add(new Label { Text = "对照采集包（可选）", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 1);
            arsenalCompareCapture.Dock = DockStyle.Fill; arsenalCompareCapture.Margin = new Padding(0, 4, 8, 4); arsenalCompareCapture.AccessibleName = "武器库对照采集包目录";
            paths.Controls.Add(arsenalCompareCapture, 1, 1);
            var bClr = StudioButton("ArsenalClearCompareButton", "清空", () => { arsenalCompareCapture.Clear(); }); bClr.Dock = DockStyle.Fill; bClr.Margin = new Padding(0, 2, 6, 2); paths.Controls.Add(bClr, 2, 1);
            var bBr2 = StudioButton("ArsenalBrowseCompareButton", "浏览…", () => {
                using (var d = new FolderBrowserDialog { Description = "选择对照采集包目录（用于 EnvDiff 与 200 vs 403 跨次对比）" })
                    if (d.ShowDialog(this) == DialogResult.OK) arsenalCompareCapture.Text = DisplayLocalPath(d.SelectedPath);
            }); bBr2.Dock = DockStyle.Fill; bBr2.Margin = new Padding(0, 2, 0, 2); paths.Controls.Add(bBr2, 3, 1);

            paths.Controls.Add(new Label { Text = "脚本 / URL 过滤", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 2);
            arsenalFilterInput.Dock = DockStyle.Fill; arsenalFilterInput.Margin = new Padding(0, 4, 8, 4); arsenalFilterInput.AccessibleName = "脚本或URL过滤条件";
            paths.Controls.Add(arsenalFilterInput, 1, 2);
            paths.Controls.Add(new Label { Text = "IR / 切片步数", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleRight, Padding = new Padding(0, 0, 6, 0) }, 2, 2);
            arsenalVmpSteps.Dock = DockStyle.Fill; arsenalVmpSteps.Margin = new Padding(0, 4, 0, 4);
            paths.Controls.Add(arsenalVmpSteps, 3, 2);
            panel.Controls.Add(paths, 0, 1);

            var modeRow = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, Margin = new Padding(0, 2, 0, 2) };
            modeRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 124));
            modeRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            modeRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 96));
            modeRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 88));
            modeRow.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            modeRow.Controls.Add(new Label { Text = "回放导出格式", Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
            arsenalReplayMode.Items.AddRange(new object[] {
                "Python 回放脚本 (chrome_tls)",
                "Python 回放脚本 (curl_cffi)",
                "Python 回放脚本 (requests)",
                "标准 HAR 1.2 JSON",
                "HAR 1.2 + Python 全部打包"
            });
            arsenalReplayMode.SelectedIndex = 0; arsenalReplayMode.Dock = DockStyle.Fill; arsenalReplayMode.Margin = new Padding(0, 3, 8, 3);
            modeRow.Controls.Add(arsenalReplayMode, 1, 0);
            arsenalCopyButton.Dock = DockStyle.Fill; arsenalCopyButton.Margin = new Padding(0, 2, 6, 2);
            arsenalSaveButton.Dock = DockStyle.Fill; arsenalSaveButton.Margin = new Padding(0, 2, 0, 2);
            arsenalCopyButton.Click += (s, e) => {
                try {
                    if (String.IsNullOrEmpty(arsenalLastRawText)) return;
                    Clipboard.SetText(arsenalLastRawText);
                    arsenalStatus.Text = "已复制武器库输出结果到剪贴板（" + arsenalLastRawText.Length + " 字符）。";
                } catch (Exception err) { ShowError("复制失败：" + err.Message); }
            };
            arsenalSaveButton.Click += (s, e) => { try { SaveArsenalOutput(); } catch (Exception err) { ShowError("保存失败：" + err.Message); } };
            modeRow.Controls.Add(arsenalCopyButton, 2, 0);
            modeRow.Controls.Add(arsenalSaveButton, 3, 0);
            panel.Controls.Add(modeRow, 0, 2);

            var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = true, AutoScroll = true, Margin = new Padding(0), Padding = new Padding(0, 4, 0, 2) };
            actions.Controls.Add(StudioButton("ArsenalTabTriageButton", "一键分诊 (Triage)", RunArsenalTabTriage));
            actions.Controls.Add(StudioButton("ArsenalTabSearchScriptsButton", "脚本全文检索", RunArsenalTabSearchScripts));
            actions.Controls.Add(StudioButton("ArsenalTabExtractCryptoButton", "加密向量提取", RunArsenalTabExtractCrypto));
            actions.Controls.Add(StudioButton("ArsenalTabDeobfButton", "反混淆脚本", RunArsenalTabDeobfuscate));
            actions.Controls.Add(StudioButton("ArsenalTabEnvDiffButton", "WebIDL EnvDiff", RunArsenalTabEnvDiff));
            actions.Controls.Add(StudioButton("ArsenalTabEnvBundleButton", "导出补环境真值包", RunArsenalTabEnvBundle));
            actions.Controls.Add(StudioButton("ArsenalTabDecodePayloadButton", "二进制协议解码", RunArsenalTabDecodePayload));
            actions.Controls.Add(StudioButton("ArsenalTabRadarButton", "风控指纹画像", RunArsenalTabRadar));
            actions.Controls.Add(StudioButton("ArsenalTabCaptureDiffButton", "跨次对比 (200 vs 403)", RunArsenalTabCaptureDiff));
            actions.Controls.Add(StudioButton("ArsenalTabVerifyReplayButton", "回放等价验真", RunArsenalTabVerifyReplay));
            actions.Controls.Add(StudioButton("ArsenalTabReplayButton", "导出 HAR / Python 回放", RunArsenalTabReplay));
            actions.Controls.Add(StudioButton("ArsenalTabVerifyPurecalcButton", "纯算自动验真…", RunArsenalTabVerifyPurecalc));
            actions.Controls.Add(StudioButton("ArsenalTabSliceButton", "纯算根切片", RunArsenalTabSlice));
            actions.Controls.Add(StudioButton("ArsenalTabHtmlReportButton", "交互报告 (HTML)", RunArsenalTabHtmlReport));
            actions.Controls.Add(StudioButton("ArsenalTabVmpButton", "JSVMP 多分发器 / IR", RunArsenalTabVmp));
            actions.Controls.Add(StudioButton("ArsenalTabTaintButton", "反向污点 / SSA 纯算", RunArsenalTabTaint));
            actions.Controls.Add(StudioButton("ArsenalTabTaintForwardButton", "正向污点 (位级/多源)", RunArsenalTabTaintForward));
            actions.Controls.Add(StudioButton("ArsenalTabTaintIntersectButton", "正反向交集 (F∩B)", RunArsenalTabTaintIntersect));
            actions.Controls.Add(StudioButton("ArsenalTabJitDumpButton", "JIT 逐指令值打印", RunArsenalTabJitDump));
            actions.Controls.Add(StudioButton("ArsenalTabPftraceButton", "直读转换 .pftrace…", RunArsenalTabConvertPftrace));
            actions.Controls.Add(StudioButton("ArsenalManualButton", "武器库说明", OpenArsenalManual));
            panel.Controls.Add(actions, 0, 3);

            panel.Controls.Add(arsenalStatus, 0, 4);

            var findBar = new FlowLayoutPanel { Name = "ArsenalFindBar", Dock = DockStyle.Top, Height = 32, WrapContents = false, Padding = new Padding(0, 2, 0, 2), Margin = new Padding(0) };
            findBar.Controls.Add(new Label { Text = "检索输出:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
            arsenalFindInput.Margin = new Padding(0, 2, 6, 0);
            arsenalFindInput.AccessibleName = "武器库输出搜索关键词";
            arsenalFindInput.KeyDown += (s, e) => {
                if (e.KeyCode == Keys.Enter) {
                    e.SuppressKeyPress = true;
                    FindInArsenalOutput(!e.Shift);
                }
            };
            findBar.Controls.Add(arsenalFindInput);
            var bPrev = new Button { Name = "ArsenalFindPrevButton", Text = "上一个", AutoSize = true, Height = 26, Margin = new Padding(0, 1, 4, 0) };
            bPrev.Click += (s, e) => FindInArsenalOutput(false);
            findBar.Controls.Add(bPrev);
            var bNext = new Button { Name = "ArsenalFindNextButton", Text = "下一个", AutoSize = true, Height = 26, Margin = new Padding(0, 1, 8, 0) };
            bNext.Click += (s, e) => FindInArsenalOutput(true);
            findBar.Controls.Add(bNext);
            arsenalOpenHtmlButton.Margin = new Padding(0, 1, 8, 0);
            arsenalOpenHtmlButton.Click += (s, e) => { try { OpenLastArsenalHtmlInBrowser(); } catch (Exception err) { ShowError("打开 HTML 报告失败：" + err.Message); } };
            findBar.Controls.Add(arsenalOpenHtmlButton);
            arsenalRegexCheck.Margin = new Padding(0, 4, 6, 0);
            arsenalCaseCheck.Margin = new Padding(0, 4, 8, 0);
            findBar.Controls.Add(arsenalRegexCheck);
            findBar.Controls.Add(arsenalCaseCheck);
            arsenalCancelButton.Margin = new Padding(0, 1, 8, 0);
            arsenalCancelButton.Click += (s, e) => { try { if (studioRequestId != null) Send("stop"); } catch (Exception err) { ShowError("取消任务失败：" + err.Message); } };
            findBar.Controls.Add(arsenalCancelButton);
            arsenalFindStatus.Margin = new Padding(4, 6, 0, 0);
            findBar.Controls.Add(arsenalFindStatus);

            arsenalOutput.KeyDown += (s, e) => {
                if (e.Control && e.KeyCode == Keys.F) {
                    e.SuppressKeyPress = true;
                    arsenalFindInput.Focus();
                    arsenalFindInput.SelectAll();
                } else if (e.KeyCode == Keys.F3) {
                    e.SuppressKeyPress = true;
                    FindInArsenalOutput(!e.Shift);
                }
            };

            var outFrame = new FramedCodePanel { Dock = DockStyle.Fill, Padding = new Padding(8, 6, 8, 6) };
            outFrame.Controls.Add(arsenalOutput);
            outFrame.Controls.Add(findBar);
            panel.Controls.Add(outFrame, 0, 5);
            tab.Controls.Add(panel);
            return tab;
        }

        void FindInArsenalOutput(bool forward) {
            var term = arsenalFindInput.Text;
            var content = arsenalOutput.Text;
            if (String.IsNullOrEmpty(term) || String.IsNullOrEmpty(content)) {
                arsenalFindStatus.Text = "请输入搜索关键词";
                return;
            }
            int total = 0;
            int scan = 0;
            while (scan < content.Length) {
                int hit = content.IndexOf(term, scan, StringComparison.OrdinalIgnoreCase);
                if (hit < 0) break;
                ++total;
                scan = hit + Math.Max(1, term.Length);
            }
            if (total == 0) {
                arsenalFindStatus.Text = "未找到匹配项";
                return;
            }
            int pos;
            if (forward) {
                int start = arsenalLastFindPos >= 0 ? Math.Min(content.Length, arsenalLastFindPos + 1) : 0;
                pos = content.IndexOf(term, start, StringComparison.OrdinalIgnoreCase);
                if (pos < 0) pos = content.IndexOf(term, 0, StringComparison.OrdinalIgnoreCase);
            } else {
                int start = arsenalLastFindPos > 0 ? arsenalLastFindPos - 1 : content.Length - 1;
                pos = content.LastIndexOf(term, start, StringComparison.OrdinalIgnoreCase);
                if (pos < 0) pos = content.LastIndexOf(term, content.Length - 1, StringComparison.OrdinalIgnoreCase);
            }
            if (pos >= 0) {
                arsenalLastFindPos = pos;
                arsenalOutput.Select(pos, term.Length);
                arsenalOutput.ScrollToCaret();
                int ordinal = 0;
                int p = 0;
                while (p <= pos) {
                    int h = content.IndexOf(term, p, StringComparison.OrdinalIgnoreCase);
                    if (h < 0 || h > pos) break;
                    ++ordinal;
                    p = h + Math.Max(1, term.Length);
                }
                arsenalFindStatus.Text = "第 " + ordinal + " / " + total + " 处";
            }
        }

        void OpenLastArsenalHtmlInBrowser() {
            if (arsenalLastExt != "html" || String.IsNullOrEmpty(arsenalLastRawText)) return;
            var reportsDir = Path.Combine(ApplicationRoot, "reports");
            Directory.CreateDirectory(reportsDir);
            var reportFile = Path.Combine(reportsDir, "v8trace-arsenal-report-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".html");
            File.WriteAllText(reportFile, arsenalLastRawText, new UTF8Encoding(false));
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(reportFile) { UseShellExecute = true });
            arsenalStatus.Text = "已在默认浏览器打开离线交互式 HTML 武器库报告：" + reportFile;
        }

        string RequireArsenalPrimaryCapture() {
            var text = arsenalPrimaryCapture.Text.Trim();
            if (String.IsNullOrEmpty(text) && !String.IsNullOrWhiteSpace(captureDirectory)) {
                text = captureDirectory;
                arsenalPrimaryCapture.Text = DisplayLocalPath(captureDirectory);
            }
            if (String.IsNullOrEmpty(text)) throw new InvalidOperationException("请先填写或浏览选择主采集包目录（或先完成/载入一次采集）。");
            return ResolveLocalPath(text);
        }

        void SyncArsenalPrimaryFromCapture() {
            if (!String.IsNullOrWhiteSpace(captureDirectory) && String.IsNullOrWhiteSpace(arsenalPrimaryCapture.Text)) {
                arsenalPrimaryCapture.Text = DisplayLocalPath(captureDirectory);
            }
        }

        void RunArsenalTabDeobfuscate() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在执行真 JS 词法 AST 反混淆 + 控制流反平坦化 + JSCall 实测替换…";
            StudioSend("arsenal-deobfuscate", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabEnvDiff() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            var fields = new Dictionary<string, object> { { "capture", cap }, { "options", opts } };
            if (!String.IsNullOrWhiteSpace(arsenalCompareCapture.Text)) fields["target"] = ResolveLocalPath(arsenalCompareCapture.Text.Trim());
            arsenalStatus.Text = fields.ContainsKey("target") ? "正在执行 WebIDL 原型描述符比对并合成精确补环境骨架…" : "正在结合 catalog/env-inventory 合成 WebIDL 精确补环境骨架…";
            StudioSend("arsenal-diff-env", fields, arsenalStatus.Text);
        }

        void RunArsenalTabRadar() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在扫描 12 类指纹探测面与 12 种主流商业反爬家族特征（含 reCAPTCHA / hCaptcha / F5 Shape / Aliyun）…";
            StudioSend("arsenal-fingerprint-radar", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabVerifyReplay() {
            var left = RequireArsenalPrimaryCapture();
            var rightText = arsenalCompareCapture.Text.Trim();
            if (String.IsNullOrEmpty(rightText)) throw new InvalidOperationException("回放验真需要同时填写“对照采集包（可选）”目录（回放后二次采集包）。");
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["url"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在验证基线包与回放包状态码/头/正文哈希与反爬告警一致性…";
            StudioSend("arsenal-verify-replay", new Dictionary<string, object> { { "capture", left }, { "other", ResolveLocalPath(rightText) }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabCaptureDiff() {
            var left = RequireArsenalPrimaryCapture();
            var rightText = arsenalCompareCapture.Text.Trim();
            if (String.IsNullOrEmpty(rightText)) throw new InvalidOperationException("跨次对比需要同时填写“对照采集包（可选）”目录（例如 403 失败采集包）。");
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["url"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在跨次对比 HTTP 状态/请求头/上传体哈希、异常与环境分叉…";
            StudioSend("arsenal-diff-captures", new Dictionary<string, object> { { "left", left }, { "right", ResolveLocalPath(rightText) }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabReplay() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["url"] = arsenalFilterInput.Text.Trim();
            switch (arsenalReplayMode.SelectedIndex) {
                case 0: opts["format"] = "python"; opts["pythonClient"] = "chrome_tls"; break;
                case 1: opts["format"] = "python"; opts["pythonClient"] = "curl_cffi"; break;
                case 2: opts["format"] = "python"; opts["pythonClient"] = "requests"; break;
                case 3: opts["format"] = "har"; break;
                default: opts["format"] = "both"; opts["pythonClient"] = "chrome_tls"; break;
            }
            arsenalStatus.Text = "正在从采集包导出 HTTP 回放载体（含二进制 postBody blob）…";
            StudioSend("arsenal-export-replay", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabSlice() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["url"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在切片目标 HTTP 请求最小调用 DAG、脚本清单与 WebCrypto 测试向量…";
            StudioSend("arsenal-slice-root", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabHtmlReport() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) {
                if (flt.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) opts["script"] = flt;
                else opts["url"] = flt;
            }
            var fields = new Dictionary<string, object> { { "capture", cap }, { "options", opts } };
            if (!String.IsNullOrWhiteSpace(arsenalCompareCapture.Text)) fields["other"] = ResolveLocalPath(arsenalCompareCapture.Text.Trim());
            arsenalStatus.Text = "正在生成零外链离线交互式 HTML 武器库分析报告…";
            StudioSend("arsenal-export-report", fields, arsenalStatus.Text);
        }

        void RunArsenalTabVmp() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object> { { "maxIrSteps", (int)arsenalVmpSteps.Value } };
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在分析 JSVMP 多分发器循环与 Tracelet IR…";
            StudioSend("arsenal-vmp-analyze", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabTriage() {
            var cap = RequireArsenalPrimaryCapture();
            arsenalStatus.Text = "正在执行一键逆向分诊（完整性 / 指纹雷达 / 反爬家族 / 高价值接口 / 下一步建议）…";
            StudioSend("arsenal-triage", new Dictionary<string, object> { { "capture", cap }, { "options", new Dictionary<string, object>() } }, arsenalStatus.Text);
        }

        void RunArsenalTabSearchScripts() {
            var cap = RequireArsenalPrimaryCapture();
            var pat = arsenalFilterInput.Text.Trim();
            if (String.IsNullOrEmpty(pat)) throw new InvalidOperationException("脚本全文检索需要在“脚本 / URL 过滤”框输入关键词或正则（例如 x-sig 或 _0x）。");
            var opts = new Dictionary<string, object> { { "pattern", pat }, { "regex", arsenalRegexCheck.Checked }, { "caseSensitive", arsenalCaseCheck.Checked }, { "maxMatches", 200 } };
            arsenalStatus.Text = "正在流式全文检索采集包全部脚本 blob（含行号与上下文）…";
            StudioSend("arsenal-search-scripts", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabExtractCrypto() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在提取 WebCrypto 测试向量、白盒查表/魔改 S-Box、RSA/ECC 密钥与魔数常量…";
            StudioSend("arsenal-extract-crypto", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabEnvBundle() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object>();
            if (!String.IsNullOrWhiteSpace(arsenalFilterInput.Text)) opts["script"] = arsenalFilterInput.Text.Trim();
            arsenalStatus.Text = "正在导出真实浏览器补环境真值包（env-bundle.json + verify-env-bundle.js）…";
            StudioSend("arsenal-export-env-bundle", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabDecodePayload() {
            var flt = arsenalFilterInput.Text.Trim();
            var opts = new Dictionary<string, object> { { "format", "auto" } };
            string cap = "";
            if (!String.IsNullOrEmpty(flt) && (flt.StartsWith("hex:", StringComparison.OrdinalIgnoreCase) || flt.StartsWith("b64:", StringComparison.OrdinalIgnoreCase))) {
                if (flt.StartsWith("hex:", StringComparison.OrdinalIgnoreCase)) opts["hex"] = flt.Substring(4).Trim();
                else opts["base64"] = flt.Substring(4).Trim();
            } else {
                cap = RequireArsenalPrimaryCapture();
                if (!String.IsNullOrEmpty(flt)) opts["url"] = flt;
            }
            arsenalStatus.Text = "正在执行无 Schema 二进制协议自动解码（Protobuf / gRPC / MsgPack / CBOR）…";
            StudioSend("arsenal-decode-payload", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabVerifyPurecalc() {
            var cap = RequireArsenalPrimaryCapture();
            string scriptFile = null;
            using (var dlg = new OpenFileDialog { Filter = "纯算脚本 (*.py;*.js)|*.py;*.js;*.cjs;*.mjs|所有文件|*.*", Title = "选择待自动验真的纯算 Python / JS 脚本" }) {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                scriptFile = dlg.FileName;
            }
            var opts = new Dictionary<string, object> { { "scriptFile", scriptFile }, { "engine", "auto" } };
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) {
                if (flt.StartsWith("hdr:", StringComparison.OrdinalIgnoreCase)) opts["sinkHeader"] = flt.Substring(4).Trim();
                else if (flt.StartsWith("cookie:", StringComparison.OrdinalIgnoreCase)) opts["sinkCookie"] = flt.Substring(7).Trim();
                else if (flt.StartsWith("q:", StringComparison.OrdinalIgnoreCase)) opts["sinkQueryParam"] = flt.Substring(2).Trim();
                else if (flt.StartsWith("body:", StringComparison.OrdinalIgnoreCase)) opts["sinkBodyField"] = flt.Substring(5).Trim();
                else opts["url"] = flt;
            }
            arsenalStatus.Text = "正在自动抽取多组实采真值并执行纯算脚本字节级对拍（verify-purecalc）…";
            StudioSend("arsenal-verify-purecalc", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunStealthSelfcheck() {
            var browserPath = chrome.Text.Trim();
            if (String.IsNullOrEmpty(browserPath)) browserPath = FindOpcodeChrome() ?? FindChrome();
            if (String.IsNullOrEmpty(browserPath)) throw new InvalidOperationException("请先在“采集配置”中指定定制 Chromium 路径。");
            var opts = new Dictionary<string, object> { { "chromePath", ResolveLocalPath(browserPath) }, { "headless", true } };
            var arsenalPage = FindCyberControl(this, "ArsenalTab") as TabPage;
            if (arsenalPage != null) workspaces.SelectedTab = arsenalPage;
            arsenalStatus.Text = "正在启动离线回环隐身与零-CDP 全能力自检（stealth-selfcheck）…";
            StudioSend("arsenal-stealth-selfcheck", new Dictionary<string, object> { { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabTaint() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object> { { "maxSliceSteps", (int)arsenalVmpSteps.Value }, { "emitCode", "both" } };
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) {
                if (flt.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || flt.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || flt.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) opts["script"] = flt;
                else opts["sinkValue"] = flt;
            }
            if (!String.IsNullOrWhiteSpace(arsenalCompareCapture.Text)) {
                opts["compareCapture"] = ResolveLocalPath(arsenalCompareCapture.Text.Trim());
                arsenalStatus.Text = "正在执行双样本差分污点 + 循环重折叠 + SSA 纯算代码生成…";
            } else {
                arsenalStatus.Text = "正在执行离线语义反向污点切片 + 循环重折叠 + SSA 纯算代码生成…";
            }
            StudioSend("arsenal-taint-slice", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabTaintForward() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object> { { "propagateCarry", true }, { "maxReportEvents", (int)arsenalVmpSteps.Value } };
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) {
                if (flt.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || flt.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || flt.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) opts["script"] = flt;
                else opts["sources"] = new object[] { new Dictionary<string, object> { { "kind", "value" }, { "value", flt }, { "label", "input:" + flt } } };
            }
            arsenalStatus.Text = "正在执行全指令集声音位级 / 字节级 / 多源正向污点传播 (Wasm 657 / Ignition 212 / x64 569)…";
            StudioSend("arsenal-taint-forward", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabTaintIntersect() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object> { { "maxReportEvents", (int)arsenalVmpSteps.Value }, { "maskVmpDispatcher", true }, { "useValueIndex", true } };
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) {
                if (flt.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || flt.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || flt.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) opts["script"] = flt;
                else opts["sinkValue"] = flt;
            }
            arsenalStatus.Text = "正在执行正向 ∩ 反向双向污点交集提取与纯算骨架生成…";
            StudioSend("arsenal-taint-intersect", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabJitDump() {
            var cap = RequireArsenalPrimaryCapture();
            var opts = new Dictionary<string, object> { { "limit", (int)arsenalVmpSteps.Value } };
            var flt = arsenalFilterInput.Text.Trim();
            if (!String.IsNullOrEmpty(flt)) opts["filter"] = flt;
            arsenalStatus.Text = "正在 mmap 流式解析二进制 JIT Trace (jit-trace.v8jt) 并重建逐指令反汇编与寄存器值…";
            StudioSend("arsenal-jit-dump", new Dictionary<string, object> { { "capture", cap }, { "options", opts } }, arsenalStatus.Text);
        }

        void RunArsenalTabConvertPftrace() {
            string inputFile = null, outputFile = null;
            using (var openDlg = new OpenFileDialog { Filter = "Perfetto Trace|*.pftrace|所有文件|*.*", Title = "选择要纯 C++ 直读解码的 .pftrace 文件" }) {
                if (openDlg.ShowDialog(this) != DialogResult.OK) return;
                inputFile = openDlg.FileName;
            }
            using (var saveDlg = new SaveFileDialog { Filter = "Chrome Trace JSON|*.json", DefaultExt = "json", FileName = Path.GetFileNameWithoutExtension(inputFile) + ".decoded.json", Title = "选择解码后的新 JSON 文件路径", OverwritePrompt = false }) {
                if (saveDlg.ShowDialog(this) != DialogResult.OK) return;
                outputFile = saveDlg.FileName;
            }
            if (File.Exists(outputFile)) throw new InvalidOperationException("目标文件已存在，请选择全新的输出路径以避免覆盖原始证据。");
            arsenalStatus.Text = "正在使用纯 C++ 流式 Protobuf 解码器直读转换 .pftrace…";
            StudioSend("arsenal-convert-pftrace", new Dictionary<string, object> { { "input", inputFile }, { "output", outputFile } }, arsenalStatus.Text);
        }

        void OpenArsenalManual() {
            var file = Path.Combine(ApplicationRoot, "逆向武器库与反向污点使用说明.md");
            if (!File.Exists(file)) throw new FileNotFoundException("武器库使用说明文件缺失：" + file);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(file) { UseShellExecute = true });
        }

        void SaveArsenalOutput() {
            if (String.IsNullOrEmpty(arsenalLastRawText)) return;
            var filter = arsenalLastExt == "js" ? "JavaScript|*.js|所有文件|*.*" :
                         arsenalLastExt == "py" ? "Python 脚本|*.py|所有文件|*.*" :
                         arsenalLastExt == "html" ? "交互式 HTML 报告|*.html|所有文件|*.*" :
                         arsenalLastExt == "har" ? "HAR 1.2|*.har|JSON|*.json" :
                         "JSON 文件|*.json|文本文件|*.txt";
            using (var dlg = new SaveFileDialog { Filter = filter, FileName = arsenalLastSuggestedName, OverwritePrompt = true }) {
                if (arsenalLastExt == "html") {
                    var reportsDir = Path.Combine(ApplicationRoot, "reports");
                    try { Directory.CreateDirectory(reportsDir); dlg.InitialDirectory = reportsDir; } catch (Exception) { }
                }
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, arsenalLastRawText, new UTF8Encoding(false));
                arsenalStatus.Text = "已保存武器库产物到：" + dlg.FileName;
            }
        }

        void RenderArsenalResult(string type, Dictionary<string, object> message) {
            string summaryLine;
            string bodyText;
            arsenalLastFindPos = -1;
            arsenalFindStatus.Text = "Ctrl+F 查找";
            if (type == "arsenal-deobfuscate") {
                summaryLine = "AST+JSCall 反混淆完成 | 脚本=" + Value(message, "scriptUrl") +
                    " | 代理折叠=" + Value(message, "proxyFunctionsFolded") +
                    " | 反平坦化=" + Value(message, "controlFlowUnflattened") +
                    " | 字表解码=" + Value(message, "stringArraysDecoded") +
                    " | 逗号拆分=" + Value(message, "commaExpressionsSplit") +
                    " | JSCall替换=" + Value(message, "callSubstitutions");
                bodyText = Value(message, "preview");
                arsenalLastExt = "js"; arsenalLastSuggestedName = "deobfuscated.js";
            } else if (type == "arsenal-search-scripts") {
                summaryLine = "脚本全文检索完成 | 模式=" + Value(message, "pattern") +
                    " | 扫描脚本=" + Value(message, "scriptsScanned") +
                    " | 命中脚本=" + Value(message, "scriptsMatched") +
                    " | 命中处=" + Value(message, "matchCount");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "script-search-hits.json";
            } else if (type == "arsenal-extract-crypto") {
                summaryLine = "加密向量提取完成 | WebCrypto=" + Value(message, "webCryptoCount") +
                    " | JS加密调用=" + Value(message, "jsCryptoCallCount") +
                    " | 白盒表=" + Value(message, "whiteboxCount") +
                    " | S-Box/常量=" + Value(message, "modifiedCryptoCount") +
                    " | 非对称密钥=" + Value(message, "asymmetricKeyCount");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "crypto-vectors.json";
            } else if (type == "arsenal-export-env-bundle") {
                summaryLine = "补环境真值包导出完成 | 观测属性=" + Value(message, "observedPropertyCount") +
                    " | 缺失属性=" + Value(message, "absentPropertyCount") +
                    " | 接口数=" + Value(message, "interfaceCount");
                bodyText = Value(message, "verifyScript");
                arsenalLastExt = "js"; arsenalLastSuggestedName = "verify-env-bundle.js";
            } else if (type == "arsenal-decode-payload") {
                summaryLine = "二进制协议解码完成 | 识别格式=" + Value(message, "detectedFormat") +
                    " | 字节=" + Value(message, "byteLength") +
                    " | 成功=" + Value(message, "decodedSuccessfully");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "decoded-payload.json";
            } else if (type == "arsenal-triage") {
                var tSum = ObjectValue(message, "summary");
                var tHttp = ObjectValue(message, "httpStats");
                var tRadar = ObjectValue(message, "antiBotRadar");
                summaryLine = "一键分诊完成 | 完整度=" + Value(tSum, "integrityConclusion") +
                    " | 请求数=" + Value(tHttp, "totalRequests") +
                    " | 推荐预设=" + Value(tRadar, "recommendedEnvPreset");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "capture-triage.json";
            } else if (type == "arsenal-stealth-selfcheck") {
                summaryLine = "隐身与零-CDP 自检完成 | 得分=" + Value(message, "score") + "/100" +
                    " | 全部通过=" + Value(message, "allPassed") +
                    " | 通过项=" + Value(message, "passedChecks") + "/" + Value(message, "totalChecks") +
                    " | CDP连接=" + Value(message, "cdpConnected");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "stealth-selfcheck.json";
            } else if (type == "arsenal-verify-purecalc") {
                summaryLine = "纯算自动验真完成 | 通过=" + Value(message, "verified") +
                    " | 命中=" + Value(message, "matchedSamples") + "/" + Value(message, "totalSamples") +
                    " | 引擎=" + Value(message, "engine");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "verify-purecalc.json";
            } else if (type == "arsenal-verify-replay") {
                summaryLine = "回放等价验真完成 | 通过=" + Value(message, "replayVerified") +
                    " | 状态一致=" + Value(message, "statusParity") +
                    " | 差异端点=" + Value(message, "httpDiffCount") +
                    " | 环境缺失=" + Value(message, "envMissingCount");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "verify-replay.json";
            } else if (type == "arsenal-diff-env") {
                summaryLine = "WebIDL EnvDiff 完成 | 模式=" + Value(message, "mode") +
                    " | 基线访问=" + Value(message, "baselineAccessCount") +
                    " | 确认缺失=" + Value(message, "confirmedAbsentCount") +
                    " | 骨架字节=" + Value(message, "patchBytes") +
                    " | 截断=" + Value(message, "truncated");
                var diffHead = Value(message, "mode") == "two-capture-diff"
                    ? "/* ===== 环境分叉摘要 (v8trace/env-diff/2) =====\n" + Pretty(new Dictionary<string, object> {
                        { "firstDivergence", message.ContainsKey("firstDivergence") ? message["firstDivergence"] : null },
                        { "missingInTarget", message.ContainsKey("missingInTarget") ? message["missingInTarget"] : null },
                        { "typeMismatches", message.ContainsKey("typeMismatches") ? message["typeMismatches"] : null },
                        { "valueMismatches", message.ContainsKey("valueMismatches") ? message["valueMismatches"] : null },
                        { "errorMismatches", message.ContainsKey("errorMismatches") ? message["errorMismatches"] : null },
                        { "confirmedAbsentInBaseline", message.ContainsKey("confirmedAbsentInBaseline") ? message["confirmedAbsentInBaseline"] : null }
                      }) + "\n===== 自动合成 WebIDL 精确补环境骨架 ===== */\n\n"
                    : "";
                bodyText = diffHead + Value(message, "patchSkeleton");
                arsenalLastExt = "js"; arsenalLastSuggestedName = "env-patch-skeleton.js";
            } else if (type == "arsenal-fingerprint-radar") {
                summaryLine = "风控指纹画像完成 | 总探测数=" + Value(message, "totalObservedAccesses") +
                    " | 覆盖类目=" + Value(message, "activeCategories") + "/12" +
                    " | 推荐画像=" + Value(message, "recommendedEnvPreset");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "fingerprint-radar.json";
            } else if (type == "arsenal-export-report") {
                var html = Value(message, "html");
                summaryLine = "离线交互式 HTML 报告已生成 | 大小=" + Value(message, "bytes") +
                    " B | 污点含代码=" + Value(message, "includesTaint") +
                    " | 跨次对比=" + Value(message, "includesCaptureDiff") +
                    " | 点击上方“浏览器打开 HTML”或“另存为…”查看交互视图";
                bodyText = html;
                arsenalLastExt = "html"; arsenalLastSuggestedName = "v8trace-arsenal-report.html";
            } else if (type == "arsenal-export-replay") {
                var fmt = Value(message, "format");
                int chainCount = (message.ContainsKey("chainedDependencies") && message["chainedDependencies"] is System.Collections.IEnumerable)
                    ? ((System.Collections.IEnumerable)message["chainedDependencies"]).Cast<object>().Count() : 0;
                summaryLine = "回放导出完成 (v2) | 命中请求=" + Value(message, "matchedRequests") +
                    " | 链式变量=" + chainCount +
                    " | WS帧=" + Value(message, "websocketFrameCount") +
                    " | 格式=" + fmt + " | 客户端=" + Value(message, "pythonClient");
                if (fmt == "python") {
                    bodyText = Value(message, "pythonScript");
                    arsenalLastExt = "py"; arsenalLastSuggestedName = "replay_" + Value(message, "pythonClient") + ".py";
                } else if (fmt == "har") {
                    bodyText = Pretty(message.ContainsKey("har") ? message["har"] : message);
                    arsenalLastExt = "har"; arsenalLastSuggestedName = "capture.har";
                } else {
                    bodyText = Pretty(message);
                    arsenalLastExt = "json"; arsenalLastSuggestedName = "replay_bundle.json";
                }
            } else if (type == "arsenal-diff-captures") {
                summaryLine = "跨次对比完成 | 左端点数=" + Value(message, "leftHttpEndpoints") + " | 右端点数=" + Value(message, "rightHttpEndpoints") + " | 环境缺失=" + Value(message, "envMissingCount") + " | 值差异=" + Value(message, "envValueMismatchCount");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "capture-diff.json";
            } else if (type == "arsenal-slice-root") {
                summaryLine = "纯算根切片完成 | 模式=" + Value(message, "mode") + " | 因果证明=" + Value(message, "causalityProofAvailable");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "root-slice.json";
            } else if (type == "arsenal-vmp-analyze") {
                summaryLine = "JSVMP 分析完成 | 分发器簇=" + Value(message, "dispatcherCount") + " | 多分发器=" + Value(message, "multiDispatcherDetected") + " | 虚拟Opcode数=" + Value(message, "distinctVirtualOpcodes");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "vmp-ir-report.json";
            } else if (type == "arsenal-taint-slice") {
                var nr = ObjectValue(message, "noiseReduction");
                var vp = ObjectValue(message, "vmpPenetration");
                var me = ObjectValue(message, "minimalEnv");
                var ssa = ObjectValue(message, "ssaOptimization");
                var diff = ObjectValue(message, "differentialTaint");
                summaryLine = "反向污点与 SSA 纯算完成 | 数据流证明=" + Value(message, "byteDataflowProven") +
                    " | 切片=" + Value(nr, "slicedInstructions") + "/" + Value(nr, "totalInstructions") +
                    " | VMP过滤=" + Value(vp, "dispatcherOpsFiltered") +
                    " | SSA化简=" + Value(ssa, "originalNodes") + "->" + Value(ssa, "optimizedNodes") + " (rot=" + Value(ssa, "rotatesFused") + ",loop=" + Value(ssa, "loopsRolled") + ")" +
                    (diff != null ? (" | 差分输入=" + Value(diff, "inputDependentCount") + "/常量=" + Value(diff, "constantOrKeyCount")) : "") +
                    " | 最小环境源=" + Value(me, "usedEnvAccesses") + "/" + Value(me, "totalObservedEnvAccesses");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "backward-taint-slice.json";
            } else if (type == "arsenal-taint-forward") {
                var fSum = ObjectValue(message, "summary");
                var fCov = ObjectValue(message, "handlerCoverage");
                summaryLine = "正向污点完成 | 模式=" + Value(message, "mode") +
                    " | 命中指令=" + Value(fSum, "forwardHits") + "/" + Value(fSum, "totalEvents") +
                    " | 源数=" + Value(fSum, "sourceCount") +
                    " | 指令表=" + Value(fCov, "total");
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "forward-taint.json";
            } else if (type == "arsenal-taint-intersect") {
                var iSum = ObjectValue(message, "summary");
                summaryLine = "正反向交集提取完成 | 模式=" + Value(message, "mode") +
                    " | 交集核心=" + Value(iSum, "intersectionCount") + " (正=" + Value(iSum, "forwardCount") + " 反=" + Value(iSum, "backwardCount") + ")" +
                    " | 降噪=" + Value(iSum, "noiseReductionPercent") + "%";
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "intersect-taint.json";
            } else if (type == "arsenal-jit-dump") {
                var jSum = ObjectValue(message, "summary");
                summaryLine = "JIT 逐指令值解析完成 | 总记录=" + Value(jSum, "totalRecords") +
                    " | 打印条数=" + Value(message, "returned") +
                    " | Zstd=" + Value(jSum, "zstdCompressed") +
                    " | 丢块=" + Value(jSum, "droppedChunks");
                var formatted = Value(message, "formattedText");
                bodyText = !String.IsNullOrEmpty(formatted) ? formatted : Pretty(message);
                arsenalLastExt = !String.IsNullOrEmpty(formatted) ? "txt" : "json";
                arsenalLastSuggestedName = !String.IsNullOrEmpty(formatted) ? "jit-disasm-values.txt" : "jit-dump.json";
            } else {
                summaryLine = "纯 C++ .pftrace 直读解码完成 | 事件=" + Value(message, "events") + " | 包数=" + Value(message, "packets") + " | 耗时=" + Value(message, "elapsedMilliseconds") + " ms";
                bodyText = Pretty(message);
                arsenalLastExt = "json"; arsenalLastSuggestedName = "pftrace-decode-receipt.json";
            }
            arsenalLastRawText = bodyText;
            arsenalStatus.Text = summaryLine;
            arsenalOutput.Text = bodyText.Length > 300000 && arsenalLastExt == "html"
                ? ("/* HTML 报告过大（" + bodyText.Length + " 字符），此处显示前 40000 字符预览；请点击上方“浏览器打开 HTML”或“另存为…”获取完整文件。 */\n\n" + bodyText.Substring(0, 40000))
                : bodyText;
            arsenalCopyButton.Enabled = !String.IsNullOrEmpty(bodyText);
            arsenalSaveButton.Enabled = !String.IsNullOrEmpty(bodyText);
            arsenalOpenHtmlButton.Enabled = arsenalLastExt == "html" && !String.IsNullOrEmpty(bodyText);
            gapDiagnosticText.Text = "[" + summaryLine + "]\n\n" + arsenalOutput.Text;
            phase.Text = "武器库完成: " + type;
            footer.Text = summaryLine + "（原始采集目录只读）";
        }

        void BuildStealthTriggerTab() {
            var tab = new TabPage("隐身 / 触发录制") { Name = "StealthTriggerTab" };
            config.TabPages.Add(tab);
            var panel = SettingsPanel(tab);
            Row(panel, new Label { Text = "网络代理、TLS/QUIC、语言/UA、.pftrace 直读、双门控触发、统一确定性时钟、多规则脚本/WASM 原生热替换、拟人指针轨迹与离线零-CDP 隐身自检。", ForeColor = ink }, 58);
            Row(panel, StudioButton("StealthSelfcheckButton", "一键隐身与零-CDP 自检 (stealth-selfcheck)", RunStealthSelfcheck), 34);
            Row(panel, stealthFastDecode, 32);
            Row(panel, stealthDisableQuic, 32);
            Row(panel, stealthIgnoreCert, 32);
            Row(panel, stealthNormalizeHeadlessUa, 32);
            Row(panel, stealthSelectiveJit, 32);
            Row(panel, stealthJitTrace, 34);
            Row(panel, stealthJitGuardPage, 32);
            Field(panel, "JIT 追踪过滤 jitTraceFilter（脚本/函数过滤，留空跟踪非内部脚本）", stealthJitFilter);
            Field(panel, "UA-CH 品牌一致性 Profile（默认 Google Chrome；留空保持原始 Chromium）", stealthUaBrandProfile);
            stealthGeoProfile.Items.AddRange(new object[] { "默认不指定", "us-ny", "us-la", "uk-ldn", "de-fra", "jp-tyo", "sg-sin", "hk", "cn-sh" });
            stealthGeoProfile.SelectedIndex = 0;
            Field(panel, "地域环境一致性预设 geoProfile（原生同步 ICU 时区 / 语言 / WebRTC）", stealthGeoProfile);
            Field(panel, "原生 ICU 时区 timezone（如 America/New_York，零 JS Hook 同步主线程与 Worker）", stealthTimezone);
            Field(panel, "浏览器语言 --lang（默认 en-US）", stealthLanguage);
            Field(panel, "Accept-Language 偏好列表（如 en-US,en 或 ja-JP,ja,en）", stealthAcceptLanguage);
            Field(panel, "视口尺寸与 DPR（如 1440x900 或 1440x900@2）", stealthViewport);
            Field(panel, "持久化会话 Profile 目录 profileDir（跨次复用 Cookie/登录态，留空每次新建）", stealthProfileDir, () => {
                using (var dlg = new FolderBrowserDialog { Description = "选择或新建持久化浏览器 Profile 目录" })
                    if (dlg.ShowDialog(this) == DialogResult.OK) stealthProfileDir.Text = DisplayLocalPath(dlg.SelectedPath);
            });
            Field(panel, "加载未打包扩展目录 extensions（分号分隔，最多 8 个含 manifest.json 目录）", stealthExtensions);
            Field(panel, "强制启用 HTTP/3 域 forceQuicOrigins（逗号分隔 host:port，需取消上方禁用 QUIC）", stealthForceQuicOrigins);
            Field(panel, "代理服务器 --proxy-server（如 socks5://127.0.0.1:1080）", stealthProxyServer);
            Field(panel, "代理绕过列表 --proxy-bypass-list（分号分隔）", stealthProxyBypass);
            Field(panel, "自定义 User-Agent（留空使用真实内核默认）", stealthUserAgent);
            stealthWebRtc.Items.AddRange(new object[] {
                "默认不改",
                "disable_non_proxied_udp",
                "default_public_interface_only",
                "default_public_and_private_interfaces",
                "default"
            });
            stealthWebRtc.SelectedIndex = 0;
            Field(panel, "WebRTC IP 策略（防代理穿透泄露真实 IP）", stealthWebRtc);
            Row(panel, new Label { Text = "原生无 CDP 网络层热替换 v3 networkOverrides（最多 256 条；支持 autoCors 自动预检 / mockResponse / replacementRequestBody / delayMs / matchPayloadHex / WS 文本二进制 Blob 帧改写）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 42);
            var netOvQuick = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0) };
            var btnTplMock = new Button { Name = "NetOvTplMockButton", Text = "插入 Mock+CORS 模板", AutoSize = true, Height = 26 };
            var btnTplPost = new Button { Name = "NetOvTplPostButton", Text = "插入 POST 改写模板", AutoSize = true, Height = 26 };
            var btnTplWs = new Button { Name = "NetOvTplWsButton", Text = "插入 WS 帧覆写模板", AutoSize = true, Height = 26 };
            btnTplMock.Click += (s, e) => { networkOverrideJson.Text = "[\n  {\n    \"urlPattern\": \"*/api/mock*\",\n    \"mockResponse\": true,\n    \"autoCors\": true,\n    \"overrideStatusCode\": 200,\n    \"overrideContentType\": \"application/json\",\n    \"replacementBody\": \"{\\\"ok\\\":true}\"\n  }\n]"; };
            btnTplPost.Click += (s, e) => { networkOverrideJson.Text = "[\n  {\n    \"urlPattern\": \"*/api/submit*\",\n    \"replacementRequestBody\": \"{\\\"patched\\\":true}\"\n  }\n]"; };
            btnTplWs.Click += (s, e) => { networkOverrideJson.Text = "[\n  {\n    \"urlPattern\": \"*ws*\",\n    \"wsDirection\": \"send\",\n    \"matchPayloadSubstring\": \"ping\",\n    \"replacementPayload\": \"pong\"\n  }\n]"; };
            netOvQuick.Controls.Add(btnTplMock); netOvQuick.Controls.Add(btnTplPost); netOvQuick.Controls.Add(btnTplWs);
            Row(panel, netOvQuick, 32);
            Row(panel, networkOverrideJson, 62);
            Row(panel, new Label { Text = "原生零-CDP 动作剧本 actions（仅 Windows 非 Headless 前台窗口支持；支持 sleep / moveClick / typeText / keyPress / scroll / screenshot）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 42);
            var actQuick = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0) };
            var btnTplAct = new Button { Name = "ActionTplInsertButton", Text = "插入点击+输入+截图模板", AutoSize = true, Height = 26 };
            btnTplAct.Click += (s, e) => { actionScriptJson.Text = "[\n  {\"type\": \"sleep\", \"ms\": 1500},\n  {\"type\": \"moveClick\", \"x\": 0.5, \"y\": 0.5},\n  {\"type\": \"typeText\", \"text\": \"hello\"},\n  {\"type\": \"screenshot\"}\n]"; };
            actQuick.Controls.Add(btnTplAct);
            Row(panel, actQuick, 32);
            Row(panel, actionScriptJson, 62);

            Row(panel, new Label { Text = "前置启录门控 startTrigger（任填一项启用；原生 trigger/2 按 request_key 关联多请求）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 46);
            Field(panel, "前置启录 URL 子串（如 /cdn-cgi/challenge 或 /api/init）", startTriggerUrl);
            Field(panel, "前置启录请求/响应 Header 名称（如 x-challenge-id）", startTriggerHeader);
            Field(panel, "前置启录 Cookie 名（如 bm_sz 或 _abck）", startTriggerCookie);
            Field(panel, "前置启录脚本 URL 子串（如 challenge.js）", startTriggerScript);
            Field(panel, "前置启录 HTTP 状态码（逗号分隔，如 200,403）", startTriggerStatus);
            Field(panel, "预卷等待超时毫秒（1000..600000，默认 60000）", startTriggerTimeoutMs);

            Row(panel, new Label { Text = "后置停录门控 trigger / stopTrigger（任填一项启用；命中后延迟 postTriggerMs 自动停录刷盘）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 46);
            Field(panel, "停录触发 URL 子串（如 /api/submit 或 /tl）", triggerUrlPattern);
            Field(panel, "停录触发请求/响应 Header 名称（如 x-kpsdk-ct）", triggerHeaderName);
            Field(panel, "停录触发 Cookie 名（如 cf_clearance 或 _px3）", triggerCookieName);
            Field(panel, "停录触发 HTTP 状态码（逗号分隔，如 200,403）", triggerStatusCodes);
            Field(panel, "命中后延迟停止毫秒数（100..120000）", triggerPostMs);

            Row(panel, new Label { Text = "确定性复现种子 deterministicSeed（原生无 CDP + CDP 双支持，统一主线程/Worker 时钟与随机源）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 46);
            Row(panel, detSeedEnabled, 34);
            Field(panel, "确定性种子整数（uint32，默认 1337）", detSeedValue);
            Field(panel, "基准纪元毫秒 baseEpochMs（默认 1700000000000）", detSeedBaseEpochMs);
            Field(panel, "时钟单调步进毫秒（0..60000，默认 16）", detSeedStepMs);
            Row(panel, detSeedFreezePerf, 32);

            Row(panel, new Label { Text = "脚本热替换 / 自动去 debugger;（scriptOverrides，最多 256 条规则，支持外链 / 内联 SHA-256 / eval）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 46);
            Field(panel, "拦截脚本 URL 规则（通配符 * 或子串，可与下方规则三选一）", scriptOverrideUrl);
            Field(panel, "脚本源码 SHA-256（64 位十六进制，命中内联/外链/流式脚本）", scriptOverrideSha256);
            Field(panel, "eval / new Function 源码子串或通配符（evalPattern）", scriptOverrideEval);
            Row(panel, scriptOverrideStripDbg, 34);
            Field(panel, "本地替换源码文件（与下方内联源码二选一，均可留空仅去 debugger;）", scriptOverrideFile, () => {
                using (var dlg = new OpenFileDialog { Filter = "JavaScript|*.js|所有文件|*.*", Title = "选择热替换本地 JS 源码文件" })
                    if (dlg.ShowDialog(this) == DialogResult.OK) scriptOverrideFile.Text = DisplayLocalPath(dlg.FileName);
            });
            Row(panel, new Label { Text = "或直接填写内联替换 JS 源码（replacementSource）", ForeColor = ink, TextAlign = ContentAlignment.BottomLeft }, 26);
            Row(panel, scriptOverrideInline, 56);
            var scriptOvBtns = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0) };
            var btnAddScriptOv = new Button { Name = "ScriptOverrideAddButton", Text = "加入规则", AutoSize = true, Height = 28 };
            var btnRemScriptOv = new Button { Name = "ScriptOverrideRemoveButton", Text = "删除选中", AutoSize = true, Height = 28 };
            var btnClrScriptOv = new Button { Name = "ScriptOverrideClearButton", Text = "清空列表", AutoSize = true, Height = 28 };
            btnAddScriptOv.Click += (s, e) => { try { AddScriptOverrideRule(); } catch (Exception err) { ShowError(err.Message); } };
            btnRemScriptOv.Click += (s, e) => { if (scriptOverrideList.SelectedIndex >= 0 && scriptOverrideList.SelectedIndex < scriptOverrideRules.Count) { scriptOverrideRules.RemoveAt(scriptOverrideList.SelectedIndex); RefreshScriptOverrideList(); CustomizePreset(); } };
            btnClrScriptOv.Click += (s, e) => { scriptOverrideRules.Clear(); RefreshScriptOverrideList(); CustomizePreset(); };
            scriptOvBtns.Controls.Add(btnAddScriptOv); scriptOvBtns.Controls.Add(btnRemScriptOv); scriptOvBtns.Controls.Add(btnClrScriptOv);
            Row(panel, scriptOvBtns, 34);
            Row(panel, scriptOverrideList, 74);

            Row(panel, new Label { Text = "原生零-CDP WASM 模块热替换（wasmOverrides，最多 256 条，支持 Sync/Async/Streaming）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 46);
            Field(panel, "WASM 模块 URL 规则（如 *.wasm 或 /crypto.wasm）", wasmOverrideUrl);
            Field(panel, "WASM 字节码 SHA-256（64 位十六进制，命中动态/内存编译模块）", wasmOverrideSha256);
            Field(panel, "替换用本地 .wasm 文件（最大 16 MiB）", wasmOverrideFile, () => {
                using (var dlg = new OpenFileDialog { Filter = "WebAssembly|*.wasm|所有文件|*.*", Title = "选择热替换本地 .wasm 文件" })
                    if (dlg.ShowDialog(this) == DialogResult.OK) wasmOverrideFile.Text = DisplayLocalPath(dlg.FileName);
            });
            var wasmOvBtns = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0) };
            var btnAddWasmOv = new Button { Name = "WasmOverrideAddButton", Text = "加入 WASM 规则", AutoSize = true, Height = 28 };
            var btnRemWasmOv = new Button { Name = "WasmOverrideRemoveButton", Text = "删除选中", AutoSize = true, Height = 28 };
            var btnClrWasmOv = new Button { Name = "WasmOverrideClearButton", Text = "清空列表", AutoSize = true, Height = 28 };
            btnAddWasmOv.Click += (s, e) => { try { AddWasmOverrideRule(); } catch (Exception err) { ShowError(err.Message); } };
            btnRemWasmOv.Click += (s, e) => { if (wasmOverrideList.SelectedIndex >= 0 && wasmOverrideList.SelectedIndex < wasmOverrideRules.Count) { wasmOverrideRules.RemoveAt(wasmOverrideList.SelectedIndex); RefreshWasmOverrideList(); CustomizePreset(); } };
            btnClrWasmOv.Click += (s, e) => { wasmOverrideRules.Clear(); RefreshWasmOverrideList(); CustomizePreset(); };
            wasmOvBtns.Controls.Add(btnAddWasmOv); wasmOvBtns.Controls.Add(btnRemWasmOv); wasmOvBtns.Controls.Add(btnClrWasmOv);
            Row(panel, wasmOvBtns, 34);
            Row(panel, wasmOverrideList, 66);

            Row(panel, new Label { Text = "拟人指针轨迹（pointerInjection 启用时生效）", ForeColor = accent, Font = new Font(Font, FontStyle.Bold), TextAlign = ContentAlignment.BottomLeft }, 42);
            Row(panel, pointerHumanTrajectory, 34);
            Field(panel, "左键按住毫秒数 pointerHoldMs（0=自然随机点击；3000~8000 用于 Press & Hold）", pointerHoldMs);
            Field(panel, "精确点击客户区坐标 pointerClickClientX,Y（如 420,310；留空按比例）", pointerClientXY);
            Field(panel, "首次点击延迟毫秒 pointerClickDelayMs（默认 4000）", pointerDelayMs);

            foreach (var box in new[] { stealthFastDecode, stealthDisableQuic, stealthIgnoreCert, stealthNormalizeHeadlessUa, stealthSelectiveJit, stealthJitTrace, stealthJitGuardPage, detSeedEnabled, detSeedFreezePerf, scriptOverrideStripDbg, pointerHumanTrajectory }) box.CheckedChanged += (s, e) => CustomizePreset();
            foreach (var tb in new[] { stealthUaBrandProfile, stealthTimezone, stealthLanguage, stealthAcceptLanguage, stealthViewport, stealthProfileDir, stealthExtensions, stealthForceQuicOrigins, stealthProxyServer, stealthProxyBypass, stealthUserAgent, networkOverrideJson, actionScriptJson, pointerClientXY, startTriggerUrl, startTriggerHeader, startTriggerCookie, startTriggerScript, startTriggerStatus, triggerUrlPattern, triggerHeaderName, triggerCookieName, triggerStatusCodes, detSeedValue, detSeedBaseEpochMs, scriptOverrideUrl, scriptOverrideSha256, scriptOverrideEval, scriptOverrideFile, scriptOverrideInline, wasmOverrideUrl, wasmOverrideSha256, wasmOverrideFile }) tb.TextChanged += (s, e) => CustomizePreset();
            stealthWebRtc.SelectedIndexChanged += (s, e) => CustomizePreset();
            stealthGeoProfile.SelectedIndexChanged += (s, e) => CustomizePreset();
            foreach (var num in new[] { startTriggerTimeoutMs, triggerPostMs, detSeedStepMs, pointerHoldMs, pointerDelayMs }) num.ValueChanged += (s, e) => CustomizePreset();
        }

        static int[] ParseStatusCodeList(string raw, string fieldLabel) {
            var codes = new List<int>();
            if (!String.IsNullOrEmpty(raw)) {
                foreach (var part in raw.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)) {
                    int parsed;
                    if (!Int32.TryParse(part.Trim(), out parsed) || parsed < 100 || parsed > 599) {
                        throw new InvalidOperationException(fieldLabel + "必须是 100..599 之间的整数（逗号分隔）。");
                    }
                    codes.Add(parsed);
                }
            }
            return codes.ToArray();
        }

        Dictionary<string, object> BuildScriptOverrideRuleFromInputs() {
            var u = scriptOverrideUrl.Text.Trim();
            var h = scriptOverrideSha256.Text.Trim().ToLowerInvariant();
            var ev = scriptOverrideEval.Text.Trim();
            if (String.IsNullOrEmpty(u) && String.IsNullOrEmpty(h) && String.IsNullOrEmpty(ev)) {
                throw new InvalidOperationException("脚本热替换规则至少需要填写 URL 规则、源码 SHA-256 或 evalPattern 中的一项。");
            }
            var rule = new Dictionary<string, object> { { "stripDebugger", scriptOverrideStripDbg.Checked } };
            if (!String.IsNullOrEmpty(u)) rule["urlPattern"] = u;
            if (!String.IsNullOrEmpty(h)) rule["sourceSha256"] = h;
            if (!String.IsNullOrEmpty(ev)) rule["evalPattern"] = ev;
            var ovFile = scriptOverrideFile.Text.Trim();
            var ovInline = scriptOverrideInline.Text;
            if (!String.IsNullOrEmpty(ovFile) && !String.IsNullOrEmpty(ovInline)) {
                throw new InvalidOperationException("同一条脚本替换规则不能同时填写本地文件与内联源码，请二选一。");
            }
            if (!String.IsNullOrEmpty(ovFile)) rule["replacementFile"] = ResolveLocalPath(ovFile);
            else if (!String.IsNullOrEmpty(ovInline)) rule["replacementSource"] = ovInline;
            return rule;
        }

        void AddScriptOverrideRule() {
            if (scriptOverrideRules.Count >= 256) throw new InvalidOperationException("scriptOverrides 最多支持 256 条规则。");
            scriptOverrideRules.Add(BuildScriptOverrideRuleFromInputs());
            RefreshScriptOverrideList();
            CustomizePreset();
        }

        void RefreshScriptOverrideList() {
            scriptOverrideList.Items.Clear();
            for (int i = 0; i < scriptOverrideRules.Count; ++i) {
                var r = scriptOverrideRules[i];
                var parts = new List<string>();
                if (!String.IsNullOrEmpty(Value(r, "urlPattern"))) parts.Add("url=" + Value(r, "urlPattern"));
                if (!String.IsNullOrEmpty(Value(r, "sourceSha256"))) parts.Add("sha=" + Value(r, "sourceSha256").Substring(0, Math.Min(12, Value(r, "sourceSha256").Length)));
                if (!String.IsNullOrEmpty(Value(r, "evalPattern"))) parts.Add("eval=" + Value(r, "evalPattern"));
                if (!String.IsNullOrEmpty(Value(r, "replacementFile"))) parts.Add("file=" + Path.GetFileName(Value(r, "replacementFile")));
                else if (!String.IsNullOrEmpty(Value(r, "replacementSource"))) parts.Add("inline(" + Value(r, "replacementSource").Length + "ch)");
                parts.Add("stripDbg=" + (!r.ContainsKey("stripDebugger") || Convert.ToBoolean(r["stripDebugger"]) ? "1" : "0"));
                scriptOverrideList.Items.Add("#" + (i + 1) + " " + String.Join(" | ", parts.ToArray()));
            }
        }

        Dictionary<string, object> BuildWasmOverrideRuleFromInputs() {
            var u = wasmOverrideUrl.Text.Trim();
            var h = wasmOverrideSha256.Text.Trim().ToLowerInvariant();
            var f = wasmOverrideFile.Text.Trim();
            if (String.IsNullOrEmpty(u) && String.IsNullOrEmpty(h)) {
                throw new InvalidOperationException("WASM 热替换规则至少需要填写 URL 规则或模块 SHA-256。");
            }
            if (String.IsNullOrEmpty(f)) {
                throw new InvalidOperationException("WASM 热替换规则必须指定本地替换 .wasm 文件。");
            }
            var rule = new Dictionary<string, object> { { "replacementFile", ResolveLocalPath(f) } };
            if (!String.IsNullOrEmpty(u)) rule["urlPattern"] = u;
            if (!String.IsNullOrEmpty(h)) rule["moduleSha256"] = h;
            return rule;
        }

        void AddWasmOverrideRule() {
            if (wasmOverrideRules.Count >= 256) throw new InvalidOperationException("wasmOverrides 最多支持 256 条规则。");
            wasmOverrideRules.Add(BuildWasmOverrideRuleFromInputs());
            RefreshWasmOverrideList();
            CustomizePreset();
        }

        void RefreshWasmOverrideList() {
            wasmOverrideList.Items.Clear();
            for (int i = 0; i < wasmOverrideRules.Count; ++i) {
                var r = wasmOverrideRules[i];
                var parts = new List<string>();
                if (!String.IsNullOrEmpty(Value(r, "urlPattern"))) parts.Add("url=" + Value(r, "urlPattern"));
                if (!String.IsNullOrEmpty(Value(r, "moduleSha256"))) parts.Add("sha=" + Value(r, "moduleSha256").Substring(0, Math.Min(12, Value(r, "moduleSha256").Length)));
                if (!String.IsNullOrEmpty(Value(r, "replacementFile"))) parts.Add("wasm=" + Path.GetFileName(Value(r, "replacementFile")));
                else if (!String.IsNullOrEmpty(Value(r, "replacementBytesBase64"))) parts.Add("b64(" + Value(r, "replacementBytesBase64").Length + "ch)");
                wasmOverrideList.Items.Add("#" + (i + 1) + " " + String.Join(" | ", parts.ToArray()));
            }
        }

        void PopulateStealthTriggerOptions(Dictionary<string, object> options) {
            if (!stealthFastDecode.Checked) options["nativeFastDecode"] = false;
            if (!stealthDisableQuic.Checked) options["disableQuic"] = false;
            if (stealthIgnoreCert.Checked) options["ignoreCertErrors"] = true;
            if (!stealthNormalizeHeadlessUa.Checked) options["normalizeHeadlessUa"] = false;
            if (stealthSelectiveJit.Checked) options["selectiveJit"] = true;
            if (stealthJitTrace.Checked) {
                options["jitTrace"] = true;
                if (!stealthJitGuardPage.Checked) options["jitTraceGuardPage"] = false;
                if (!String.IsNullOrWhiteSpace(stealthJitFilter.Text)) options["jitTraceFilter"] = stealthJitFilter.Text.Trim();
            }
            var brand = stealthUaBrandProfile.Text.Trim();
            if (brand != "Google Chrome") options["uaBrandProfile"] = brand;
            if (stealthGeoProfile.SelectedIndex > 0) options["geoProfile"] = Convert.ToString(stealthGeoProfile.SelectedItem);
            if (!String.IsNullOrWhiteSpace(stealthTimezone.Text)) options["timezone"] = stealthTimezone.Text.Trim();
            var lang = stealthLanguage.Text.Trim();
            if (!String.IsNullOrEmpty(lang) && lang != "en-US") options["language"] = lang;
            if (!String.IsNullOrWhiteSpace(stealthAcceptLanguage.Text)) options["acceptLanguage"] = stealthAcceptLanguage.Text.Trim();
            if (!String.IsNullOrWhiteSpace(stealthViewport.Text)) {
                var vpRaw = stealthViewport.Text.Trim().ToLowerInvariant();
                var dprSplit = vpRaw.Split('@');
                var dims = dprSplit[0].Split(new[] { 'x', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                int vw, vh;
                if (dims.Length != 2 || !Int32.TryParse(dims[0], out vw) || !Int32.TryParse(dims[1], out vh)) {
                    throw new InvalidOperationException("viewport 格式应为 宽x高 或 宽x高@DPR（例如 1440x900@2）。");
                }
                var vpObj = new Dictionary<string, object> { { "width", vw }, { "height", vh } };
                if (dprSplit.Length == 2) {
                    double dpr;
                    if (!Double.TryParse(dprSplit[1], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out dpr)) {
                        throw new InvalidOperationException("viewport DPR 必须是数字（0.5..4.0）。");
                    }
                    vpObj["deviceScaleFactor"] = dpr;
                }
                options["viewport"] = vpObj;
            }
            if (!String.IsNullOrWhiteSpace(stealthProfileDir.Text)) options["profileDir"] = ResolveLocalPath(stealthProfileDir.Text.Trim());
            if (!String.IsNullOrWhiteSpace(stealthExtensions.Text)) {
                var exts = stealthExtensions.Text.Split(new[] { ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(x => ResolveLocalPath(x.Trim())).Where(x => !String.IsNullOrEmpty(x)).ToArray();
                if (exts.Length > 0) options["extensions"] = exts;
            }
            if (!String.IsNullOrWhiteSpace(stealthForceQuicOrigins.Text)) {
                var origins = stealthForceQuicOrigins.Text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => !String.IsNullOrEmpty(x)).ToArray();
                if (origins.Length > 0) options["forceQuicOrigins"] = origins;
            }
            if (!String.IsNullOrWhiteSpace(stealthProxyServer.Text)) options["proxyServer"] = stealthProxyServer.Text.Trim();
            if (!String.IsNullOrWhiteSpace(stealthProxyBypass.Text)) options["proxyBypassList"] = stealthProxyBypass.Text.Trim();
            if (!String.IsNullOrWhiteSpace(stealthUserAgent.Text)) options["userAgent"] = stealthUserAgent.Text.Trim();
            if (stealthWebRtc.SelectedIndex > 0) options["webrtcPolicy"] = Convert.ToString(stealthWebRtc.SelectedItem);
            if (!String.IsNullOrWhiteSpace(networkOverrideJson.Text)) {
                var parsedNet = json.DeserializeObject(networkOverrideJson.Text.Trim()) as object[];
                if (parsedNet == null) throw new InvalidOperationException("networkOverrides 必须是合法 JSON 规则数组（例如 [{\"urlPattern\":\"*\",\"stripCsp\":true}]）。");
                options["networkOverrides"] = parsedNet;
            }
            if (!String.IsNullOrWhiteSpace(actionScriptJson.Text)) {
                var parsedAct = json.DeserializeObject(actionScriptJson.Text.Trim()) as object[];
                if (parsedAct == null) throw new InvalidOperationException("actions 必须是合法 JSON 步骤数组（例如 [{\"type\":\"sleep\",\"ms\":1000}]）。");
                options["actions"] = parsedAct;
            }

            var sUrl = startTriggerUrl.Text.Trim();
            var sHdr = startTriggerHeader.Text.Trim();
            var sCookie = startTriggerCookie.Text.Trim();
            var sScript = startTriggerScript.Text.Trim();
            var sCodes = ParseStatusCodeList(startTriggerStatus.Text.Trim(), "前置启录状态码");
            if (!String.IsNullOrEmpty(sUrl) || !String.IsNullOrEmpty(sHdr) || !String.IsNullOrEmpty(sCookie) || !String.IsNullOrEmpty(sScript) || sCodes.Length > 0) {
                var st = new Dictionary<string, object> { { "preRollTimeoutMs", (int)startTriggerTimeoutMs.Value } };
                if (!String.IsNullOrEmpty(sUrl)) st["urlPattern"] = sUrl;
                if (!String.IsNullOrEmpty(sHdr)) st["headerName"] = sHdr;
                if (!String.IsNullOrEmpty(sCookie)) st["cookieName"] = sCookie;
                if (!String.IsNullOrEmpty(sScript)) st["scriptPattern"] = sScript;
                if (sCodes.Length > 0) st["statusCodes"] = sCodes;
                options["startTrigger"] = st;
            }

            var tUrl = triggerUrlPattern.Text.Trim();
            var tHdr = triggerHeaderName.Text.Trim();
            var tCookie = triggerCookieName.Text.Trim();
            var codes = ParseStatusCodeList(triggerStatusCodes.Text.Trim(), "停录触发状态码");
            if (!String.IsNullOrEmpty(tUrl) || !String.IsNullOrEmpty(tHdr) || !String.IsNullOrEmpty(tCookie) || codes.Length > 0) {
                var trig = new Dictionary<string, object> { { "postTriggerMs", (int)triggerPostMs.Value } };
                if (!String.IsNullOrEmpty(tUrl)) trig["urlPattern"] = tUrl;
                if (!String.IsNullOrEmpty(tHdr)) trig["headerName"] = tHdr;
                if (!String.IsNullOrEmpty(tCookie)) trig["cookieName"] = tCookie;
                if (codes.Length > 0) trig["statusCodes"] = codes;
                options["trigger"] = trig;
            }

            if (detSeedEnabled.Checked) {
                ulong parsedSeed;
                if (!UInt64.TryParse(detSeedValue.Text.Trim(), out parsedSeed)) {
                    throw new InvalidOperationException("确定性复现种子必须是非负整数（如 1337）。");
                }
                long parsedEpoch = 1700000000000L;
                if (!String.IsNullOrWhiteSpace(detSeedBaseEpochMs.Text)) {
                    if (!Int64.TryParse(detSeedBaseEpochMs.Text.Trim(), out parsedEpoch) || parsedEpoch <= 0) {
                        throw new InvalidOperationException("基准纪元毫秒 baseEpochMs 必须是正整数（如 1700000000000）。");
                    }
                }
                options["deterministicSeed"] = new Dictionary<string, object> {
                    { "enabled", true },
                    { "seed", parsedSeed },
                    { "baseEpochMs", parsedEpoch },
                    { "stepMs", (int)detSeedStepMs.Value },
                    { "freezePerformanceNow", detSeedFreezePerf.Checked }
                };
            }

            if (scriptOverrideRules.Count > 0) {
                options["scriptOverrides"] = scriptOverrideRules.Select(r => CloneOptions(r)).Cast<object>().ToArray();
            } else if (!String.IsNullOrWhiteSpace(scriptOverrideUrl.Text) || !String.IsNullOrWhiteSpace(scriptOverrideSha256.Text) || !String.IsNullOrWhiteSpace(scriptOverrideEval.Text)) {
                options["scriptOverrides"] = new object[] { BuildScriptOverrideRuleFromInputs() };
            }

            if (wasmOverrideRules.Count > 0) {
                options["wasmOverrides"] = wasmOverrideRules.Select(r => CloneOptions(r)).Cast<object>().ToArray();
            } else if (!String.IsNullOrWhiteSpace(wasmOverrideUrl.Text) || !String.IsNullOrWhiteSpace(wasmOverrideSha256.Text)) {
                options["wasmOverrides"] = new object[] { BuildWasmOverrideRuleFromInputs() };
            }

            if (!pointerHumanTrajectory.Checked) options["pointerHumanTrajectory"] = false;
            if (pointerHoldMs.Value > 0) options["pointerHoldMs"] = (int)pointerHoldMs.Value;
            if (pointerDelayMs.Value != 4000) options["pointerClickDelayMs"] = (int)pointerDelayMs.Value;
            if (!String.IsNullOrWhiteSpace(pointerClientXY.Text)) {
                var parts = pointerClientXY.Text.Trim().Split(new[] { ',', ' ', 'x', 'X' }, StringSplitOptions.RemoveEmptyEntries);
                int px, py;
                if (parts.Length != 2 || !Int32.TryParse(parts[0], out px) || !Int32.TryParse(parts[1], out py) || px < 0 || py < 0) {
                    throw new InvalidOperationException("精确点击坐标格式应为 X,Y 非负整数（如 420,310）。");
                }
                options["pointerClickClientX"] = px;
                options["pointerClickClientY"] = py;
            }
        }

        void ApplyStealthTriggerControls(Dictionary<string, object> options) {
            if (options == null) return;
            stealthFastDecode.Checked = !options.ContainsKey("nativeFastDecode") || Convert.ToBoolean(options["nativeFastDecode"]);
            stealthDisableQuic.Checked = !options.ContainsKey("disableQuic") || Convert.ToBoolean(options["disableQuic"]);
            stealthIgnoreCert.Checked = options.ContainsKey("ignoreCertErrors") && Convert.ToBoolean(options["ignoreCertErrors"]);
            stealthNormalizeHeadlessUa.Checked = !options.ContainsKey("normalizeHeadlessUa") || Convert.ToBoolean(options["normalizeHeadlessUa"]);
            stealthSelectiveJit.Checked = options.ContainsKey("selectiveJit") && Convert.ToBoolean(options["selectiveJit"]);
            stealthJitTrace.Checked = options.ContainsKey("jitTrace") && Convert.ToBoolean(options["jitTrace"]);
            stealthJitGuardPage.Checked = !options.ContainsKey("jitTraceGuardPage") || Convert.ToBoolean(options["jitTraceGuardPage"]);
            stealthJitFilter.Text = Value(options, "jitTraceFilter");
            stealthUaBrandProfile.Text = options.ContainsKey("uaBrandProfile") ? Value(options, "uaBrandProfile") : "Google Chrome";
            var gp = Value(options, "geoProfile");
            if (stealthGeoProfile.Items.Count > 0) {
                int gpIdx = String.IsNullOrEmpty(gp) ? 0 : stealthGeoProfile.Items.IndexOf(gp);
                stealthGeoProfile.SelectedIndex = gpIdx >= 0 ? gpIdx : 0;
            }
            stealthTimezone.Text = Value(options, "timezone");
            var lang = Value(options, "language");
            stealthLanguage.Text = String.IsNullOrEmpty(lang) ? "en-US" : lang;
            stealthAcceptLanguage.Text = Value(options, "acceptLanguage");
            var vpObj = ObjectValue(options, "viewport");
            stealthViewport.Text = vpObj == null ? "" : (Value(vpObj, "width") + "x" + Value(vpObj, "height") + (vpObj.ContainsKey("deviceScaleFactor") ? ("@" + Value(vpObj, "deviceScaleFactor")) : ""));
            stealthProfileDir.Text = Value(options, "profileDir");
            if (options.ContainsKey("extensions") && options["extensions"] is System.Collections.IEnumerable) {
                stealthExtensions.Text = String.Join(";", ((System.Collections.IEnumerable)options["extensions"]).Cast<object>().Select(x => Convert.ToString(x)).ToArray());
            } else stealthExtensions.Text = "";
            if (options.ContainsKey("forceQuicOrigins") && options["forceQuicOrigins"] is System.Collections.IEnumerable) {
                stealthForceQuicOrigins.Text = String.Join(",", ((System.Collections.IEnumerable)options["forceQuicOrigins"]).Cast<object>().Select(x => Convert.ToString(x)).ToArray());
            } else stealthForceQuicOrigins.Text = "";
            stealthProxyServer.Text = Value(options, "proxyServer");
            stealthProxyBypass.Text = Value(options, "proxyBypassList");
            stealthUserAgent.Text = Value(options, "userAgent");
            var wp = Value(options, "webrtcPolicy");
            if (stealthWebRtc.Items.Count > 0) {
                int wpIdx = String.IsNullOrEmpty(wp) ? 0 : stealthWebRtc.Items.IndexOf(wp);
                stealthWebRtc.SelectedIndex = wpIdx >= 0 ? wpIdx : 0;
            }
            networkOverrideJson.Text = options.ContainsKey("networkOverrides") && options["networkOverrides"] != null ? Pretty(options["networkOverrides"]) : "";
            actionScriptJson.Text = options.ContainsKey("actions") && options["actions"] != null ? Pretty(options["actions"]) : "";

            var st = ObjectValue(options, "startTrigger");
            startTriggerUrl.Text = st == null ? "" : Value(st, "urlPattern");
            startTriggerHeader.Text = st == null ? "" : Value(st, "headerName");
            startTriggerCookie.Text = st == null ? "" : Value(st, "cookieName");
            startTriggerScript.Text = st == null ? "" : Value(st, "scriptPattern");
            if (st != null && st.ContainsKey("statusCodes") && st["statusCodes"] is System.Collections.IEnumerable) {
                startTriggerStatus.Text = String.Join(",", ((System.Collections.IEnumerable)st["statusCodes"]).Cast<object>().Select(x => Convert.ToString(x)).ToArray());
            } else {
                startTriggerStatus.Text = "";
            }
            startTriggerTimeoutMs.Value = st != null && st.ContainsKey("preRollTimeoutMs")
                ? Math.Max(startTriggerTimeoutMs.Minimum, Math.Min(startTriggerTimeoutMs.Maximum, Convert.ToDecimal(st["preRollTimeoutMs"])))
                : 60000;

            var trig = ObjectValue(options, "stopTrigger") ?? ObjectValue(options, "trigger");
            triggerUrlPattern.Text = trig == null ? "" : Value(trig, "urlPattern");
            triggerHeaderName.Text = trig == null ? "" : Value(trig, "headerName");
            triggerCookieName.Text = trig == null ? "" : Value(trig, "cookieName");
            triggerPostMs.Value = trig != null && trig.ContainsKey("postTriggerMs")
                ? Math.Max(triggerPostMs.Minimum, Math.Min(triggerPostMs.Maximum, Convert.ToDecimal(trig["postTriggerMs"])))
                : 2000;
            if (trig != null && trig.ContainsKey("statusCodes") && trig["statusCodes"] is System.Collections.IEnumerable) {
                triggerStatusCodes.Text = String.Join(",", ((System.Collections.IEnumerable)trig["statusCodes"]).Cast<object>().Select(x => Convert.ToString(x)).ToArray());
            } else {
                triggerStatusCodes.Text = "";
            }

            var det = ObjectValue(options, "deterministicSeed");
            detSeedEnabled.Checked = det != null && (!det.ContainsKey("enabled") || Convert.ToBoolean(det["enabled"]));
            detSeedValue.Text = det != null && det.ContainsKey("seed") ? Convert.ToString(det["seed"]) : "1337";
            detSeedBaseEpochMs.Text = det != null && det.ContainsKey("baseEpochMs") ? Convert.ToString(det["baseEpochMs"]) : "1700000000000";
            detSeedStepMs.Value = det != null && det.ContainsKey("stepMs")
                ? Math.Max(detSeedStepMs.Minimum, Math.Min(detSeedStepMs.Maximum, Convert.ToDecimal(det["stepMs"])))
                : 16;
            detSeedFreezePerf.Checked = det == null || !det.ContainsKey("freezePerformanceNow") || Convert.ToBoolean(det["freezePerformanceNow"]);

            scriptOverrideUrl.Text = "";
            scriptOverrideSha256.Text = "";
            scriptOverrideEval.Text = "";
            scriptOverrideStripDbg.Checked = true;
            scriptOverrideFile.Text = "";
            scriptOverrideInline.Text = "";
            scriptOverrideRules.Clear();
            if (options.ContainsKey("scriptOverrides") && options["scriptOverrides"] is System.Collections.IEnumerable) {
                foreach (var item in (System.Collections.IEnumerable)options["scriptOverrides"]) {
                    var rule = item as Dictionary<string, object>;
                    if (rule == null) continue;
                    scriptOverrideRules.Add(CloneOptions(rule));
                }
                if (scriptOverrideRules.Count > 0) {
                    var first = scriptOverrideRules[0];
                    scriptOverrideUrl.Text = Value(first, "urlPattern");
                    scriptOverrideSha256.Text = Value(first, "sourceSha256");
                    scriptOverrideEval.Text = Value(first, "evalPattern");
                    scriptOverrideStripDbg.Checked = !first.ContainsKey("stripDebugger") || Convert.ToBoolean(first["stripDebugger"]);
                    scriptOverrideFile.Text = Value(first, "replacementFile");
                    scriptOverrideInline.Text = Value(first, "replacementSource");
                }
            }
            RefreshScriptOverrideList();

            wasmOverrideUrl.Text = "";
            wasmOverrideSha256.Text = "";
            wasmOverrideFile.Text = "";
            wasmOverrideRules.Clear();
            if (options.ContainsKey("wasmOverrides") && options["wasmOverrides"] is System.Collections.IEnumerable) {
                foreach (var item in (System.Collections.IEnumerable)options["wasmOverrides"]) {
                    var rule = item as Dictionary<string, object>;
                    if (rule == null) continue;
                    wasmOverrideRules.Add(CloneOptions(rule));
                }
                if (wasmOverrideRules.Count > 0) {
                    var first = wasmOverrideRules[0];
                    wasmOverrideUrl.Text = Value(first, "urlPattern");
                    wasmOverrideSha256.Text = Value(first, "moduleSha256");
                    wasmOverrideFile.Text = Value(first, "replacementFile");
                }
            }
            RefreshWasmOverrideList();

            pointerHumanTrajectory.Checked = !options.ContainsKey("pointerHumanTrajectory") || Convert.ToBoolean(options["pointerHumanTrajectory"]);
            pointerHoldMs.Value = options.ContainsKey("pointerHoldMs")
                ? Math.Max(pointerHoldMs.Minimum, Math.Min(pointerHoldMs.Maximum, Convert.ToDecimal(options["pointerHoldMs"])))
                : 0;
            pointerDelayMs.Value = options.ContainsKey("pointerClickDelayMs")
                ? Math.Max(pointerDelayMs.Minimum, Math.Min(pointerDelayMs.Maximum, Convert.ToDecimal(options["pointerClickDelayMs"])))
                : 4000;
            pointerClientXY.Text = (options.ContainsKey("pointerClickClientX") && options.ContainsKey("pointerClickClientY"))
                ? (Value(options, "pointerClickClientX") + "," + Value(options, "pointerClickClientY"))
                : "";
        }

        void UpdateArsenalBusy(bool isBusy) {
            foreach (Control c in new Control[] {
                arsenalPrimaryCapture, arsenalCompareCapture, arsenalFilterInput, arsenalReplayMode, arsenalVmpSteps,
                stealthFastDecode, stealthDisableQuic, stealthIgnoreCert, stealthNormalizeHeadlessUa, stealthSelectiveJit, stealthJitTrace, stealthJitGuardPage, stealthJitFilter, stealthUaBrandProfile,
                stealthGeoProfile, stealthTimezone, stealthLanguage, stealthAcceptLanguage, stealthViewport, stealthProfileDir, stealthExtensions, stealthForceQuicOrigins,
                stealthProxyServer, stealthProxyBypass, stealthUserAgent, stealthWebRtc, networkOverrideJson, actionScriptJson,
                startTriggerUrl, startTriggerHeader, startTriggerCookie, startTriggerScript, startTriggerStatus, startTriggerTimeoutMs,
                triggerUrlPattern, triggerHeaderName, triggerCookieName, triggerStatusCodes, triggerPostMs,
                detSeedEnabled, detSeedValue, detSeedBaseEpochMs, detSeedStepMs, detSeedFreezePerf,
                scriptOverrideUrl, scriptOverrideSha256, scriptOverrideEval, scriptOverrideStripDbg, scriptOverrideFile, scriptOverrideInline, scriptOverrideList,
                wasmOverrideUrl, wasmOverrideSha256, wasmOverrideFile, wasmOverrideList,
                pointerHumanTrajectory, pointerHoldMs, pointerClientXY, pointerDelayMs
            }) c.Enabled = !isBusy;
            foreach (var name in new[] { "ScriptOverrideAddButton", "ScriptOverrideRemoveButton", "ScriptOverrideClearButton", "WasmOverrideAddButton", "WasmOverrideRemoveButton", "WasmOverrideClearButton" }) {
                foreach (Control c in Controls.Find(name, true)) c.Enabled = !isBusy;
            }
            arsenalCopyButton.Enabled = !isBusy && !String.IsNullOrEmpty(arsenalLastRawText);
            arsenalSaveButton.Enabled = !isBusy && !String.IsNullOrEmpty(arsenalLastRawText);
            arsenalOpenHtmlButton.Enabled = !isBusy && arsenalLastExt == "html" && !String.IsNullOrEmpty(arsenalLastRawText);
            arsenalCancelButton.Enabled = isBusy && studioRequestId != null;
        }
    }
}
