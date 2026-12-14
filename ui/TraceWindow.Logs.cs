using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace V8Trace {
    public sealed partial class TraceWindow {
        internal static int LogRowHeight(DataGridView grid) { return Math.Max(40, grid.Font.Height + 22); }
        readonly TextBox logRoot = new TextBox { Name = "LogRootInput", Dock = DockStyle.Fill };
        readonly Label logSummary = new Label { Name = "LogSummary", Dock = DockStyle.Fill, AutoEllipsis = true };
        readonly Label logStatus = new Label { Name = "LogStatus", Dock = DockStyle.Fill, AutoEllipsis = true, Text = "选择日志目录，按需浏览与清理。" };
        readonly DataGridView logGrid = new DataGridView { Name = "LogTable", Dock = DockStyle.Fill, AllowUserToAddRows = false, AllowUserToDeleteRows = false, EnableHeadersVisualStyles = false,
            RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None, EditMode = DataGridViewEditMode.EditProgrammatically };
        readonly Label logEmpty = new Label { Name = "LogEmptyState", Dock = DockStyle.Fill, Text = "LOG ARCHIVE / 等待日志目录\n\n选择一个采集目录，查看体积、时间与占用状态。", TextAlign = ContentAlignment.MiddleCenter };
        readonly ThemeMotionCheckBox recycleLogs = new ThemeMotionCheckBox { Name = "LogUseRecycleBin", Checked = true, Text = "移至回收站", Width = 190, Height = 34, StateText = "回收站", AccessibleName = "清理时移至回收站" };
        readonly ThemeMotionCheckBox logForceDelete = new ThemeMotionCheckBox { Name = "LogForceDeleteMode", Checked = true, Text = "强制删除（解除保护）", Width = 240, Height = 34, StateText = "已解除保护", AccessibleName = "解除默认保护并允许强制删除文件与目录" };
        readonly Button logUpButton = new Button { Name = "LogUpButton", Text = "返回上级", AutoSize = false };
        readonly Button logClearAll = new Button { Name = "LogClearAllButton", Text = "全部清理", AutoSize = true };
        readonly Button logClearSelected = new Button { Name = "LogClearSelectedButton", Text = "清理选中 (0)", AutoSize = true };
        readonly Button logClearLarge = new Button { Name = "LogClearLargeButton", Text = "清理 >1 GB", AutoSize = true };
        readonly Button logCancel = new Button { Name = "LogCancelButton", Text = "取消", AutoSize = true, Visible = false };
        readonly List<Control> logPathControls = new List<Control>();
        readonly ThemeMotionCheckBox logSelectAll = new ThemeMotionCheckBox { Name = "LogSelectAll", Text = "全选可清理项", Width = 250, Height = 34, StateText = "未全选", AccessibleName = "全选可清理项" };
        readonly TableLayoutPanel logWarningBar = new TableLayoutPanel { Name = "LogWarningBar", Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Visible = false, Margin = new Padding(0, 2, 0, 4) };
        readonly Label logWarningText = new Label { Name = "LogWarningBanner", Dock = DockStyle.Fill, AutoSize = false, TextAlign = ContentAlignment.MiddleLeft, Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold), Padding = new Padding(10, 0, 6, 0) };
        readonly Button logWarningFix = new Button { Name = "LogWarningFixButton", Text = "进入 logs 子目录", AutoSize = false, Dock = DockStyle.Fill, Margin = new Padding(4, 5, 0, 5), Visible = false };
        readonly ToolTip logToolTip = new ToolTip { AutoPopDelay = 12000, InitialDelay = 300, ReshowDelay = 120 };
        LogStorage logStorage;
        LogStorageSnapshot logSnapshot;
        CancellationTokenSource logScanCancellation, logDeleteCancellation;
        bool logsScanning, logsDeleting, logRowsChanging, logSelectAllAfterScan, logSuppressAutoHopOnce;
        int logScanGeneration;
        readonly TextBox logSearchInput = new TextBox { Name = "LogSearchInput", Width = 200, MaxLength = 256, AccessibleName = "按名称过滤日志条目" };
        readonly Button logLoadCaptureButton = new Button { Name = "LogLoadCaptureButton", Text = "载入选中包", AutoSize = true };
        int logSortColumn = -1;
        bool logSortAscending = false;
        int logHoverRow = -1;
        string logLastCleanup;
        string logRootHint;
        int logAutoHops;
        string logJumpTarget, logSuggestedChild;
        int logCleanableCount, logCheckedCount;
        readonly Stack<string> logBackHistory = new Stack<string>();
        readonly System.Windows.Forms.Timer logRootDebounce = new System.Windows.Forms.Timer { Interval = 450 };
        readonly System.Windows.Forms.Timer logEnsureTimer = new System.Windows.Forms.Timer { Interval = 900 };
        int logEnsureTicks;

        static string LogBytes(long bytes) {
            if (bytes >= 1073741824) return (bytes / 1073741824.0).ToString("N2") + " GB";
            if (bytes >= 1048576) return (bytes / 1048576.0).ToString("N1") + " MB";
            if (bytes >= 1024) return (bytes / 1024.0).ToString("N1") + " KB";
            return bytes.ToString("N0") + " B";
        }
        Button LogButton(string name, string text, Action action) {
            var button = new Button { Name = name, Text = text, AutoSize = true, Height = 32, Margin = new Padding(5, 0, 0, 0), Padding = new Padding(8, 4, 8, 4) };
            button.Click += delegate { try { action(); } catch (Exception error) { logStatus.Text = error.Message; } }; return button;
        }
        static string NearestLogRoot(string start) {
            try {
                var current = LogStorage.Canonical(start);
                if (Directory.Exists(current) && String.Equals(Path.GetFileName(current), "logs", StringComparison.OrdinalIgnoreCase)) return current + Path.DirectorySeparatorChar;
                for (var depth = 0; depth < 6; depth++) {
                    var candidate = Path.Combine(current, "logs");
                    if (Directory.Exists(candidate)) return candidate + Path.DirectorySeparatorChar;
                    var parent = Path.GetDirectoryName(current);
                    if (String.IsNullOrEmpty(parent) || String.Equals(parent, current, StringComparison.OrdinalIgnoreCase)) break;
                    current = parent;
                }
            } catch (Exception) { }
            return null;
        }
        Control BuildLogManagement() {
            var audit = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Alcohol", "V8Trace", "log-management.jsonl");
            logStorage = new LogStorage(ApplicationRoot, audit);
            var defaultLogRoot = Path.Combine(ApplicationRoot, "logs") + Path.DirectorySeparatorChar;
            try { Directory.CreateDirectory(defaultLogRoot); } catch (Exception) { }
            // 默认日志根按相对路径显示：.\logs\；ResolveLocalPath 解析到 ApplicationRoot\logs。
            logRoot.Text = @".\logs\";
            logRootHint = "默认日志根：.\\logs\\ （实际：" + defaultLogRoot + "）";
            var panel = new TableLayoutPanel { Name = "LogManagementPanel", Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 8, Padding = new Padding(18, 12, 14, 8) };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            foreach (var height in new[] { 42, 30, 43, 36, 0 }) panel.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
            panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 92)); panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 43));
            panel.Controls.Add(new Label { Text = "日志管理  /  LOG ARCHIVE", Font = new Font("Microsoft YaHei UI", 18F, FontStyle.Bold), Dock = DockStyle.Fill }, 0, 0);
            logSummary.Text = "0 项 · 0 B · 本地原始采集档案"; panel.Controls.Add(logSummary, 0, 1);
            var path = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 5, RowCount = 1, Margin = new Padding(0) };
            path.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            path.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); foreach (var width in new[] { 92, 68, 98, 68 }) path.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, width));
            logRoot.Margin = new Padding(0, 2, 5, 7); path.Controls.Add(logRoot, 0, 0);
            logUpButton.Height = 32; logUpButton.Padding = new Padding(0); logUpButton.Margin = new Padding(5, 0, 0, 6); logUpButton.Dock = DockStyle.Fill;
            logUpButton.Click += delegate { try { NavigateUpLogRoot(); } catch (Exception error) { logStatus.Text = error.Message; } };
            var browse = LogButton("LogBrowseButton", "浏览…", BrowseLogRoot);
            var openRoot = LogButton("LogOpenDirectoryButton", "打开目录", OpenLogRoot);
            var refreshLogs = LogButton("LogRefreshButton", "刷新", RefreshLogs);
            foreach (var control in new[] { browse, openRoot, refreshLogs }) { control.AutoSize = false; control.Padding = new Padding(0); control.Margin = new Padding(5, 0, 0, 6); control.Dock = DockStyle.Fill; logPathControls.Add(control); }
            path.Controls.Add(logUpButton, 1, 0); path.Controls.Add(browse, 2, 0); path.Controls.Add(openRoot, 3, 0); path.Controls.Add(refreshLogs, 4, 0); panel.Controls.Add(path, 0, 2);
            var select = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0) };
            logSelectAll.Margin = new Padding(0, 1, 0, 0); select.Controls.Add(logSelectAll);
            select.Controls.Add(new Label { AutoSize = true, Text = "过滤:", Padding = new Padding(10, 9, 4, 0) });
            logSearchInput.Margin = new Padding(0, 5, 6, 0);
            logSearchInput.TextChanged += delegate { if (logSnapshot != null && !logsScanning && !logsDeleting) RenderLogRows(); };
            select.Controls.Add(logSearchInput);
            logLoadCaptureButton.Height = 28; logLoadCaptureButton.Margin = new Padding(0, 3, 6, 0);
            logLoadCaptureButton.Click += delegate {
                try {
                    if (logGrid.CurrentRow == null) throw new InvalidOperationException("请先在列表中选中一个包含 summary.json 的采集目录。");
                    var item = logGrid.CurrentRow.Tag as LogStorageItem;
                    if (item == null || !item.Directory || !File.Exists(Path.Combine(item.Path, "summary.json"))) {
                        throw new InvalidOperationException("所选条目不是包含 summary.json 的已完成采集目录。");
                    }
                    BeginEvidenceCommand("inspect", "正在载入采集摘要…", new Dictionary<string, object> { { "capture", item.Path } });
                    arsenalPrimaryCapture.Text = DisplayLocalPath(item.Path);
                    workspaces.SelectedIndex = 0;
                } catch (Exception err) { logStatus.Text = err.Message; }
            };
            select.Controls.Add(logLoadCaptureButton);
            select.Controls.Add(new Label { AutoSize = true, Text = "双击目录进入，点「返回上级」或按 Backspace 退回；点表头可排序", Padding = new Padding(6, 9, 0, 0) }); panel.Controls.Add(select, 0, 3);
            logWarningBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); logWarningBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 178));
            logWarningBar.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            logWarningBar.Controls.Add(logWarningText, 0, 0); logWarningBar.Controls.Add(logWarningFix, 1, 0);
            panel.Controls.Add(logWarningBar, 0, 4);
            var list = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0), Margin = new Padding(0) };
            // ReadOnly=true: the grid must never toggle the cell itself. ToggleLogRow is the single writer,
            // otherwise DataGridView's own check and our CellMouseClick handler cancel each other out.
            var selectedColumn = new DataGridViewCheckBoxColumn { Name = "Selected", HeaderText = "勾选状态（点方框切换）", Width = 208, MinimumWidth = 208, SortMode = DataGridViewColumnSortMode.NotSortable, FlatStyle = FlatStyle.Standard, ReadOnly = true };
            selectedColumn.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleCenter;
            selectedColumn.DefaultCellStyle.BackColor = CyberPalette.Input; selectedColumn.DefaultCellStyle.ForeColor = CyberPalette.Cyan;
            selectedColumn.DefaultCellStyle.SelectionBackColor = CyberPalette.Selection; selectedColumn.DefaultCellStyle.SelectionForeColor = CyberPalette.Cyan;
            logGrid.Columns.Add(selectedColumn);
            logGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "LogName", HeaderText = "名称", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, MinimumWidth = 130, FillWeight = 50, ReadOnly = true });
            logGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "LogType", HeaderText = "类型", Width = 68, ReadOnly = true });
            logGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "LogSize", HeaderText = "大小", Width = 100, ReadOnly = true });
            logGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "LogModified", HeaderText = "修改时间", Width = 146, ReadOnly = true });
            logGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "LogState", HeaderText = "状态", AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, MinimumWidth = 120, FillWeight = 35, ReadOnly = true });
            logGrid.Columns["LogSize"].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
            logGrid.RowTemplate.Height = LogRowHeight(logGrid);
            logGrid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            logGrid.ColumnHeadersHeight = Math.Max(34, logGrid.Font.Height + 18);
            logGrid.ShowCellToolTips = true;
            logGrid.CellToolTipTextNeeded += delegate(object sender, DataGridViewCellToolTipTextNeededEventArgs args) {
                if (args.RowIndex < 0 || args.RowIndex >= logGrid.Rows.Count) return;
                var tipItem = logGrid.Rows[args.RowIndex].Tag as LogStorageItem;
                if (tipItem != null) args.ToolTipText = tipItem.Path + "\n" + tipItem.State;
            };
            list.Controls.Add(logGrid); list.Controls.Add(logEmpty); panel.Controls.Add(list, 0, 5);
            var operations = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = true, Padding = new Padding(0, 12, 0, 0), Margin = new Padding(0) };
            recycleLogs.Margin = new Padding(0, 4, 10, 0); operations.Controls.Add(recycleLogs);
            logForceDelete.Margin = new Padding(0, 4, 12, 0); operations.Controls.Add(logForceDelete);
            foreach (var button in new[] { logClearLarge, logClearSelected, logClearAll, logCancel }) { button.Height = 34; button.Padding = new Padding(10, 6, 10, 6); button.Margin = new Padding(5, 0, 0, 5); operations.Controls.Add(button); }
            panel.Controls.Add(operations, 0, 6); panel.Controls.Add(logStatus, 0, 7);
            logRoot.TextChanged += delegate {
                if (logRowsChanging || logsDeleting) return;
                logRootDebounce.Stop();
                CancelLogScan(); logAutoHops = 0; logJumpTarget = null; logSnapshot = null; logLastCleanup = null; logRootHint = null; logHoverRow = -1;
                logRowsChanging = true; logGrid.Rows.Clear(); logSelectAll.Checked = false; logRowsChanging = false;
                logSummary.Text = "目录已更改 · 正在读取…"; logGrid.Visible = false; logEmpty.Visible = true;
                bool exists = false; try { exists = Directory.Exists(ResolveLocalPath(logRoot.Text)); } catch (Exception) { }
                logEmpty.Text = exists ? "目录已更改\n\n正在自动读取新目录…" : "目录已更改\n\n目录不存在，请重新输入或点「浏览…」选择。";
                UpdateLogActions();
                logStatus.Text = exists ? "目录已更改，正在自动读取…（也可按回车或点刷新）" : "目录不存在，等待有效路径。";
                logToolTip.SetToolTip(logStatus, logStatus.Text);
                if (exists) logRootDebounce.Start();
            };
            logRootDebounce.Tick += delegate { logRootDebounce.Stop(); if (!logsDeleting && !logsScanning && logSnapshot == null) RefreshLogs(); };
            logEnsureTimer.Tick += delegate { logEnsureTimer.Stop(); TryEnsureLogList(); };
            panel.Disposed += delegate { logRootDebounce.Stop(); logRootDebounce.Dispose(); logEnsureTimer.Stop(); logEnsureTimer.Dispose(); };
            logRoot.KeyDown += delegate(object sender, KeyEventArgs args) { if (args.KeyCode == Keys.Enter) { args.SuppressKeyPress = true; RefreshLogs(); } };
            logSelectAll.CheckedChanged += delegate { var wanted = logSelectAll.Checked; logSelectAll.StateText = wanted ? "已全选" : "未全选"; logSelectAll.AccessibleDescription = logSelectAll.Checked ? "已勾选全部可清理条目；再次点击可清空勾选。" : "未勾选全部可清理条目；点击后勾选全部可清理条目。"; if (logRowsChanging) return; if (logsDeleting) { logStatus.Text = "正在清理，完成后再试全选。"; logStatus.ForeColor = CyberPalette.Danger; logToolTip.SetToolTip(logStatus, logStatus.Text); logRowsChanging = true; try { logSelectAll.Checked = false; } finally { logRowsChanging = false; } return; } if (logSnapshot == null || logsScanning) { logSelectAllAfterScan = wanted; logStatus.Text = wanted ? "正在统计日志目录；完成后自动勾选全部可清理项。" : "已取消自动全选；统计完成后保持未勾选。"; logStatus.ForeColor = CyberPalette.Cyan; logToolTip.SetToolTip(logStatus, logStatus.Text); UpdateLogActions(); logSelectAll.StateText = wanted ? "待应用 · 统计中…" : "已取消自动全选"; if (logSnapshot == null && !logsScanning) RefreshLogs(); return; } if (!AnyCleanable(logSnapshot)) { logRowsChanging = true; try { logSelectAll.Checked = false; } finally { logRowsChanging = false; } if (!String.IsNullOrEmpty(logJumpTarget) && NavigateToLogTarget(logJumpTarget, "已进入可清理子目录，统计完成后自动全选。", true)) return; ShowLogBlockedHint(); return; } logRowsChanging = true; logGrid.SuspendLayout(); try { foreach (DataGridViewRow row in logGrid.Rows) { var rowItem = row.Tag as LogStorageItem; if (rowItem != null && rowItem.CanClean) row.Cells[0].Value = wanted; } logCheckedCount = wanted ? logCleanableCount : 0; foreach (DataGridViewRow row in logGrid.Rows) ApplyLogRowHighlight(row); } finally { logGrid.ResumeLayout(false); logRowsChanging = false; } UpdateLogActions(); ShowLogSelectionState(); logGrid.Invalidate(); };
            logGrid.CurrentCellDirtyStateChanged += delegate { if (logGrid.IsCurrentCellDirty) logGrid.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            logGrid.CellValueChanged += delegate(object sender, DataGridViewCellEventArgs args) { if (!logRowsChanging && args.RowIndex >= 0 && args.ColumnIndex == 0) { RecountCheckedLogs(); ApplyLogRowHighlight(logGrid.Rows[args.RowIndex]); UpdateLogActions(); } };
            logGrid.CellMouseClick += delegate(object sender, DataGridViewCellMouseEventArgs args) {
                if (args.RowIndex < 0 || args.Button != MouseButtons.Left || logsDeleting) return;
                if (args.ColumnIndex == 0) { ToggleLogRow(logGrid.Rows[args.RowIndex]); return; }
                var clicked = logGrid.Rows[args.RowIndex].Tag as LogStorageItem;
                if (clicked == null || !clicked.Directory || clicked.CanClean || logsScanning) return;
                if (LogStorage.InVcsMetadata(clicked.Path)) { logStatus.Text = "版本库元数据目录仅供浏览，清理与进入均已锁定。"; return; }
                try {
                    if ((File.GetAttributes(clicked.Path) & FileAttributes.ReparsePoint) != 0) return;
                    EnterLogDirectory(clicked.Path);
                } catch (Exception error) { logStatus.Text = "目录已变化：" + error.Message; }
            };

            logGrid.CellPainting += PaintLogSelectionCell;
            logGrid.CellMouseEnter += delegate(object sender, DataGridViewCellEventArgs args) {
                if (args.RowIndex < 0 || args.RowIndex == logHoverRow) return;
                var previous = logHoverRow; logHoverRow = args.RowIndex;
                if (previous >= 0 && previous < logGrid.Rows.Count) logGrid.InvalidateRow(previous);
                var hovered = args.RowIndex < logGrid.Rows.Count ? logGrid.Rows[args.RowIndex].Tag as LogStorageItem : null;
                logGrid.InvalidateRow(args.RowIndex); logGrid.Cursor = hovered != null && (hovered.CanClean || hovered.Directory) ? Cursors.Hand : Cursors.Default;
            };
            logGrid.CellMouseLeave += delegate(object sender, DataGridViewCellEventArgs args) {
                if (args.RowIndex < 0 || args.RowIndex != logHoverRow) return;
                var hit = logGrid.HitTest(logGrid.PointToClient(Cursor.Position).X, logGrid.PointToClient(Cursor.Position).Y);
                if (hit.RowIndex == args.RowIndex) return;
                logHoverRow = -1; logGrid.InvalidateRow(args.RowIndex);
            };
            logGrid.MouseLeave += delegate { if (logHoverRow >= 0) { var previous = logHoverRow; logHoverRow = -1; if (previous < logGrid.Rows.Count) logGrid.InvalidateRow(previous); } logGrid.Cursor = Cursors.Default; };
            logGrid.CellDoubleClick += delegate(object sender, DataGridViewCellEventArgs args) { if (args.RowIndex < 0 || args.ColumnIndex == 0 || logsDeleting) return; try { var item = (LogStorageItem)logGrid.Rows[args.RowIndex].Tag; if (!logForceDelete.Checked && LogStorage.InVcsMetadata(item.Path)) { logStatus.Text = "版本库元数据目录仅供浏览，清理与进入均已锁定。"; return; } if (item.Directory && (File.GetAttributes(item.Path) & FileAttributes.ReparsePoint) == 0) { EnterLogDirectory(item.Path); } } catch (Exception error) { logStatus.Text = "目录已变化：" + error.Message; } };
            logGrid.KeyDown += delegate(object sender, KeyEventArgs args) {
                if (args.KeyCode == Keys.F5) { args.Handled = true; RefreshLogs(); return; }
                if (args.KeyCode == Keys.Back || (args.Alt && args.KeyCode == Keys.Up)) { args.Handled = true; args.SuppressKeyPress = true; NavigateUpLogRoot(); return; }
                if (args.KeyCode == Keys.Space && logGrid.CurrentRow != null) { args.Handled = true; args.SuppressKeyPress = true; ToggleLogRow(logGrid.CurrentRow); }
            };
            logClearAll.Click += delegate { CleanupLogs("all"); }; logClearSelected.Click += delegate { CleanupLogs("selected"); }; logClearLarge.Click += delegate { CleanupLogs("large"); };
            logForceDelete.CheckedChanged += delegate {
                logForceDelete.StateText = logForceDelete.Checked ? "已解除保护" : "标准保护";
                logForceDelete.AccessibleDescription = logForceDelete.Checked ? "已解除默认保护，除系统目录和正在写入的采集外，任意文件与目录均支持强制删除。" : "已开启标准保护，工程与程序文件默认保留。";
                logStatus.Text = logForceDelete.Checked ? "强制删除模式已开启：已解除默认保护，可直接勾选并强制删除文件/目录。" : "已切回标准保护模式：程序、工程与当前载入目录保持受保护状态。";
                if (!logsDeleting) RefreshLogs();
            };
            logWarningFix.Click += delegate { try { var target = !String.IsNullOrEmpty(logJumpTarget) ? logJumpTarget : logWarningFix.Tag as string; if (!String.IsNullOrEmpty(target) && Directory.Exists(target)) { NavigateToLogTarget(target, "已进入子目录：" + target, true); return; } BrowseLogRoot(); } catch (Exception error) { logStatus.Text = error.Message; } };
            logGrid.ColumnHeaderMouseClick += delegate(object sender, DataGridViewCellMouseEventArgs args) {
                if (logsDeleting) return;
                if (args.ColumnIndex != 0) {
                    if (logSnapshot != null && !logsScanning) {
                        if (logSortColumn == args.ColumnIndex) logSortAscending = !logSortAscending;
                        else { logSortColumn = args.ColumnIndex; logSortAscending = args.ColumnIndex == 1 || args.ColumnIndex == 2; }
                        RenderLogRows();
                    }
                    return;
                }
                if (logsScanning || logSnapshot == null) { logSelectAllAfterScan = true; var wasChanging = logRowsChanging; logRowsChanging = true; try { logSelectAll.Checked = true; } finally { logRowsChanging = wasChanging; } logStatus.Text = "正在统计日志目录；完成后自动勾选全部可清理项。"; logStatus.ForeColor = CyberPalette.Cyan; logToolTip.SetToolTip(logStatus, logStatus.Text); UpdateLogActions(); logSelectAll.StateText = "待应用 · 统计中…"; if (logSnapshot == null) RefreshLogs(); return; }
                if (!AnyCleanable(logSnapshot)) { if (!String.IsNullOrEmpty(logJumpTarget) && NavigateToLogTarget(logJumpTarget, "已进入可清理子目录，统计完成后自动全选。", true)) return; ShowLogBlockedHint(); return; }
                logSelectAll.Checked = !logSelectAll.Checked; logGrid.InvalidateColumn(0);
            };
            logCancel.Click += delegate { logEnsureTimer.Stop(); logEnsureTicks = 20; if (logDeleteCancellation != null) logDeleteCancellation.Cancel(); CancelLogScan(); logStatus.Text = "已请求取消，当前项处理结束后保留其余条目。"; };
            recycleLogs.CheckedChanged += delegate { recycleLogs.StateText = recycleLogs.Checked ? "回收站" : "永久删除"; recycleLogs.AccessibleDescription = recycleLogs.Checked ? "清理时移至回收站，可从系统回收站恢复。" : "清理时永久删除，不经过回收站。"; logStatus.Text = recycleLogs.Checked ? "默认移至回收站；每次清理前都会列明目录与条目。" : "永久删除不经过回收站；清理时需额外输入 DELETE。"; };
            UpdateLogActions(); return panel;
        }
        void PaintLogSelectionCell(object sender, DataGridViewCellPaintingEventArgs args) {
            if (args.ColumnIndex != 0) return;
            if (args.RowIndex < 0) { PaintLogSelectAllHeader(args); args.Handled = true; return; }
            var row = logGrid.Rows[args.RowIndex]; var item = row.Tag as LogStorageItem;
            if (item == null) { args.PaintBackground(args.CellBounds, true); args.Handled = true; return; }
            var selected = Convert.ToBoolean(row.Cells[0].Value ?? false);
            args.PaintBackground(args.CellBounds, true);
            var graphics = args.Graphics; var oldMode = graphics.SmoothingMode; graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            var armed = selected && item.CanClean;
            var lockedChecked = selected && !item.CanClean;
            var hover = args.RowIndex == logHoverRow && item.CanClean;

            if (armed) {
                using (var wash = new SolidBrush(Color.FromArgb(CyberPalette.Theme.Dark ? 42 : 28, CyberPalette.Cyan))) graphics.FillRectangle(wash, args.CellBounds);
                using (var bar = new SolidBrush(CyberPalette.Cyan)) CyberPalette.FillRounded(graphics, bar, new RectangleF(args.CellBounds.Left + 2F, args.CellBounds.Top + 5F, 3.2F, Math.Max(8F, args.CellBounds.Height - 10F)), 1.6F);
            } else if (lockedChecked) {
                using (var wash = new SolidBrush(Color.FromArgb(36, CyberPalette.Muted))) graphics.FillRectangle(wash, args.CellBounds);
            } else if (hover) {
                using (var wash = new SolidBrush(Color.FromArgb(CyberPalette.Theme.Dark ? 22 : 16, CyberPalette.Primary))) graphics.FillRectangle(wash, args.CellBounds);
            }

            // Sleek 18x18 rounded checkbox (x = Left+12..Left+30 covers Left+22 click target cleanly)
            float size = 18F;
            float radius = CyberPalette.ThemeRadius(4.5F);
            var box = new RectangleF(args.CellBounds.Left + 12F, args.CellBounds.Top + (args.CellBounds.Height - size) * 0.5F, size, size);

            if (armed || hover) {
                var haloCol = armed ? Color.FromArgb(52, CyberPalette.Cyan) : Color.FromArgb(38, CyberPalette.Primary);
                using (var halo = new SolidBrush(haloCol)) CyberPalette.FillRounded(graphics, halo, new RectangleF(box.Left - 2.5F, box.Top - 2.5F, size + 5F, size + 5F), radius + 2F);
            }

            var idleFill = hover ? CyberPalette.Blend(CyberPalette.Input, CyberPalette.Primary, 0.12) : CyberPalette.Input;
            var fillColor = armed ? CyberPalette.Cyan : (lockedChecked ? CyberPalette.Blend(CyberPalette.Input, CyberPalette.Muted, 0.45) : (!item.CanClean ? CyberPalette.Blend(CyberPalette.Surface, CyberPalette.Input, 0.50) : idleFill));
            using (var fill = new SolidBrush(fillColor)) CyberPalette.FillRounded(graphics, fill, box, radius);

            var borderColor = !item.CanClean
                ? (lockedChecked ? CyberPalette.Blend(CyberPalette.Muted, CyberPalette.Cyan, 0.35) : Color.FromArgb(120, CyberPalette.Muted))
                : (armed ? CyberPalette.Cyan : (hover ? CyberPalette.Blend(CyberPalette.Border, CyberPalette.Primary, 0.65) : CyberPalette.Blend(CyberPalette.Border, CyberPalette.Text, 0.25)));
            using (var border = new Pen(borderColor, armed ? 1.5F : 1.4F)) CyberPalette.DrawRounded(graphics, border, box, radius);

            if (armed) {
                var tickInk = CyberPalette.ButtonText(CyberPalette.Cyan);
                using (var check = new Pen(tickInk, 2.0F) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round, LineJoin = System.Drawing.Drawing2D.LineJoin.Round }) {
                    graphics.DrawLines(check, new[] {
                        new PointF(box.Left + size * 0.23F, box.Top + size * 0.53F),
                        new PointF(box.Left + size * 0.43F, box.Top + size * 0.72F),
                        new PointF(box.Left + size * 0.78F, box.Top + size * 0.29F)
                    });
                }
            } else if (lockedChecked) {
                using (var check = new Pen(CyberPalette.Muted, 1.7F) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round, LineJoin = System.Drawing.Drawing2D.LineJoin.Round }) {
                    graphics.DrawLines(check, new[] {
                        new PointF(box.Left + size * 0.24F, box.Top + size * 0.54F),
                        new PointF(box.Left + size * 0.43F, box.Top + size * 0.72F),
                        new PointF(box.Left + size * 0.75F, box.Top + size * 0.30F)
                    });
                }
                var badge = new RectangleF(box.Right - 6F, box.Top - 4F, 9F, 9F);
                using (var body = new SolidBrush(CyberPalette.Muted)) CyberPalette.FillRounded(graphics, body, new RectangleF(badge.Left, badge.Top + 3.5F, badge.Width, badge.Height - 3.5F), 1.5F);
                using (var shackle = new Pen(CyberPalette.Muted, 1.3F)) graphics.DrawArc(shackle, badge.Left + 1.8F, badge.Top, badge.Width - 3.6F, 6.5F, 180, 180);
            } else if (!item.CanClean) {
                using (var dash = new Pen(CyberPalette.Muted, 1.1F) { DashStyle = System.Drawing.Drawing2D.DashStyle.Dash }) {
                    CyberPalette.DrawRounded(graphics, dash, new RectangleF(box.Left + 3F, box.Top + 3F, size - 6F, size - 6F), 2.5F);
                }
            }

            // Sleek rounded status pill badge beside checkbox
            var labelText = !item.CanClean ? (selected ? "已锁定" : "受保护") : (armed ? "已勾选" : (hover ? "点此勾选" : "未勾选"));
            var baseFont = row.InheritedStyle.Font ?? logGrid.Font;
            var labelFont = armed ? new Font(baseFont, FontStyle.Bold) : baseFont;
            try {
                float pillH = Math.Min(args.CellBounds.Height - 10F, Math.Max(22F, baseFont.Height + 6F));
                float pillTop = args.CellBounds.Top + (args.CellBounds.Height - pillH) * 0.5F;
                float pillLeft = box.Right + 10F;
                float pillW = Math.Min(98F, Math.Max(0F, args.CellBounds.Right - pillLeft - 8F));
                if (pillW > 24F) {
                    var pillRect = new RectangleF(pillLeft, pillTop, pillW, pillH);
                    var pillFill = !item.CanClean
                        ? Color.FromArgb(CyberPalette.Theme.Dark ? 24 : 18, CyberPalette.Muted)
                        : armed
                            ? Color.FromArgb(CyberPalette.Theme.Dark ? 56 : 42, CyberPalette.Cyan)
                            : (hover ? Color.FromArgb(CyberPalette.Theme.Dark ? 36 : 24, CyberPalette.Primary) : Color.FromArgb(CyberPalette.Theme.Dark ? 24 : 16, CyberPalette.Muted));
                    var pillBorder = !item.CanClean
                        ? Color.FromArgb(75, CyberPalette.Muted)
                        : armed
                            ? Color.FromArgb(CyberPalette.Theme.Dark ? 140 : 120, CyberPalette.Cyan)
                            : (hover ? Color.FromArgb(110, CyberPalette.Primary) : Color.FromArgb(75, CyberPalette.Border));
                    using (var chip = new SolidBrush(pillFill)) CyberPalette.FillRounded(graphics, chip, pillRect, pillH * 0.45F);
                    using (var pen = new Pen(pillBorder, 1F)) CyberPalette.DrawRounded(graphics, pen, pillRect, pillH * 0.45F);
                    var labelColor = !item.CanClean ? CyberPalette.Muted : (armed ? CyberPalette.Cyan : (hover ? CyberPalette.Text : CyberPalette.Muted));
                    TextRenderer.DrawText(graphics, labelText, labelFont, Rectangle.Round(pillRect), labelColor, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                }
            } finally {
                if (!ReferenceEquals(labelFont, baseFont)) labelFont.Dispose();
            }
            graphics.SmoothingMode = oldMode; args.Handled = true;
        }
        void PaintLogSelectAllHeader(DataGridViewCellPaintingEventArgs args) {
            args.PaintBackground(args.CellBounds, true);
            var graphics = args.Graphics; var oldMode = graphics.SmoothingMode; graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            var cleanable = logCleanableCount;
            var checkedCount = logCheckedCount;
            var all = cleanable > 0 && checkedCount >= cleanable; var partial = checkedCount > 0 && !all;
            float size = 16F;
            float radius = CyberPalette.ThemeRadius(4F);
            var box = new RectangleF(args.CellBounds.Left + 12F, args.CellBounds.Top + Math.Max(2F, (args.CellBounds.Height - size) * 0.5F), size, size);
            var fillCol = all ? CyberPalette.Cyan : (partial ? CyberPalette.Blend(CyberPalette.Input, CyberPalette.Cyan, 0.32) : CyberPalette.Input);
            using (var fill = new SolidBrush(fillCol)) CyberPalette.FillRounded(graphics, fill, box, radius);
            var borderCol = all ? CyberPalette.Cyan : (partial ? CyberPalette.Cyan : CyberPalette.Blend(CyberPalette.Border, CyberPalette.Text, 0.25));
            using (var border = new Pen(borderCol, 1.4F)) CyberPalette.DrawRounded(graphics, border, box, radius);
            if (all) {
                using (var ink = new Pen(CyberPalette.ButtonText(CyberPalette.Cyan), 1.9F) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round, LineJoin = System.Drawing.Drawing2D.LineJoin.Round }) {
                    graphics.DrawLines(ink, new[] {
                        new PointF(box.Left + size * 0.23F, box.Top + size * 0.53F),
                        new PointF(box.Left + size * 0.43F, box.Top + size * 0.72F),
                        new PointF(box.Left + size * 0.78F, box.Top + size * 0.29F)
                    });
                }
            } else if (partial) {
                using (var ink = new Pen(CyberPalette.Cyan, 1.9F) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round }) {
                    graphics.DrawLine(ink, box.Left + size * 0.24F, box.Top + size * 0.5F, box.Right - size * 0.24F, box.Top + size * 0.5F);
                }
            }
            var navigable = cleanable == 0 && !String.IsNullOrEmpty(logJumpTarget);
            var label = navigable ? "进入子目录" : (cleanable == 0 ? "无可清理" : (all ? ("已全选 " + checkedCount + "/" + cleanable) : (partial ? ("部分 " + checkedCount + "/" + cleanable) : ("未选 0/" + cleanable))));
            var font = logGrid.ColumnHeadersDefaultCellStyle.Font ?? logGrid.Font;
            TextRenderer.DrawText(graphics, label, font, new Rectangle((int)box.Right + 10, args.CellBounds.Top, Math.Max(0, args.CellBounds.Right - (int)box.Right - 12), args.CellBounds.Height), navigable ? CyberPalette.Amber : (cleanable == 0 ? CyberPalette.Danger : (all || partial ? CyberPalette.Cyan : CyberPalette.Text)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            graphics.SmoothingMode = oldMode; args.Handled = true;
        }
        void ApplyLogRowHighlight(DataGridViewRow row) {
            var item = row == null ? null : row.Tag as LogStorageItem;
            if (item == null) return;
            var armed = item.CanClean && Convert.ToBoolean(row.Cells[0].Value ?? false);
            row.DefaultCellStyle.BackColor = armed ? CyberPalette.Blend(CyberPalette.Surface, CyberPalette.Cyan, 0.24) : Color.Empty;
            row.DefaultCellStyle.SelectionBackColor = armed ? CyberPalette.Blend(CyberPalette.Surface, CyberPalette.Cyan, 0.40) : CyberPalette.Selection;
            row.Cells[0].Style.BackColor = armed ? CyberPalette.Blend(CyberPalette.Input, CyberPalette.Cyan, 0.16) : Color.Empty;
            if (!logRowsChanging) logGrid.InvalidateRow(row.Index);
        }
        void ToggleLogRow(DataGridViewRow row) {
            var item = row == null ? null : row.Tag as LogStorageItem;
            if (item == null || logsDeleting) return;
            if (!item.CanClean) {
                var protectedText = item.Name + "：" + (String.IsNullOrEmpty(item.State) ? "该项受保护，保留。" : item.State);
                logStatus.Text = protectedText; logStatus.ForeColor = CyberPalette.Danger; logToolTip.SetToolTip(logStatus, protectedText);
                Task.Delay(400).ContinueWith(delegate { OnLogUi(delegate { if (logStatus.Text == protectedText) logStatus.ForeColor = CyberPalette.Muted; }); });
                return;
            }
            var cell = row.Cells[0]; var nowSelected = !Convert.ToBoolean(cell.Value ?? false); cell.Value = nowSelected;
            RecountCheckedLogs();
            ApplyLogRowHighlight(row); logGrid.InvalidateColumn(0); UpdateLogActions(); ShowLogSelectionState();
            logStatus.Text = (nowSelected ? "✔ 已勾选 " : "＋ 已取消 ") + item.Name + " · 方框内青色对勾=已勾选，加号=未勾选"; logToolTip.SetToolTip(logStatus, logStatus.Text);
            logStatus.ForeColor = nowSelected ? CyberPalette.Cyan : CyberPalette.Muted;
        }
        bool NavigateToLogTarget(string target, string hint, bool selectAfter) {
            if (String.IsNullOrEmpty(target) || !Directory.Exists(target)) return false;
            try { target = LogStorage.Canonical(target); } catch (Exception) { return false; }
            if (!Directory.Exists(target)) return false;
            var current = ""; try { current = LogStorage.Canonical(ResolveLocalPath(logRoot.Text)); } catch (Exception) { }
            if (String.Equals(current, target, StringComparison.OrdinalIgnoreCase) && !selectAfter) return false;
            logSelectAllAfterScan = selectAfter; logAutoHops = 0; logJumpTarget = null;
            logRootHint = String.IsNullOrEmpty(hint) ? ("已进入子目录：" + target) : hint;
            logRowsChanging = true;
            try { logRoot.Text = DisplayLocalPath(target); } finally { logRowsChanging = false; }
            logStatus.Text = logRootHint; logStatus.ForeColor = CyberPalette.Cyan; logToolTip.SetToolTip(logStatus, logStatus.Text);
            RefreshLogs();
            return true;
        }
        void ShowLogSelectionState() {
            var items = CheckedLogs();
            logStatus.Text = items.Count == 0 ? "未勾选条目 · 点左侧方框切换：方框内加号=未选，青色对勾=已选；也可按空格。" : "已勾选 " + items.Count + " 项 · " + LogBytes(items.Sum(x => x.Bytes)) + " · 可点击「清理选中」";
        }
        void ShowLogBlockedHint() {
            var items = logSnapshot == null ? new List<LogStorageItem>() : logSnapshot.Items.Where(x => x.CanClean).ToList();
            var reason = logSnapshot == null ? "尚未统计目录；点「刷新」或「浏览…」选择日志目录。" : LogBlockedReason(items);
            if (String.IsNullOrEmpty(reason)) reason = "本目录没有可勾选的可清理项。";
            var zeroCleanable = logSnapshot != null && logSnapshot.Items.Count > 0 && items.Count == 0;
            var jump = !String.IsNullOrEmpty(logJumpTarget) ? logJumpTarget : (zeroCleanable ? logWarningFix.Tag as string : null);
            if (!String.IsNullOrEmpty(jump) && Directory.Exists(jump) && NavigateToLogTarget(jump, "已自动进入可清理子目录：" + jump + " · 统计完成后自动全选", true)) return;
            logStatus.Text = reason; logStatus.ForeColor = zeroCleanable ? Color.FromArgb(255, 200, 120) : CyberPalette.Danger; logToolTip.SetToolTip(logStatus, reason);
        }
        void LogRowsChangedHintFallback() {
            if (!String.IsNullOrEmpty(logJumpTarget) && NavigateToLogTarget(logJumpTarget, "该目录仍没有可清理项 · 已继续进入下一层：" + logJumpTarget, true)) return;
            logStatus.Text = "该子目录仍没有可清理项；请继续进入更深一层的目录，或用「浏览…」选择其他日志目录。";
            logStatus.ForeColor = Color.FromArgb(255, 200, 120); logToolTip.SetToolTip(logStatus, logStatus.Text);
        }
        void StyleLogActions() {
            logClearAll.ForeColor = CyberPalette.Danger; logClearAll.FlatAppearance.BorderColor = CyberPalette.Danger;
            logClearSelected.ForeColor = CyberPalette.Cyan; logSummary.ForeColor = CyberPalette.Muted; logEmpty.ForeColor = CyberPalette.Muted;
            var actionItems = logSnapshot == null ? new List<LogStorageItem>() : logSnapshot.Items.Where(x => x.CanClean).ToList();
            var zeroCleanable = logSnapshot != null && logSnapshot.Items.Count > 0 && actionItems.Count == 0; logStatus.ForeColor = zeroCleanable ? Color.FromArgb(255, 200, 120) : (LogBlockedReason(actionItems).Length > 0 ? CyberPalette.Danger : CyberPalette.Muted);
            var selectedColumn = logGrid.Columns["Selected"];
            if (selectedColumn != null) {
                selectedColumn.DefaultCellStyle.BackColor = CyberPalette.Input; selectedColumn.DefaultCellStyle.ForeColor = CyberPalette.Cyan;
                selectedColumn.DefaultCellStyle.SelectionBackColor = CyberPalette.Selection; selectedColumn.DefaultCellStyle.SelectionForeColor = CyberPalette.Cyan;
            }
            logGrid.Invalidate();
        }
        List<string> ProtectedLogPaths() {
            var paths = new List<string>();
            // Pin the loaded capture package itself (the directory holding summary.json), never the
            // container printed in the field: pinning .\logs\ made Overlaps() protect every row and
            // disabled select-all / clear-all. A captureDirectory without summary.json pins nothing.
            try {
                if (!logForceDelete.Checked) {
                    var capture = String.IsNullOrEmpty(captureDirectory) ? null : ResolveLocalPath(captureDirectory);
                    if (!String.IsNullOrEmpty(capture) && File.Exists(Path.Combine(capture, "summary.json"))) paths.Add(capture);
                }
            } catch (Exception) { }
            // A live capture also pins the configured output target, even before the worker reports its directory.
            if (busy && captureRequestId != null) { var active = ResolveLocalPath(output.Text); paths.Add(active); paths.Add(active + ".stream"); }
            if (!logForceDelete.Checked && mcpService.Active) foreach (var input in new[] { mcpIndex, mcpExports, mcpToken }) paths.Add(ResolveLocalPath(input.Text));
            return paths;
        }
        void EnterLogDirectory(string target) {
            if (logsDeleting || String.IsNullOrWhiteSpace(target)) return;
            try {
                var current = LogStorage.Canonical(ResolveLocalPath(logRoot.Text));
                var next = LogStorage.Canonical(target);
                if (!String.Equals(current, next, StringComparison.OrdinalIgnoreCase)) logBackHistory.Push(current);
                logSuppressAutoHopOnce = true;
                logRootHint = "已进入目录：" + next + "（可点「返回上级」或按 Backspace 退回）";
                logRowsChanging = true;
                try { logRoot.Text = DisplayLocalPath(next); } finally { logRowsChanging = false; }
                RefreshLogs();
            } catch (Exception error) { logStatus.Text = "进入目录失败：" + error.Message; }
        }
        void NavigateUpLogRoot() {
            if (logsDeleting) return;
            string current;
            try { current = LogStorage.Canonical(ResolveLocalPath(logRoot.Text)); }
            catch (Exception error) { logStatus.Text = error.Message; return; }
            string target = Path.GetDirectoryName(current);
            if (String.IsNullOrEmpty(target) && logBackHistory.Count > 0) {
                while (logBackHistory.Count > 0) {
                    var prev = logBackHistory.Pop();
                    if (Directory.Exists(prev) && !String.Equals(prev, current, StringComparison.OrdinalIgnoreCase)) { target = prev; break; }
                }
            }
            if (String.IsNullOrEmpty(target) || String.Equals(target, current, StringComparison.OrdinalIgnoreCase)) {
                logStatus.Text = "已在最顶层根目录，无法继续返回上级。";
                logStatus.ForeColor = CyberPalette.Muted;
                return;
            }
            if (!Directory.Exists(target)) {
                logStatus.Text = "上级目录不存在：" + target;
                logStatus.ForeColor = CyberPalette.Danger;
                return;
            }
            logSuppressAutoHopOnce = true;
            logRootHint = "已返回上级目录：" + target;
            logRowsChanging = true;
            try { logRoot.Text = DisplayLocalPath(target); } finally { logRowsChanging = false; }
            logStatus.Text = logRootHint;
            logStatus.ForeColor = CyberPalette.Cyan;
            logToolTip.SetToolTip(logStatus, logStatus.Text);
            RefreshLogs();
        }
        void EnsureLogList() { logEnsureTicks = 0; TryEnsureLogList(); }
        void TryEnsureLogList() {
            if (IsDisposed || closing || logsDeleting || logSnapshot != null) { logEnsureTimer.Stop(); return; }
            if (logEnsureTicks++ >= 20) {
                logEnsureTimer.Stop();
                if (!logsScanning) { logStatus.Text = "日志目录统计未完成；请点「刷新」重试。"; logStatus.ForeColor = Color.FromArgb(255, 200, 120); }
                return;
            }
            if (logsScanning) { logEnsureTimer.Stop(); logEnsureTimer.Start(); return; }
            RefreshLogs();
            logEnsureTimer.Stop(); logEnsureTimer.Start();
        }
        void BrowseLogRoot() {
            if (logsDeleting) return;
            using (var dialog = new FolderBrowserDialog { Description = "选择要管理的日志目录", ShowNewFolderButton = false }) {
                try { dialog.SelectedPath = ResolveLocalPath(logRoot.Text); } catch (Exception) { }
                if (dialog.ShowDialog(this) == DialogResult.OK) { logRoot.Text = dialog.SelectedPath; RefreshLogs(); }
            }
        }
        void OpenLogRoot() {
            var path = ResolveLocalPath(logRoot.Text);
            if (!Directory.Exists(path)) { logStatus.Text = "该目录尚不存在，请浏览选择已有日志目录。"; return; }
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });
        }
        void CancelLogScan() {
            ++logScanGeneration;
            var prev = logScanCancellation;
            logScanCancellation = null;
            if (prev != null) {
                try { prev.Cancel(); } catch (ObjectDisposedException) { }
                try { prev.Dispose(); } catch (Exception) { }
            }
            logsScanning = false;
        }
        void OnLogUi(Action action) { try { if (!IsDisposed && IsHandleCreated) BeginInvoke(action); } catch (InvalidOperationException) { } }
        void RefreshLogs() {
            if (logsDeleting) return;
            logRootDebounce.Stop();
            CancelLogScan();
            string root; try { root = ResolveLocalPath(logRoot.Text); } catch (Exception error) { logStatus.Text = error.Message; return; }
            var suppressHop = logSuppressAutoHopOnce;
            logSuppressAutoHopOnce = false;
            var forceMode = logForceDelete.Checked;
            if (!suppressHop && !forceMode) {
                var hop = LogStorage.HopTarget(ApplicationRoot, root);
                if (hop != null && !String.Equals(hop.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar), StringComparison.OrdinalIgnoreCase)) { logRowsChanging = true; logRoot.Text = DisplayLocalPath(hop); logRowsChanging = false; root = hop; logRootHint = "当前目录受保护，已自动进入可清理子目录：" + hop; logStatus.Text = logRootHint; }
            }
            var protectedPaths = ProtectedLogPaths(); var generation = logScanGeneration;
            logScanCancellation = new CancellationTokenSource(); var token = logScanCancellation.Token;
            logSnapshot = null; logCleanableCount = 0; logCheckedCount = 0; logSuggestedChild = null;
            logsScanning = true; logStatus.Text = "正在后台统计日志目录，界面保持响应…"; logSummary.Text = "SCANNING / 正在统计"; UpdateLogActions();
            var appRoot = ApplicationRoot;
            Task.Factory.StartNew(delegate {
                try {
                    var snapshot = logStorage.Scan(root, protectedPaths, token, forceMode);
                    var autoHop = (suppressHop || forceMode) ? null : AutoLogRootCandidate(root, snapshot, protectedPaths, token);
                    string preNavigable = null, preSuggested = null;
                    if (String.IsNullOrEmpty(autoHop) && snapshot != null && !String.IsNullOrEmpty(snapshot.Root) && Directory.Exists(snapshot.Root)) {
                        var hasClean = snapshot.Items.Any(x => x.CanClean);
                        if (!hasClean && !snapshot.Truncated) {
                            try { preNavigable = LogStorage.NavigableChild(appRoot, snapshot.Root, protectedPaths, token); } catch (OperationCanceledException) { throw; } catch (Exception) { preNavigable = null; }
                        }
                        if (snapshot.Truncated || !String.IsNullOrEmpty(snapshot.Warning)) {
                            try { preSuggested = LogStorage.SuggestCleanableChild(appRoot, snapshot.Root, protectedPaths, token); } catch (OperationCanceledException) { throw; } catch (Exception) { preSuggested = null; }
                        }
                    }
                    OnLogUi(delegate {
                        if (generation != logScanGeneration || token.IsCancellationRequested) return;
                        logsScanning = false; logSnapshot = snapshot;
                        logJumpTarget = !String.IsNullOrEmpty(preNavigable) && Directory.Exists(preNavigable) ? preNavigable : null;
                        logSuggestedChild = !String.IsNullOrEmpty(preSuggested) && Directory.Exists(preSuggested) ? preSuggested : null;
                        if (!String.IsNullOrEmpty(autoHop)) { ApplyLogAutoHop(autoHop); UpdateLogActions(); return; }
                        RenderLogRows();
                    });
                }
                catch (OperationCanceledException) { }
                catch (Exception error) { OnLogUi(delegate { if (generation != logScanGeneration) return; logsScanning = false; logStatus.Text = "目录读取失败：" + error.Message; logSummary.Text = "0 项 · 未完成统计"; UpdateLogActions(); }); }
            }, token);
        }
        string AutoLogRootCandidate(string root, LogStorageSnapshot snapshot, List<string> protectedPaths, CancellationToken token) {
            if (snapshot == null || logAutoHops >= 3 || token.IsCancellationRequested) return null;
            var missing = snapshot.Items.Count == 0 && !String.IsNullOrEmpty(snapshot.Warning) && snapshot.Warning.StartsWith("目录不存在", StringComparison.Ordinal);
            var rootLocked = !String.IsNullOrEmpty(snapshot.Warning) && !snapshot.Truncated && snapshot.Items.Count > 0 && snapshot.Items.All(x => !x.CanClean && (x.State ?? "").StartsWith("根目录受保护", StringComparison.Ordinal));
            if (rootLocked) return null;
            string candidate = null;
            if (missing) return null; // keep missing-root empty state; banner offers one-click jump
            else if (snapshot.Items.Count > 0 && !snapshot.Truncated && !snapshot.Items.Any(x => x.CanClean)) {
                try { candidate = LogStorage.SuggestCleanableChild(ApplicationRoot, root, protectedPaths, token); }
                catch (OperationCanceledException) { throw; }
                catch (Exception) { }
            }
            if (String.IsNullOrEmpty(candidate)) return null;
            try {
                candidate = LogStorage.Canonical(candidate);
                if (String.Equals(candidate, LogStorage.Canonical(root), StringComparison.OrdinalIgnoreCase)) return null;
                if (!Directory.Exists(candidate)) return null;
            } catch (Exception) { return null; }
            return candidate;
        }
        void ApplyLogAutoHop(string candidate) {
            ++logAutoHops;
            logSnapshot = null; logHoverRow = -1;
            logRowsChanging = true; logGrid.Rows.Clear(); logSelectAll.Checked = false; logRoot.Text = DisplayLocalPath(candidate); logRowsChanging = false;
            logRootHint = "已自动切换到可清理目录：" + candidate;
            logGrid.Visible = false; logEmpty.Visible = true; logEmpty.Text = "已自动切换目录\n\n正在读取…";
            RefreshLogs();
        }
        void RecountCheckedLogs() {
            int count = 0;
            foreach (DataGridViewRow row in logGrid.Rows) {
                var rowItem = row.Tag as LogStorageItem;
                if (rowItem != null && rowItem.CanClean && Convert.ToBoolean(row.Cells[0].Value ?? false)) ++count;
            }
            logCheckedCount = count;
        }
        void RenderLogRows() {
            logRowsChanging = true; logHoverRow = -1;
            logGrid.SuspendLayout();
            try {
                logGrid.Rows.Clear(); logSelectAll.Checked = false;
                var filterText = (logSearchInput.Text ?? "").Trim();
                IEnumerable<LogStorageItem> displayItems = logSnapshot.Items;
                if (!String.IsNullOrEmpty(filterText)) {
                    displayItems = displayItems.Where(x => (x.Name ?? "").IndexOf(filterText, StringComparison.OrdinalIgnoreCase) >= 0 || (x.State ?? "").IndexOf(filterText, StringComparison.OrdinalIgnoreCase) >= 0);
                }
                if (logSortColumn == 1) displayItems = logSortAscending ? displayItems.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase) : displayItems.OrderByDescending(x => x.Name, StringComparer.OrdinalIgnoreCase);
                else if (logSortColumn == 2) displayItems = logSortAscending ? displayItems.OrderBy(x => x.Directory ? 0 : 1) : displayItems.OrderByDescending(x => x.Directory ? 0 : 1);
                else if (logSortColumn == 3) displayItems = logSortAscending ? displayItems.OrderBy(x => x.SizeKnown ? x.Bytes : -1L) : displayItems.OrderByDescending(x => x.SizeKnown ? x.Bytes : -1L);
                else if (logSortColumn == 4) displayItems = logSortAscending ? displayItems.OrderBy(x => x.ModifiedUtc) : displayItems.OrderByDescending(x => x.ModifiedUtc);
                var visibleList = displayItems.ToList();
                logCleanableCount = visibleList.Count(x => x.CanClean);
                logCheckedCount = 0;
                if (visibleList.Count > 0) {
                    var built = new DataGridViewRow[visibleList.Count];
                    for (int idx = 0; idx < visibleList.Count; ++idx) {
                        var item = visibleList[idx];
                        var stateText = item.State ?? "";
                        try {
                            if (item.Directory && !String.IsNullOrEmpty(item.Path) && File.Exists(Path.Combine(item.Path, "summary.json")) && stateText.IndexOf("采集包", StringComparison.Ordinal) < 0) stateText = "[采集包] " + stateText;
                        } catch { }
                        if (item.Directory && !item.CanClean && stateText.IndexOf("单击进入", StringComparison.Ordinal) < 0) stateText = stateText + " · 单击进入";
                        if (item.Nested) stateText = "子项可单独清理 · " + stateText;
                        var displayName = item.Nested ? "↳ " + item.Name : item.Name;
                        var row = new DataGridViewRow();
                        row.CreateCells(logGrid, false, displayName, item.Directory ? "目录" : "文件", item.SizeKnown ? LogBytes(item.Bytes) : "—", item.ModifiedUtc == DateTime.MinValue ? "—" : item.ModifiedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), stateText);
                        row.Tag = item; row.Cells[0].ReadOnly = true;
                        if (!item.CanClean) row.DefaultCellStyle.ForeColor = CyberPalette.Muted;
                        built[idx] = row;
                    }
                    logGrid.Rows.AddRange(built);
                }
            } finally {
                logGrid.ResumeLayout(true);
                logRowsChanging = false;
            }
            var cleanableCount = logCleanableCount;
            var protectedCount = logSnapshot.Items.Count(x => !x.CanClean);
            var nestedCount = logSnapshot.Items.Count(x => x.Nested);
            logSummary.Text = (logSnapshot.Truncated ? "已列出 " : "共 ") + logSnapshot.Items.Count.ToString("N0") + " 项 · 已统计 " + LogBytes(logSnapshot.KnownBytes) + (nestedCount > 0 ? " · 展开可清理子项 " + nestedCount.ToString("N0") + " 项" : "") + (protectedCount > 0 ? " · 受保护 " + protectedCount.ToString("N0") + " 项（原因见状态列）" : "") + " · " + logSnapshot.Root;
            logEmpty.Visible = logSnapshot.Items.Count == 0; logGrid.Visible = !logEmpty.Visible;
            logEmpty.Text = String.IsNullOrEmpty(logSnapshot.Warning) ? "ARCHIVE EMPTY / 暂无日志\n\n完成采集后，可在此浏览、打开与清理历史记录。" : "LOG DIRECTORY / 目录提示\n\n" + logSnapshot.Warning;
            var warning = logSnapshot.Warning; var hasWarning = !String.IsNullOrEmpty(warning);
            var truncatedList = logSnapshot.Truncated;
            var zeroCleanable = logSnapshot.Items.Count > 0 && cleanableCount == 0;
            var softWarning = hasWarning && !truncatedList && cleanableCount > 0;
            var showBanner = hasWarning || zeroCleanable || !String.IsNullOrEmpty(logJumpTarget);
            logWarningBar.Visible = showBanner;
            if (truncatedList) {
                logWarningText.Text = "列表已截断 · " + warning;
                logWarningText.ForeColor = Color.FromArgb(255, 228, 176); logWarningText.BackColor = Color.FromArgb(74, 52, 12);
                logWarningBar.BackColor = Color.FromArgb(74, 52, 12);
                var candidate = logSuggestedChild;
                var jump = !String.IsNullOrEmpty(candidate) && Directory.Exists(candidate);
                logWarningFix.Visible = true; logWarningFix.Enabled = !logsDeleting;
                logWarningFix.Text = jump ? "进入 " + Path.GetFileName(candidate) + " 子目录" : "选择目录…"; logWarningFix.Tag = jump ? candidate : null;
                logToolTip.SetToolTip(logWarningText, warning + (jump ? "\n可一键进入 " + candidate : "\n请选择更具体的子目录。"));
            } else if (softWarning) {
                logWarningText.Text = logSnapshot.Expanded
                    ? "目录含程序 / 工程文件，整目录保留 · 已展开 " + cleanableCount.ToString("N0") + " 项可单独清理的子项"
                    : "根目录受保护 · 下列 " + cleanableCount.ToString("N0") + " 项仍可清理 · " + warning;
                logWarningText.ForeColor = Color.FromArgb(255, 228, 176); logWarningText.BackColor = Color.FromArgb(74, 52, 12);
                logWarningBar.BackColor = Color.FromArgb(74, 52, 12);
                var candidate = logSuggestedChild;
                var jump = !String.IsNullOrEmpty(candidate) && Directory.Exists(candidate);
                logWarningFix.Visible = true; logWarningFix.Enabled = !logsDeleting;
                logWarningFix.Text = jump ? "进入 " + Path.GetFileName(candidate) + " 子目录" : "选择目录…"; logWarningFix.Tag = jump ? candidate : null;
                logToolTip.SetToolTip(logWarningText, warning + "\n可勾选条目：" + cleanableCount.ToString("N0") + " 项；程序与工程数据仍被逐项保护。" + (jump ? "\n也可进入 " + candidate : ""));
            } else if (hasWarning) {
                logWarningText.Text = "清理已锁定 · " + warning;
                logWarningText.ForeColor = Color.FromArgb(255, 188, 198); logWarningText.BackColor = Color.FromArgb(92, 18, 30);
                logWarningBar.BackColor = Color.FromArgb(92, 18, 30);
                string candidate = !String.IsNullOrEmpty(logJumpTarget) ? logJumpTarget : logSuggestedChild;
                if (String.IsNullOrEmpty(candidate) && !String.IsNullOrEmpty(logSnapshot.Root)) { candidate = logSnapshot.Items.Count == 0 ? NearestLogRoot(logSnapshot.Root) : LogStorage.SuggestChild(ApplicationRoot, logSnapshot.Root); if (candidate != null) { try { candidate = LogStorage.Canonical(candidate); } catch (Exception) { candidate = null; } } }
                var jump = candidate != null && Directory.Exists(candidate);
                logWarningFix.Visible = true; logWarningFix.Enabled = !logsDeleting;
                logWarningFix.Text = jump ? "进入 " + Path.GetFileName(candidate) + " 子目录" : "选择目录…"; logWarningFix.Tag = jump ? candidate : null;
                logToolTip.SetToolTip(logWarningText, warning + (jump ? "\n可一键进入 " + candidate : "\n请选择更具体的子目录。"));
            } else if (zeroCleanable || !String.IsNullOrEmpty(logJumpTarget)) {
                var candidate = logJumpTarget;
                var jump = !String.IsNullOrEmpty(candidate) && Directory.Exists(candidate);
                var hasDirectory = logSnapshot.Items.Any(x => x.Directory);
                logWarningText.Text = jump ? "本目录没有可清理项 · 已定位可进入的子目录：" + candidate + " · 点右侧按钮或下方「全部清理 / 全选」进入并自动全选" : (hasDirectory ? "本目录没有可清理项 · 单击任意目录行或下方按钮进入子目录" : "本目录没有可清理项 · 全部为受保护的程序 / 工程文件 · 请用「浏览…」选择其他日志目录");
                logWarningText.ForeColor = Color.FromArgb(255, 228, 176); logWarningText.BackColor = Color.FromArgb(74, 52, 12);
                logWarningBar.BackColor = Color.FromArgb(74, 52, 12);
                logWarningFix.Visible = true; logWarningFix.Enabled = !logsDeleting;
                logWarningFix.Text = jump ? "进入 " + Path.GetFileName(candidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) + " 子目录" : "选择目录…"; logWarningFix.Tag = jump ? candidate : null;
                logToolTip.SetToolTip(logWarningText, logWarningText.Text + (hasDirectory ? "\n也可直接单击表格中的目录行。" : "\n当前目录没有子目录，点右侧按钮或「浏览…」切换目录。"));
            } else {
                logWarningText.Text = ""; logWarningFix.Visible = false; logWarningFix.Tag = null; logToolTip.SetToolTip(logWarningText, "");
            }
            var layout = logWarningBar.Parent as TableLayoutPanel; if (layout != null && layout.RowStyles.Count > 4) layout.RowStyles[4].Height = showBanner ? 40 : 0;
            var cleanupText = logLastCleanup; logLastCleanup = null;
            var hopText = logRootHint; logRootHint = null;
            var pinnedText = String.IsNullOrEmpty(cleanupText) ? hopText : cleanupText;
            if (truncatedList) {
                logStatus.Text = warning + "　请进入更具体的日志子目录。"; logStatus.ForeColor = Color.FromArgb(255, 200, 120); logToolTip.SetToolTip(logStatus, logStatus.Text);
            } else if (softWarning) {
                logStatus.Text = warning + "　可勾选 " + cleanableCount.ToString("N0") + " 项；程序与工程数据保持原样。"; logStatus.ForeColor = Color.FromArgb(255, 200, 120); logToolTip.SetToolTip(logStatus, logStatus.Text);
            } else if (hasWarning) {
                logStatus.Text = warning + "　请选择更具体的日志子目录。"; logStatus.ForeColor = CyberPalette.Danger; logToolTip.SetToolTip(logStatus, logStatus.Text);
            } else if (zeroCleanable) {
                var blockedStates = logSnapshot.Items.Where(x => !x.CanClean).Select(x => x.State).Where(x => !String.IsNullOrEmpty(x)).ToList(); var primary = blockedStates.Count == 0 ? "" : blockedStates.GroupBy(x => x).OrderByDescending(x => x.Count()).First().Key; var zeroHint = logSnapshot.Items.Any(x => x.Directory) ? "可单击目录行或上方按钮进入子目录。" : "请用「浏览…」选择其他日志目录。"; logStatus.Text = "本目录没有可清理项：共 " + logSnapshot.Items.Count.ToString("N0") + " 项，全部受保护" + (primary.Length == 0 ? "。" : "（首要原因：" + primary + "）。") + zeroHint; logStatus.ForeColor = Color.FromArgb(255, 200, 120); logToolTip.SetToolTip(logStatus, logStatus.Text);
            } else if (String.IsNullOrEmpty(pinnedText)) {
                logStatus.Text = "后台统计完成 · 可勾选项目前 " + cleanableCount.ToString("N0") + " 项；受保护条目不可勾选，原因见状态列。"; logStatus.ForeColor = CyberPalette.Muted; logToolTip.SetToolTip(logStatus, logStatus.Text);
            } else { logStatus.Text = pinnedText; logStatus.ForeColor = CyberPalette.Muted; logToolTip.SetToolTip(logStatus, pinnedText); }
            logToolTip.SetToolTip(logStatus, logStatus.Text);
            logSelectAll.AccessibleDescription = (hasWarning && cleanableCount == 0) ? warning : (zeroCleanable ? logWarningText.Text : (hasWarning ? "根目录受保护；仅勾选下列 " + cleanableCount + " 项可清理条目。" : "全选可清理项；再次点击可清空勾选。"));
            if (logSelectAllAfterScan) {
                logSelectAllAfterScan = false;
                if (cleanableCount > 0) {
                    logRowsChanging = true; logSelectAll.Checked = true;
                    foreach (DataGridViewRow row in logGrid.Rows) if (((LogStorageItem)row.Tag).CanClean) row.Cells[0].Value = true;
                    logCheckedCount = cleanableCount;
                    logRowsChanging = false;
                    foreach (DataGridViewRow row in logGrid.Rows) ApplyLogRowHighlight(row);
                    logStatus.Text = "已自动进入可清理子目录并勾选 " + cleanableCount.ToString("N0") + " 项。"; logStatus.ForeColor = CyberPalette.Cyan;
                } else {
                    LogRowsChangedHintFallback();
                }
            }
            UpdateLogActions();
            logGrid.InvalidateColumn(0);
        }
        static bool AnyCleanable(LogStorageSnapshot snapshot) { return snapshot != null && snapshot.Items.Any(x => x.CanClean); }
        List<LogStorageItem> CheckedLogs() {
            return logGrid.Rows.Cast<DataGridViewRow>().Where(row => row.Tag is LogStorageItem && ((LogStorageItem)row.Tag).CanClean && Convert.ToBoolean(row.Cells[0].Value ?? false)).Select(row => (LogStorageItem)row.Tag).ToList();
        }
        string LogBlockedReason(List<LogStorageItem> items) {
            if (logsDeleting) return "正在清理，完成前不再接受新的勾选。";
            if (logsScanning) return "正在后台统计目录，完成后即可勾选。";
            if (logSnapshot == null) return "尚未统计目录；点「刷新」或「浏览…」选择日志目录。";
            var rootLockedRows = !String.IsNullOrEmpty(logSnapshot.Warning) && !logSnapshot.Truncated && logSnapshot.Items.Count > 0 && logSnapshot.Items.All(x => !x.CanClean && (x.State ?? "").StartsWith("根目录受保护", StringComparison.Ordinal));
            if (rootLockedRows) return "目录受限：" + logSnapshot.Warning + " 请选择更具体的日志子目录（例如 logs 下的某个采集目录）。";
            if (!String.IsNullOrEmpty(logSnapshot.Warning) && logSnapshot.Items.Count == 0) return "目录受限：" + logSnapshot.Warning;
            if (logSnapshot.Truncated) return "条目超过上限，请进入更具体的子目录后再全选或全部清理。";
            if (items.Count == 0) {
                var blocked = logSnapshot.Items.Where(x => !x.CanClean).Select(x => x.State).Where(x => !String.IsNullOrEmpty(x)).ToList();
                var reason = blocked.Count == 0 ? "" : blocked.GroupBy(x => x).OrderByDescending(x => x.Count()).First().Key;
                var hint = logSnapshot.Items.Any(x => x.Directory) ? " 可单击目录行或横幅按钮进入子目录。" : " 请用「浏览…」选择其他日志目录。";
                return "本目录没有可清理项：共 " + logSnapshot.Items.Count + " 项，全部受保护" + (reason.Length == 0 ? "。" : "（首要原因：" + reason + "）。") + hint;
            }
            return "";
        }
        void UpdateLogActions() {
            // A live capture must not grey out selection/cleanup: the current capture is already pinned by
            // ProtectedLogPaths and CleanupLogs reports the lock itself. Only scanning/deleting/closing disable.
            var idle = !logsScanning && !logsDeleting && !closing; var items = logSnapshot == null ? new List<LogStorageItem>() : logSnapshot.Items.Where(x => x.CanClean).ToList();
            RecountCheckedLogs();
            var selected = logCheckedCount; logClearSelected.Text = "清理选中 (" + selected + ")";
            logSelectAll.Text = logsScanning ? "全选可清理项 (统计中…)" : (logSnapshot == null ? "全选可清理项 (待读取)" : "全选可清理项 (" + items.Count + ")"); logClearAll.Text = logsScanning ? "全部清理 (统计中…)" : (logSnapshot == null ? "全部清理 (待读取)" : "全部清理 (" + items.Count + ")");
            var allSelected = items.Count > 0 && selected >= items.Count;
            // Single source of truth for the header toggle: unchecking one row must drop the header off and
            // re-checking the last row must restore it, otherwise the header keeps a phantom "all selected" state.
            if (!logRowsChanging && !logsScanning && !logsDeleting && logSnapshot != null && logSelectAll.Checked != allSelected) {
                logRowsChanging = true;
                try { logSelectAll.Checked = allSelected; } finally { logRowsChanging = false; }
            }
            var lockedRoot = logSnapshot != null && !String.IsNullOrEmpty(logSnapshot.Warning) && !logSnapshot.Truncated && items.Count == 0 && logSnapshot.Items.Count > 0 && logSnapshot.Items.All(x => (x.State ?? "").StartsWith("根目录受保护", StringComparison.Ordinal));
            // 快照就绪即可点击；列表截断时点击由 CleanupLogs/ShowLogBlockedHint 给出明确原因，不再静默禁用。
            var missingRoot = logSnapshot != null && logSnapshot.Items.Count == 0 && !System.IO.Directory.Exists(logSnapshot.Root); var snapshotReady = idle && logSnapshot != null && !missingRoot;
            var zeroCleanableIdle = !logsScanning && !logsDeleting && logSnapshot != null && !logSnapshot.Truncated && items.Count == 0;
            var jumpCandidate = (zeroCleanableIdle || idle) && !String.IsNullOrEmpty(logJumpTarget) ? logJumpTarget : null;
            var navigableWhenEmpty = !String.IsNullOrEmpty(jumpCandidate) && Directory.Exists(jumpCandidate);
            var emptyButNavigable = snapshotReady && items.Count == 0 && navigableWhenEmpty;
            var jumpName = emptyButNavigable ? Path.GetFileName(jumpCandidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) : "";
            if (emptyButNavigable) {
                var target = String.IsNullOrEmpty(jumpName) ? "子目录" : jumpName;
                logSelectAll.Text = "全选可清理项 · 进入 " + target;
                logClearAll.Text = "全部清理 · 进入 " + target;
            }
            var enterHint = emptyButNavigable ? ("本目录无可清理项；请点横幅「进入 " + (String.IsNullOrEmpty(jumpName) ? "子目录" : jumpName + " 子目录") + "」或直接单击目录行。") : null;
            logSelectAll.StateText = logsScanning ? (logSelectAllAfterScan ? "待应用 · 统计中…" : "统计中…") : (logsDeleting ? "清理中…" : (items.Count > 0 ? (allSelected ? ("已全选 " + selected + "/" + items.Count) : ("未全选 " + selected + "/" + items.Count)) : (lockedRoot ? "锁定" : (emptyButNavigable ? "请进子目录" : (logSnapshot != null && logSnapshot.Items.Count > 0 ? "无项" : "未载入")))));
            logClearSelected.Enabled = idle && logSnapshot != null && selected > 0;
            // Scanning disables select/clear (the tooltip explains the scan gap). Both stay live only
            // when the snapshot exposes a cleanable row or a navigable zero-cleanable child; fully locked roots stay disabled.
            var clickable = !logsDeleting && !closing && !logsScanning && logSnapshot != null && !missingRoot && (items.Count > 0 || emptyButNavigable);
            logClearAll.Enabled = clickable;
            logClearLarge.Enabled = idle && logSnapshot != null && !logSnapshot.Truncated && items.Any(x => x.SizeKnown && x.Bytes > LogStorage.LargeBytes);
            logSelectAll.Enabled = clickable; recycleLogs.Enabled = idle;
            var blockedReason = logsDeleting ? LogBlockedReason(items) : (logsScanning ? "" : LogBlockedReason(items));
            var softWarningIdle = !logsScanning && logSnapshot != null && !String.IsNullOrEmpty(logSnapshot.Warning) && !logSnapshot.Truncated && items.Count > 0;
            logSelectAll.AccessibleDescription = logsScanning ? "正在后台统计目录，完成后全选自动可用；可点「取消」停止统计。" : (!String.IsNullOrEmpty(enterHint) ? enterHint : (blockedReason.Length > 0 ? blockedReason : "点击后勾选全部可清理条目；再次点击可清空勾选。"));
            var actionTip = logsScanning ? "正在后台统计目录，完成后可用。" : (!String.IsNullOrEmpty(enterHint) ? enterHint : (blockedReason.Length > 0 ? blockedReason : "点击勾选全部可清理条目；再次点击可清空勾选。"));
            logToolTip.SetToolTip(logSelectAll, actionTip);
            logToolTip.SetToolTip(logClearAll, logsScanning ? actionTip : (!String.IsNullOrEmpty(enterHint) ? enterHint : (blockedReason.Length > 0 ? blockedReason : "清理当前目录列出的全部可清理条目。")));
            if (!logsScanning) {
                if (!String.IsNullOrEmpty(logLastCleanup)) { if (logStatus.Text != logLastCleanup) logStatus.Text = logLastCleanup; logStatus.ForeColor = CyberPalette.Muted; }
                else if (lockedRoot) { if (logStatus.Text != blockedReason) logStatus.Text = blockedReason; logStatus.ForeColor = CyberPalette.Danger; }
                else if (!String.IsNullOrEmpty(enterHint)) { if (logStatus.Text != enterHint) logStatus.Text = enterHint; logStatus.ForeColor = Color.FromArgb(255, 200, 120); }
                else if (blockedReason.Length > 0) { if (zeroCleanableIdle) logStatus.ForeColor = Color.FromArgb(255, 200, 120); else { if (logStatus.Text != blockedReason) logStatus.Text = blockedReason; logStatus.ForeColor = CyberPalette.Danger; } }
                else if (softWarningIdle) logStatus.ForeColor = Color.FromArgb(255, 200, 120);
                else logStatus.ForeColor = CyberPalette.Muted;
            }
            logToolTip.SetToolTip(logStatus, logStatus.Text);
            logToolTip.SetToolTip(logSelectAll, logsScanning ? "正在后台统计目录，完成后全选自动可用；可点「取消」停止统计。" : (!String.IsNullOrEmpty(enterHint) ? enterHint : (blockedReason.Length > 0 ? blockedReason : "点击后勾选全部可清理条目；再次点击可清空勾选。也可直接点表头「选择」。")));
            logToolTip.SetToolTip(logClearAll, logsScanning ? "正在后台统计目录，完成后全部清理自动可用；可点「取消」停止统计。" : (items.Count > 0 ? "清理当前目录全部可清理项（" + items.Count + " 项）" : (logSnapshot != null && logSnapshot.Truncated ? "条目超过上限，请进入更具体的子目录后再全部清理。" : (!String.IsNullOrEmpty(enterHint) ? enterHint : (blockedReason.Length > 0 ? blockedReason : "当前没有可清理项（0 项）。")))));
            logRoot.Enabled = !logsDeleting; foreach (var control in logPathControls) control.Enabled = !logsDeleting;
            bool canGoUp = false;
            try {
                var cur = LogStorage.Canonical(ResolveLocalPath(logRoot.Text));
                canGoUp = !String.IsNullOrEmpty(Path.GetDirectoryName(cur)) || logBackHistory.Count > 0;
            } catch (Exception) { canGoUp = logBackHistory.Count > 0; }
            logUpButton.Enabled = !logsDeleting && canGoUp;
            logLoadCaptureButton.Enabled = idle && !busy && logSnapshot != null;
            logForceDelete.Enabled = idle;
            logCancel.Visible = logsScanning || logsDeleting;
            McpControls();
            if (logsDeleting) { start.Enabled = false; load.Enabled = false; foreach (var button in workspaceNavigation.Values) button.Enabled = false; }
            else { foreach (var button in workspaceNavigation.Values) button.Enabled = !closing; start.Enabled = ready && !busy && !closing; load.Enabled = !busy && !closing; }
        }
        bool ConfirmLogCleanup(int count, long bytes, bool recycle) {
            using (var titleFont = new Font("Microsoft YaHei UI", 13F, FontStyle.Bold))
            using (var dialog = new Form { Name = "LogCleanupConfirmation", Text = "确认日志清理 · Alcohol", StartPosition = FormStartPosition.CenterParent, AutoScaleMode = AutoScaleMode.Dpi, Size = new Size(620, 330), MinimumSize = new Size(620, 330), FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, ShowInTaskbar = false, Icon = Icon }) {
                var content = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(20) };
                foreach (var height in new[] { 38, 74, 44, 36, 48 }) content.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
                content.Controls.Add(new Label { Text = (recycle ? "移至回收站" : "永久删除") + " · " + count + " 项 · " + LogBytes(bytes), Dock = DockStyle.Fill, Font = titleFont }, 0, 0);
                content.Controls.Add(new TextBox { Multiline = true, ReadOnly = true, Text = logSnapshot.Root, Dock = DockStyle.Fill, WordWrap = true }, 0, 1);
                var forceOn = logForceDelete.Checked;
                content.Controls.Add(new Label { Text = forceOn
                    ? (recycle ? "强制删除模式（已解除默认保护）：将选中条目移至回收站。" : "强制永久删除（不经过回收站，已解除默认保护）：输入 DELETE 确认。")
                    : (recycle ? "仅处理当前目录的已列出条目。使用中、链接、工程数据与变化项保留。" : "永久删除不经过回收站。输入 DELETE 确认；保护规则仍然生效。"), Dock = DockStyle.Fill }, 0, 2);
                var keyword = new TextBox { Name = "LogPermanentConfirmation", Dock = DockStyle.Fill, Visible = !recycle }; content.Controls.Add(keyword, 0, 3);
                var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
                var confirm = new Button { Name = "LogConfirmCleanup", Text = recycle ? "确认移至回收站" : "确认永久删除", DialogResult = DialogResult.OK, Width = 160, Height = 34, Enabled = recycle };
                var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Width = 90, Height = 34 };
                keyword.TextChanged += delegate { confirm.Enabled = keyword.Text == "DELETE"; }; actions.Controls.Add(confirm); actions.Controls.Add(cancel); content.Controls.Add(actions, 0, 4); dialog.Controls.Add(content);
                CyberPalette.Apply(dialog); confirm.ForeColor = recycle ? CyberPalette.Cyan : CyberPalette.Pink; dialog.AcceptButton = confirm; dialog.CancelButton = cancel;
                return dialog.ShowDialog(this) == DialogResult.OK;
            }
        }
        void CleanupLogs(string mode) {
            if (logsDeleting || closing) return;
            if (logsScanning) { if (mode != "selected") logSelectAllAfterScan = true; logStatus.Text = mode == "selected" ? "正在统计日志目录；完成后再勾选并清理选中项。" : "正在统计日志目录：已记录意图，完成后自动勾选全部可清理项，请再点一次「全部清理」。"; logStatus.ForeColor = CyberPalette.Cyan; logToolTip.SetToolTip(logStatus, logStatus.Text); return; }
            if (logSnapshot == null) { logStatus.Text = "尚未读取日志目录：请先选择目录或点「刷新」。"; logStatus.ForeColor = CyberPalette.Muted; logToolTip.SetToolTip(logStatus, logStatus.Text); RefreshLogs(); return; }
            if (busy) { logStatus.Text = "采集中，日志清理已锁定；请先停止或等待采集结束。"; logStatus.ForeColor = CyberPalette.Danger; logToolTip.SetToolTip(logStatus, logStatus.Text); return; }
            var items = mode == "selected" ? CheckedLogs() : logSnapshot.Items.Where(x => x.CanClean && (mode != "large" || x.Bytes > LogStorage.LargeBytes)).ToList();
            if (mode != "selected" && logSnapshot.Truncated) { ShowLogBlockedHint(); return; }
            if (items.Count == 0 && mode != "selected" && !String.IsNullOrEmpty(logJumpTarget) && NavigateToLogTarget(logJumpTarget, "已进入可清理子目录，统计完成后自动全选。", true)) return;
            if (items.Count == 0) {
                if (mode == "selected") { logStatus.Text = "未勾选条目 · 请先点击左侧方框勾选要清理的项目。"; logStatus.ForeColor = CyberPalette.Muted; logToolTip.SetToolTip(logStatus, logStatus.Text); return; }
                ShowLogBlockedHint(); return;
            }
            var recycle = recycleLogs.Checked;
            var forceMode = logForceDelete.Checked;
            if (!ConfirmLogCleanup(items.Count, items.Sum(x => x.Bytes), recycle)) return;
            var snapshot = logSnapshot; var protectedPaths = ProtectedLogPaths();
            logDeleteCancellation = new CancellationTokenSource(); var token = logDeleteCancellation.Token; logsDeleting = true; logLastCleanup = null; logStatus.Text = forceMode ? "正在强制删除已确认的文件与目录…" : "正在处理已确认的日志条目…"; UpdateLogActions();
            var thread = new Thread(new ThreadStart(delegate {
                try {
                    var result = logStorage.Clean(snapshot, items.Select(x => x.Path), protectedPaths, recycle, token, forceMode);
                    OnLogUi(delegate { logsDeleting = false; logDeleteCancellation.Dispose(); logDeleteCancellation = null; logLastCleanup = "完成 " + result.Removed + " · 保留 " + result.Skipped + " · 失败 " + result.Failed + (result.Cancelled ? " · 已取消" : "") + (result.Details.Count == 0 ? "" : " · " + result.Details[0]); UpdateLogActions(); RefreshLogs(); });
                } catch (Exception error) { OnLogUi(delegate { logsDeleting = false; logDeleteCancellation.Dispose(); logDeleteCancellation = null; UpdateLogActions(); logStatus.Text = "清理未完成：" + error.Message; }); }
            })) { IsBackground = true, Name = "V8Trace log cleanup" };
            thread.SetApartmentState(ApartmentState.STA); thread.Start();
        }
        bool StopLogCleanupForClose(FormClosingEventArgs args) {
            if (!logsDeleting) { CancelLogScan(); return false; }
            if (logDeleteCancellation != null) logDeleteCancellation.Cancel(); args.Cancel = true;
            logStatus.Text = "已请求停止清理；当前项处理结束后，可再次关闭窗口。"; return true;
        }
    }
}
