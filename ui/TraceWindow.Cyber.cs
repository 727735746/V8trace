using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace V8Trace {
    public static class CyberPalette {
        [DllImport("user32.dll", EntryPoint = "SystemParametersInfoW")] static extern bool SystemParametersInfo(uint action, uint parameter, out int value, uint flags);
        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] static extern int SetWindowTheme(IntPtr hWnd, string pszSubAppName, string pszSubIdList);
        [DllImport("user32.dll")] static extern IntPtr GetWindowDC(IntPtr hWnd);
        [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        public static bool SystemAllowsMotion { get { int enabled; return !SystemInformation.HighContrast && SystemParametersInfo(0x1042, 0, out enabled, 0) && enabled != 0; } }
        public static ThemeDefinition Theme = ThemePreferences.Themes[0];
        public static Color Primary = Theme.Primary, Secondary = Theme.Secondary;
        public static Color Background { get { return Theme.Background; } }
        public static Color Surface { get { return Theme.Surface; } }
        public static Color Input { get { return Theme.Input; } }
        public static Color Border { get { return Theme.Border; } }
        public static Color Text { get { return Theme.Text; } }
        public static Color Muted { get { return Theme.Muted; } }
        public static Color Cyan { get { return Readable(Primary, Surface); } }
        public static Color Pink { get { return Readable(Secondary, Surface); } }
        public static Color Danger { get { return Theme.Dark ? Color.FromArgb(255, 122, 148) : Color.FromArgb(182, 32, 66); } }
        public static Color Amber { get { return Theme.Dark ? Color.FromArgb(255, 204, 102) : Color.FromArgb(137, 81, 0); } }
        public static Color Selection { get { return Blend(Surface, Primary, Theme.Dark ? 0.20 : 0.13); } }
        public static Color Blend(Color left, Color right, double part) {
            part = Math.Max(0.0, Math.Min(1.0, part));
            return Color.FromArgb((int)(left.R + (right.R - left.R) * part), (int)(left.G + (right.G - left.G) * part), (int)(left.B + (right.B - left.B) * part));
        }
        static double Linear(int component) { double value = component / 255.0; return value <= 0.04045 ? value / 12.92 : Math.Pow((value + 0.055) / 1.055, 2.4); }
        static double Luminance(Color color) { return 0.2126 * Linear(color.R) + 0.7152 * Linear(color.G) + 0.0722 * Linear(color.B); }
        public static double Contrast(Color foreground, Color background) { var left = Luminance(foreground); var right = Luminance(background); return (Math.Max(left, right) + 0.05) / (Math.Min(left, right) + 0.05); }
        public static Color ButtonText(Color background) { return Contrast(Color.Black, background) >= Contrast(Color.White, background) ? Color.Black : Color.White; }
        public static Color Readable(Color color, Color background) {
            if (Contrast(color, background) >= 4.5) return color;
            var target = ButtonText(background);
            for (int step = 1; step <= 20; ++step) { var result = Blend(color, target, step / 20.0); if (Contrast(result, background) >= 4.5) return result; }
            return target;
        }
        public static bool Phantom { get { return Theme.Id.StartsWith("phantom", StringComparison.Ordinal); } }

        public static float ThemeRadius(float baseRadius) {
            switch (Theme.Id) {
                case "polar-terminal": return Math.Max(1.5F, baseRadius * 0.45F);
                case "aurora-ocean": return baseRadius * 1.35F;
                case "obsidian-gold": return baseRadius * 0.78F;
                case "classic-simple": return Math.Max(2F, baseRadius * 0.55F);
                case "frost-lab": return baseRadius * 1.15F;
                default: return baseRadius;
            }
        }

        public static void PaintKpiCard(Control card, PaintEventArgs args, Color stripeColor) {
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(EffectiveParentBack(card));
            var rect = new RectangleF(0.5F, 0.5F, Math.Max(1F, card.Width - 1.5F), Math.Max(1F, card.Height - 1.5F));
            float radius = ThemeRadius(8F);
            var fill = Theme.Dark ? Blend(Surface, Input, 0.72) : Input;
            var border = Theme.Id == "obsidian-gold"
                ? Blend(Border, Primary, 0.38)
                : Theme.Id == "polar-terminal"
                    ? Blend(Border, Primary, 0.28)
                    : Border;
            using (var brush = new SolidBrush(fill)) FillRounded(g, brush, rect, radius);
            using (var pen = new Pen(border, 1F)) DrawRounded(g, pen, rect, radius);
            if (Theme.Id == "obsidian-gold") {
                using (var topBar = new LinearGradientBrush(new RectangleF(10F, 1F, Math.Max(4F, card.Width - 20F), 2.5F), Primary, Secondary, 0F)) {
                    FillRounded(g, topBar, new RectangleF(10F, 1F, Math.Max(4F, card.Width - 20F), 2.5F), 1.2F);
                }
            } else if (Theme.Id == "polar-terminal") {
                using (var bar = new SolidBrush(stripeColor)) g.FillRectangle(bar, 1F, 10F, 2.5F, Math.Max(8F, card.Height - 20F));
            } else if (Theme.Id != "classic-simple") {
                using (var bar = new SolidBrush(Color.FromArgb(Theme.Dark ? 210 : 190, stripeColor))) {
                    FillRounded(g, bar, new RectangleF(12F, 1F, Math.Max(12F, card.Width * 0.34F), 2.5F), 1.2F);
                }
            }
        }

        public static void PaintFramedSurface(Control frame, PaintEventArgs args) {
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(EffectiveParentBack(frame));
            var rect = new RectangleF(0.5F, 0.5F, Math.Max(1F, frame.Width - 1.5F), Math.Max(1F, frame.Height - 1.5F));
            float radius = ThemeRadius(6F);
            using (var fill = new SolidBrush(Input)) FillRounded(g, fill, rect, radius);
            using (var pen = new Pen(Border, 1F)) DrawRounded(g, pen, rect, radius);
        }

        public static GraphicsPath RoundedRect(RectangleF bounds, float radius) {
            var path = new GraphicsPath();
            if (bounds.Width <= 0.5F || bounds.Height <= 0.5F) {
                path.AddRectangle(bounds);
                return path;
            }
            float r = Math.Max(0F, Math.Min(radius, Math.Min(bounds.Width, bounds.Height) * 0.5F));
            if (r < 0.5F) {
                path.AddRectangle(bounds);
                return path;
            }
            float d = r * 2F;
            path.AddArc(bounds.Left, bounds.Top, d, d, 180F, 90F);
            path.AddArc(bounds.Right - d, bounds.Top, d, d, 270F, 90F);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0F, 90F);
            path.AddArc(bounds.Left, bounds.Bottom - d, d, d, 90F, 90F);
            path.CloseFigure();
            return path;
        }
        public static void FillRounded(Graphics graphics, Brush brush, RectangleF bounds, float radius) {
            using (var path = RoundedRect(bounds, radius)) graphics.FillPath(brush, path);
        }
        public static void DrawRounded(Graphics graphics, Pen pen, RectangleF bounds, float radius) {
            using (var path = RoundedRect(bounds, radius)) graphics.DrawPath(pen, path);
        }
        public static Color EffectiveParentBack(Control control) {
            for (var p = control.Parent; p != null; p = p.Parent) {
                if (p.BackColor != Color.Transparent && p.BackColor != Color.Empty) return p.BackColor;
            }
            return Surface;
        }

        // Bulletproof SplitContainer layout guard: eliminates all SplitterDistance out-of-range crashes
        // across window resizes, tab switches, minimize/restore, and high-DPI scaling.
        sealed class SafeSplitState {
            public Orientation DefaultOrientation;
            public int DesiredMin1, DesiredMin2, FlipHeightThreshold;
            public double Ratio;
            public bool FlipWhenShort, Adjusting;
        }
        static readonly ConditionalWeakTable<SplitContainer, SafeSplitState> splitStates = new ConditionalWeakTable<SplitContainer, SafeSplitState>();

        public static void ConfigureSafeSplit(SplitContainer split, Orientation defaultOrientation, int desiredMin1, int desiredMin2, double ratio, bool flipWhenShort = false, int flipHeightThreshold = 180) {
            var state = new SafeSplitState {
                DefaultOrientation = defaultOrientation,
                DesiredMin1 = Math.Max(0, desiredMin1),
                DesiredMin2 = Math.Max(0, desiredMin2),
                Ratio = Math.Max(0.15, Math.Min(0.85, ratio)),
                FlipWhenShort = flipWhenShort,
                FlipHeightThreshold = flipHeightThreshold
            };
            splitStates.Remove(split);
            splitStates.Add(split, state);

            state.Adjusting = true;
            try {
                split.Panel1MinSize = 0;
                split.Panel2MinSize = 0;
                split.SplitterWidth = 5;
                split.Orientation = defaultOrientation;
            } finally { state.Adjusting = false; }

            EventHandler apply = delegate { ApplySafeSplit(split, state); };
            split.HandleCreated += apply;
            split.SizeChanged += apply;
            split.VisibleChanged += apply;
            split.SplitterMoved += delegate {
                if (state.Adjusting || !split.IsHandleCreated || split.Panel1Collapsed || split.Panel2Collapsed) return;
                int extent = split.Orientation == Orientation.Horizontal ? split.ClientSize.Height : split.ClientSize.Width;
                if (extent > 80) state.Ratio = Math.Max(0.12, Math.Min(0.88, split.SplitterDistance / (double)extent));
            };
            ApplySafeSplit(split, state);
        }

        static void ApplySafeSplit(SplitContainer split, SafeSplitState state) {
            if (state.Adjusting || split.IsDisposed || split.Disposing) return;
            if (split.ClientSize.Width <= 4 || split.ClientSize.Height <= 4) return;
            state.Adjusting = true;
            try {
                var targetOrient = (state.FlipWhenShort && split.ClientSize.Height < state.FlipHeightThreshold && split.ClientSize.Width >= state.FlipHeightThreshold)
                    ? Orientation.Vertical
                    : state.DefaultOrientation;
                int extent = targetOrient == Orientation.Horizontal ? split.ClientSize.Height : split.ClientSize.Width;
                int sw = Math.Max(1, split.SplitterWidth);
                if (extent <= sw + 8) return;

                split.Panel1MinSize = 0;
                split.Panel2MinSize = 0;
                if (split.Orientation != targetOrient) {
                    split.Orientation = targetOrient;
                }

                int usable = Math.Max(0, extent - sw);
                int min1 = Math.Min(state.DesiredMin1, Math.Max(0, usable / 3));
                int min2 = Math.Min(state.DesiredMin2, Math.Max(0, usable / 3));
                if (min1 + min2 > usable) { min1 = 0; min2 = 0; }
                int maxDist = extent - min2 - sw;
                if (maxDist >= min1 && maxDist > 0) {
                    int desired = (int)Math.Round(extent * state.Ratio);
                    int clamped = Math.Max(min1, Math.Min(maxDist, desired));
                    if (clamped > 0 && clamped < extent && split.SplitterDistance != clamped) {
                        split.SplitterDistance = clamped;
                    }
                    split.Panel1MinSize = min1;
                    split.Panel2MinSize = min2;
                }
            } catch (Exception) {
            } finally { state.Adjusting = false; }
        }

        sealed class HoverState { public bool Hover, Pressed, Focused; }
        static readonly ConditionalWeakTable<Control, HoverState> hoverStates = new ConditionalWeakTable<Control, HoverState>();
        static readonly ConditionalWeakTable<Control, object> nativeThemeHooked = new ConditionalWeakTable<Control, object>();
        static readonly ConditionalWeakTable<Control, NativeWindow> skinnedControls = new ConditionalWeakTable<Control, NativeWindow>();

        static void ApplyNativeThemeNow(Control control) {
            if (control.IsDisposed || !control.IsHandleCreated) return;
            try {
                SetWindowTheme(control.Handle, Theme.Dark ? "DarkMode_Explorer" : "Explorer", null);
            } catch (Exception) { }
        }

        static void EnsureNativeTheme(Control control) {
            object existing;
            if (!nativeThemeHooked.TryGetValue(control, out existing)) {
                nativeThemeHooked.Add(control, new object());
                control.HandleCreated += delegate { ApplyNativeThemeNow(control); };
            }
            ApplyNativeThemeNow(control);
        }

        sealed class ComboBoxSkin : NativeWindow {
            readonly ComboBox owner;
            bool hover;
            public ComboBoxSkin(ComboBox combo) {
                owner = combo;
                owner.HandleCreated += delegate { Assign(); };
                owner.HandleDestroyed += delegate { ReleaseHandle(); };
                owner.MouseEnter += delegate { hover = true; owner.Invalidate(); };
                owner.MouseLeave += delegate { hover = false; owner.Invalidate(); };
                owner.GotFocus += delegate { owner.Invalidate(); };
                owner.LostFocus += delegate { owner.Invalidate(); };
                if (owner.IsHandleCreated) Assign();
            }
            void Assign() {
                if (Handle == IntPtr.Zero && owner.IsHandleCreated) AssignHandle(owner.Handle);
            }
            protected override void WndProc(ref Message m) {
                base.WndProc(ref m);
                if (m.Msg == 0x000F && !owner.IsDisposed && owner.Width > 8 && owner.Height > 8) {
                    PaintChrome();
                }
            }
            void PaintChrome() {
                try {
                    using (var g = Graphics.FromHwnd(owner.Handle)) {
                        g.SmoothingMode = SmoothingMode.AntiAlias;
                        int w = owner.Width, h = owner.Height;
                        int btnW = SystemInformation.VerticalScrollBarWidth + 2;
                        var fill = owner.Enabled ? Input : Blend(Surface, Input, 0.55);
                        var borderCol = !owner.Enabled ? Color.FromArgb(110, Border)
                            : (owner.Focused || owner.DroppedDown) ? Cyan
                            : hover ? Blend(Border, Primary, 0.50) : Border;

                        // Paint clean themed arrow area covering native white dropdown square
                        var arrowRect = new Rectangle(w - btnW, 1, btnW - 1, h - 2);
                        using (var bg = new SolidBrush(fill)) {
                            g.FillRectangle(bg, arrowRect);
                            // Cover 1px inner white artifact inside native combo box frame
                            g.FillRectangle(bg, 1, 1, w - 2, 1);
                            g.FillRectangle(bg, 1, h - 2, w - 2, 1);
                            g.FillRectangle(bg, 1, 1, 1, h - 2);
                        }
                        // Paint crisp outer frame (clear tiny outer corners with parent background)
                        var parentBg = EffectiveParentBack(owner);
                        using (var cornerPen = new Pen(parentBg, 1F)) {
                            g.DrawRectangle(cornerPen, 0, 0, w - 1, h - 1);
                        }
                        using (var pen = new Pen(borderCol, 1.2F)) {
                            DrawRounded(g, pen, new RectangleF(0.5F, 0.5F, w - 1.5F, h - 1.5F), 4F);
                        }
                        // Crisp anti-aliased chevron arrow
                        float cx = w - btnW * 0.5F;
                        float cy = h * 0.5F + 0.5F;
                        var arrowCol = !owner.Enabled ? Muted : (owner.Focused || owner.DroppedDown || hover ? Cyan : Muted);
                        using (var chevron = new Pen(arrowCol, 1.5F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round }) {
                            g.DrawLines(chevron, new[] { new PointF(cx - 4F, cy - 2F), new PointF(cx, cy + 2F), new PointF(cx + 4F, cy - 2F) });
                        }
                    }
                } catch (Exception) { }
            }
        }

        sealed class BorderSkin : NativeWindow {
            readonly Control owner;
            bool hover;
            public BorderSkin(Control control) {
                owner = control;
                owner.HandleCreated += delegate { Assign(); };
                owner.HandleDestroyed += delegate { ReleaseHandle(); };
                owner.MouseEnter += delegate { hover = true; RepaintFrame(); };
                owner.MouseLeave += delegate { hover = false; RepaintFrame(); };
                owner.GotFocus += delegate { RepaintFrame(); };
                owner.LostFocus += delegate { RepaintFrame(); };
                if (owner.IsHandleCreated) Assign();
            }
            void Assign() {
                if (Handle == IntPtr.Zero && owner.IsHandleCreated) AssignHandle(owner.Handle);
            }
            void RepaintFrame() {
                if (!owner.IsDisposed && owner.IsHandleCreated) PaintBorder();
            }
            protected override void WndProc(ref Message m) {
                base.WndProc(ref m);
                if ((m.Msg == 0x0085 || m.Msg == 0x000F) && !owner.IsDisposed && owner.Width > 4 && owner.Height > 4) {
                    PaintBorder();
                }
            }
            void PaintBorder() {
                IntPtr hdc = IntPtr.Zero;
                try {
                    hdc = GetWindowDC(owner.Handle);
                    if (hdc == IntPtr.Zero) return;
                    using (var g = Graphics.FromHdc(hdc)) {
                        bool focused = owner.Focused || owner.ContainsFocus;
                        var borderCol = !owner.Enabled ? Color.FromArgb(110, Border)
                            : focused ? Cyan
                            : hover ? Blend(Border, Primary, 0.45) : Border;
                        using (var pen = new Pen(borderCol, 1F)) {
                            g.DrawRectangle(pen, 0, 0, owner.Width - 1, owner.Height - 1);
                        }
                    }
                } catch (Exception) {
                } finally {
                    if (hdc != IntPtr.Zero) ReleaseDC(owner.Handle, hdc);
                }
            }
        }

        static void EnsureSkin(Control control) {
            NativeWindow existing;
            if (skinnedControls.TryGetValue(control, out existing)) return;
            var combo = control as ComboBox;
            if (combo != null) { skinnedControls.Add(control, new ComboBoxSkin(combo)); return; }
            if (control is TextBox || control is NumericUpDown) { skinnedControls.Add(control, new BorderSkin(control)); }
        }

        public static void DrawSpectrum(Graphics graphics, Rectangle bounds) {
            if (bounds.Width <= 0 || bounds.Height <= 0) return;
            using (var brush = new LinearGradientBrush(bounds, Primary, Secondary, 0F)) {
                if (Phantom) brush.InterpolationColors = new ColorBlend { Colors = new[] { Primary, Color.FromArgb(74, 98, 255), Color.FromArgb(151, 78, 255), Secondary, Color.FromArgb(179, 134, 255) }, Positions = new[] { 0F, 0.28F, 0.55F, 0.84F, 1F } };
                graphics.FillRectangle(brush, bounds);
            }
        }
        static void DrawTab(object sender, DrawItemEventArgs args) {
            var tabs = (TabControl)sender; if (args.Index < 0 || args.Index >= tabs.TabCount) return;
            var active = args.Index == tabs.SelectedIndex;
            using (var brush = new SolidBrush(active ? Input : Background)) args.Graphics.FillRectangle(brush, args.Bounds);
            TextRenderer.DrawText(args.Graphics, tabs.TabPages[args.Index].Text, tabs.Font, args.Bounds, active ? Cyan : Muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            if (active) DrawSpectrum(args.Graphics, new Rectangle(args.Bounds.Left + 6, args.Bounds.Bottom - 2, Math.Max(1, args.Bounds.Width - 12), 2));
        }
        static void DrawChoice(object sender, DrawItemEventArgs args) {
            var choice = (ComboBox)sender; var selected = (args.State & DrawItemState.Selected) != 0;
            var bg = selected ? Selection : Input;
            using (var brush = new SolidBrush(bg)) args.Graphics.FillRectangle(brush, args.Bounds);
            var text = args.Index >= 0 && args.Index < choice.Items.Count ? choice.GetItemText(choice.Items[args.Index]) : choice.Text;
            TextRenderer.DrawText(args.Graphics, text, choice.Font, new Rectangle(args.Bounds.Left + 6, args.Bounds.Top, Math.Max(0, args.Bounds.Width - 12), args.Bounds.Height), Readable(Text, bg), TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }

        static HoverState EnsureHoverHook(Control control) {
            HoverState state;
            if (!hoverStates.TryGetValue(control, out state)) {
                state = new HoverState();
                hoverStates.Add(control, state);
                control.MouseEnter += delegate { state.Hover = true; control.Invalidate(); };
                control.MouseLeave += delegate { state.Hover = false; state.Pressed = false; control.Invalidate(); };
                control.MouseDown += delegate(object s, MouseEventArgs e) { if (e.Button == MouseButtons.Left) { state.Pressed = true; control.Invalidate(); } };
                control.MouseUp += delegate { if (state.Pressed) { state.Pressed = false; control.Invalidate(); } };
                control.MouseCaptureChanged += delegate { if (state.Pressed) { state.Pressed = false; control.Invalidate(); } };
                control.GotFocus += delegate { state.Focused = true; control.Invalidate(); };
                control.LostFocus += delegate { state.Focused = false; control.Invalidate(); };
            }
            return state;
        }

        static void DrawModernButton(object sender, PaintEventArgs args) {
            var button = (Button)sender;
            if (button is CyberNavigationButton) return;
            var state = EnsureHoverHook(button);
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var parentBg = EffectiveParentBack(button);
            g.Clear(parentBg);

            var rect = new RectangleF(0.5F, 0.5F, Math.Max(1F, button.Width - 1.5F), Math.Max(1F, button.Height - 1.5F));
            float radius = ThemeRadius(button.Height >= 34 ? 6F : 5F);
            bool isSwatch = button.Name == "ThemeAccentButton" || button.Name == "ThemeSecondaryButton";
            bool isHero = button.Name == "StartButton";
            bool isDanger = button.Name == "StopButton" || button.Name == "LogClearAllButton" || button.Name == "LogClearSelectedButton" || button.Name == "LogClearLargeButton";
            bool isProFeature = button.Name == "ArsenalTabTaintButton" || button.Name == "ArsenalTabTaintForwardButton" || button.Name == "ArsenalTabTaintIntersectButton" || button.Name == "ArsenalTabVmpButton";
            bool isSegTab = button.Name == "EvidenceLiveTab" || button.Name == "EvidenceSummaryTab";

            Color fill, borderCol, textCol;
            if (!button.Enabled) {
                fill = Blend(Surface, Input, 0.50);
                borderCol = Color.FromArgb(Theme.Dark ? 95 : 130, Border);
                textCol = Muted;
            } else if (isSwatch) {
                fill = state.Pressed ? Blend(button.BackColor, Color.Black, 0.14) : (state.Hover ? Blend(button.BackColor, Color.White, 0.10) : button.BackColor);
                borderCol = Theme.Dark ? Color.FromArgb(95, Color.White) : Color.FromArgb(70, Color.Black);
                textCol = ButtonText(button.BackColor);
            } else if (isHero) {
                fill = state.Pressed ? Blend(Primary, Color.Black, 0.16) : (state.Hover ? Blend(Primary, Color.White, 0.12) : Primary);
                borderCol = fill;
                textCol = ButtonText(fill);
            } else if (isSegTab) {
                bool activeSeg = button.BackColor.ToArgb() == Selection.ToArgb();
                fill = activeSeg ? Selection : (state.Hover ? Blend(Input, Primary, 0.10) : Input);
                borderCol = activeSeg ? Primary : (state.Hover ? Blend(Border, Primary, 0.45) : Border);
                textCol = activeSeg ? Readable(Primary, fill) : (state.Hover ? Text : Muted);
            } else if (isDanger) {
                fill = state.Pressed ? Blend(Input, Danger, 0.24) : (state.Hover ? Blend(Input, Danger, 0.14) : Input);
                borderCol = state.Hover || state.Pressed ? Danger : Blend(Border, Danger, 0.40);
                textCol = Readable(Danger, fill);
            } else if (isProFeature) {
                fill = state.Pressed ? Blend(Input, Primary, 0.26) : (state.Hover ? Blend(Input, Primary, 0.16) : Blend(Input, Primary, 0.08));
                borderCol = state.Hover || state.Pressed ? Cyan : Blend(Border, Primary, 0.48);
                textCol = Text;
            } else {
                fill = state.Pressed ? Selection : (state.Hover ? Blend(Input, Primary, Theme.Dark ? 0.14 : 0.09) : Input);
                borderCol = state.Focused ? Cyan : (state.Hover || state.Pressed ? Blend(Border, Primary, 0.55) : Border);
                textCol = button.ForeColor != Color.Empty ? Readable(button.ForeColor, fill) : Text;
            }

            using (var brush = new SolidBrush(fill)) FillRounded(g, brush, rect, radius);
            using (var pen = new Pen(borderCol, state.Focused && button.Enabled && !isHero ? 1.4F : 1F)) DrawRounded(g, pen, rect, radius);

            if (isSegTab && button.Enabled && button.BackColor.ToArgb() == Selection.ToArgb()) {
                DrawSpectrum(g, new Rectangle(8, button.Height - 3, Math.Max(4, button.Width - 16), 2));
            }

            var textBounds = new Rectangle(5, 1, Math.Max(0, button.Width - 10), Math.Max(0, button.Height - 2));
            var font = isHero ? new Font(button.Font, FontStyle.Bold) : button.Font;
            try {
                TextRenderer.DrawText(g, button.Text, font, textBounds, textCol, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            } finally {
                if (!ReferenceEquals(font, button.Font)) font.Dispose();
            }
        }

        static void DrawModernCheckBox(object sender, PaintEventArgs args) {
            var check = (CheckBox)sender;
            if (check is ThemeMotionCheckBox) return;
            var state = EnsureHoverHook(check);
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var bg = EffectiveParentBack(check);
            g.Clear(bg);

            int edge = 15;
            int top = Math.Max(1, (check.Height - edge) / 2);
            var box = new RectangleF(1.5F, top + 0.5F, edge, edge);
            bool on = check.Checked;
            bool enabled = check.Enabled;

            Color boxFill, boxBorder;
            if (!enabled) {
                boxFill = on ? Blend(Input, Muted, 0.45) : Blend(Surface, Input, 0.5);
                boxBorder = Color.FromArgb(110, Muted);
            } else if (on) {
                boxFill = state.Pressed ? Blend(Cyan, Color.Black, 0.14) : (state.Hover ? Blend(Cyan, Color.White, 0.10) : Cyan);
                boxBorder = boxFill;
            } else {
                boxFill = state.Hover ? Blend(Input, Primary, 0.08) : Input;
                boxBorder = state.Focused ? Cyan : (state.Hover ? Blend(Border, Primary, 0.60) : Blend(Border, Text, 0.20));
            }

            using (var brush = new SolidBrush(boxFill)) FillRounded(g, brush, box, 3.8F);
            using (var pen = new Pen(boxBorder, 1.35F)) DrawRounded(g, pen, box, 3.8F);

            if (on) {
                var tickCol = enabled ? ButtonText(Cyan) : Surface;
                using (var pen = new Pen(tickCol, 1.85F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round }) {
                    g.DrawLines(pen, new[] {
                        new PointF(box.Left + edge * 0.23F, box.Top + edge * 0.53F),
                        new PointF(box.Left + edge * 0.43F, box.Top + edge * 0.73F),
                        new PointF(box.Left + edge * 0.78F, box.Top + edge * 0.28F)
                    });
                }
            }

            int textLeft = edge + 8;
            var textRect = new Rectangle(textLeft, 0, Math.Max(0, check.Width - textLeft), check.Height);
            TextRenderer.DrawText(g, check.Text, check.Font, textRect, enabled ? Text : Muted, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }

        public static void Apply(Control control) {
            control.BackColor = Surface; control.ForeColor = Text;
            var label = control as Label;
            if (label != null) { label.BackColor = Color.Transparent; label.ForeColor = label.Font.Size >= 15 ? Cyan : Text; }
            var button = control as Button;
            if (button != null && !(button is CyberNavigationButton)) {
                button.FlatStyle = FlatStyle.Flat; button.FlatAppearance.BorderSize = 0; button.FlatAppearance.BorderColor = Border;
                button.FlatAppearance.MouseOverBackColor = Blend(Input, Primary, 0.10); button.FlatAppearance.MouseDownBackColor = Selection;
                button.BackColor = Input; button.ForeColor = Text; button.Cursor = Cursors.Hand;
                EnsureHoverHook(button);
                button.Paint -= DrawModernButton; button.Paint += DrawModernButton;
            }
            if (control is TextBoxBase || control is ComboBox || control is ListBox || control is NumericUpDown) { control.BackColor = Input; control.ForeColor = Text; }
            var edit = control as TextBoxBase; if (edit != null) edit.BorderStyle = BorderStyle.FixedSingle;
            var num = control as NumericUpDown; if (num != null) { num.BorderStyle = BorderStyle.FixedSingle; foreach (Control sub in num.Controls) EnsureNativeTheme(sub); }
            var choice = control as ComboBox;
            if (choice != null) {
                choice.FlatStyle = FlatStyle.Flat;
                if (choice.DropDownStyle == ComboBoxStyle.DropDownList) {
                    choice.DrawMode = DrawMode.OwnerDrawFixed;
                    choice.ItemHeight = Math.Max(20, choice.Font.Height + 4);
                    choice.DrawItem -= DrawChoice; choice.DrawItem += DrawChoice;
                }
            }
            if (control is TextBox || control is ComboBox || control is NumericUpDown) EnsureSkin(control);
            if (control is ScrollableControl || control is TextBoxBase || control is DataGridView || control is ListBox || control is ComboBox) EnsureNativeTheme(control);
            var rich = control as RichTextBox; if (rich != null) rich.BorderStyle = BorderStyle.None;
            var split = control as SplitContainer;
            if (split != null) {
                split.BackColor = Blend(Surface, Border, 0.75);
                split.Panel1.BackColor = Surface;
                split.Panel2.BackColor = Surface;
            }
            var check = control as CheckBox;
            if (check != null) {
                if (check is ThemeMotionCheckBox) { check.FlatStyle = FlatStyle.Flat; check.BackColor = Surface; }
                else {
                    check.FlatStyle = FlatStyle.Flat; check.BackColor = Color.Transparent; check.ForeColor = Text; check.Cursor = Cursors.Hand;
                    EnsureHoverHook(check);
                    check.Paint -= DrawModernCheckBox; check.Paint += DrawModernCheckBox;
                }
            }
            var grid = control as DataGridView;
            if (grid != null) {
                grid.EnableHeadersVisualStyles = false; grid.BackgroundColor = Surface; grid.BorderStyle = BorderStyle.None;
                grid.GridColor = Blend(Surface, Border, 0.55); grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
                grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None; grid.ColumnHeadersHeight = 36;
                grid.ColumnHeadersDefaultCellStyle.BackColor = Input; grid.ColumnHeadersDefaultCellStyle.ForeColor = Cyan;
                grid.ColumnHeadersDefaultCellStyle.Font = control.Font;
                grid.DefaultCellStyle.BackColor = Surface; grid.DefaultCellStyle.ForeColor = Text;
                grid.DefaultCellStyle.SelectionBackColor = Selection; grid.DefaultCellStyle.SelectionForeColor = Readable(Text, Selection);
                grid.AlternatingRowsDefaultCellStyle.BackColor = Blend(Surface, Background, 0.35);
                grid.RowTemplate.Height = grid.Name == "LogTable" ? TraceWindow.LogRowHeight(grid) : 30;
                if (grid.Name == "LogTable") foreach (DataGridViewRow row in grid.Rows) row.Height = grid.RowTemplate.Height;
                foreach (DataGridViewRow row in grid.Rows) { row.DefaultCellStyle.ForeColor = Color.Empty; row.DefaultCellStyle.BackColor = Color.Empty; }
            }
            var tabs = control as TabControl;
            if (tabs != null && !(tabs is CyberWorkspaceTabs)) {
                tabs.DrawMode = TabDrawMode.OwnerDrawFixed; tabs.SizeMode = TabSizeMode.Normal; tabs.Padding = new Point(14, 7);
                tabs.DrawItem -= DrawTab; tabs.DrawItem += DrawTab;
            }
            foreach (Control child in control.Controls) Apply(child);
        }
    }

    public sealed class KpiCardPanel : TableLayoutPanel {
        public int StripeKind;
        public KpiCardPanel() { DoubleBuffered = true; }
        protected override void OnPaintBackground(PaintEventArgs e) {
            var stripe = StripeKind == 2 ? CyberPalette.Amber : (StripeKind == 1 ? CyberPalette.Pink : CyberPalette.Cyan);
            CyberPalette.PaintKpiCard(this, e, stripe);
        }
    }

    public sealed class FramedCodePanel : Panel {
        public FramedCodePanel() { DoubleBuffered = true; }
        protected override void OnPaintBackground(PaintEventArgs e) {
            CyberPalette.PaintFramedSurface(this, e);
        }
    }

    public sealed class CyberHeaderPanel : TableLayoutPanel {
        public double AnimationPhase;
        public bool Animate;
        Color cachedPrimary, cachedSecondary, cachedSurface;
        SolidBrush glowPrimary, glowSecondary;
        readonly SolidBrush[] sparkBrushes = new SolidBrush[6];
        Pen diagonalPen;
        public CyberHeaderPanel() { DoubleBuffered = true; }
        void ReleaseCache() {
            if (glowPrimary != null) { glowPrimary.Dispose(); glowPrimary = null; }
            if (glowSecondary != null) { glowSecondary.Dispose(); glowSecondary = null; }
            if (diagonalPen != null) { diagonalPen.Dispose(); diagonalPen = null; }
            for (int i = 0; i < sparkBrushes.Length; ++i) if (sparkBrushes[i] != null) { sparkBrushes[i].Dispose(); sparkBrushes[i] = null; }
        }
        void EnsureCache() {
            if (glowPrimary != null && cachedPrimary == CyberPalette.Primary && cachedSecondary == CyberPalette.Secondary && cachedSurface == CyberPalette.Surface) return;
            ReleaseCache();
            cachedPrimary = CyberPalette.Primary; cachedSecondary = CyberPalette.Secondary; cachedSurface = CyberPalette.Surface;
            glowPrimary = new SolidBrush(Color.FromArgb(32, cachedPrimary));
            glowSecondary = new SolidBrush(Color.FromArgb(32, cachedSecondary));
            diagonalPen = new Pen(CyberPalette.Blend(cachedSurface, cachedSecondary, 0.30));
            for (int i = 0; i < 6; ++i) {
                var c = i % 2 == 0 ? cachedPrimary : cachedSecondary;
                sparkBrushes[i] = new SolidBrush(Color.FromArgb(150 + (i % 3) * 35, c));
            }
        }
        protected override void Dispose(bool disposing) {
            if (disposing) ReleaseCache();
            base.Dispose(disposing);
        }
        void DrawSmoke(Graphics graphics) {
            var phase = AnimationPhase * Math.PI * 2;
            for (int layer = 0; layer < 8; ++layer) {
                var drift = (AnimationPhase * 0.38 + layer / 8.0) % 1.0;
                var width = 220 + layer % 3 * 65;
                var x = (float)(drift * (Width + width) - width);
                var y = (float)(Height * 0.25 + Math.Sin(phase * 0.7 + layer * 1.4) * 15);
                using (var cloud = new GraphicsPath()) {
                    cloud.AddEllipse(x, y, width, 70 + layer % 3 * 14);
                    using (var brush = new PathGradientBrush(cloud)) {
                        brush.CenterColor = Color.FromArgb(38 + layer % 3 * 10, layer % 2 == 0 ? CyberPalette.Primary : CyberPalette.Secondary);
                        brush.SurroundColors = new[] { Color.Transparent };
                        graphics.FillPath(brush, cloud);
                    }
                }
            }
            for (int layer = 0; layer < 2; ++layer) {
                float wave = (float)Math.Sin(phase + layer * 2.1) * 18, middle = Height * 0.62F;
                using (var ribbon = new GraphicsPath()) {
                    ribbon.AddBezier(-40, middle + wave, Width * 0.3F, middle - 32 - wave, Width * 0.7F, middle + 28 + wave, Width + 40, middle - wave);
                    ribbon.AddBezier(Width + 40, middle + 24 - wave, Width * 0.7F, middle + 50 + wave, Width * 0.3F, middle - 6 - wave, -40, middle + 24 + wave);
                    ribbon.CloseFigure();
                    using (var brush = new PathGradientBrush(ribbon)) {
                        brush.CenterColor = Color.FromArgb(56, layer == 0 ? CyberPalette.Primary : CyberPalette.Secondary);
                        brush.SurroundColors = new[] { Color.Transparent };
                        graphics.FillPath(brush, ribbon);
                    }
                }
            }
        }
        protected override void OnPaint(PaintEventArgs args) {
            base.OnPaint(args);
            EnsureCache();
            var g = args.Graphics;
            var oldSmooth = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            string tid = CyberPalette.Theme.Id;

            // Distinct handcrafted per-theme architectural header signature (100% static when motion is off!)
            if (tid == "polar-terminal") {
                using (var scan = new Pen(Color.FromArgb(18, CyberPalette.Primary), 1F)) {
                    for (int y = 4; y < Height - 4; y += 5) g.DrawLine(scan, 0, y, Width, y);
                }
                using (var bracket = new Pen(Color.FromArgb(130, CyberPalette.Primary), 1.5F)) {
                    g.DrawLine(bracket, 0, 8, 0, Height - 10);
                    g.DrawLine(bracket, 0, 8, 8, 8);
                }
            } else if (tid == "aurora-ocean") {
                using (var wave = new GraphicsPath()) {
                    wave.AddBezier(0, Height * 0.78F, Width * 0.28F, Height * 0.18F, Width * 0.66F, Height * 0.92F, Width, Height * 0.32F);
                    wave.AddLine(Width, Height, 0, Height);
                    wave.CloseFigure();
                    using (var brush = new LinearGradientBrush(ClientRectangle, Color.FromArgb(34, CyberPalette.Primary), Color.FromArgb(24, CyberPalette.Secondary), 0F)) {
                        g.FillPath(brush, wave);
                    }
                }
                using (var arc = new Pen(Color.FromArgb(75, CyberPalette.Primary), 1.4F)) {
                    g.DrawBezier(arc, 0, Height * 0.78F, Width * 0.28F, Height * 0.18F, Width * 0.66F, Height * 0.92F, Width, Height * 0.32F);
                }
            } else if (tid == "obsidian-gold") {
                using (var sheen = new LinearGradientBrush(ClientRectangle, Color.FromArgb(22, CyberPalette.Primary), Color.Transparent, 25F)) {
                    g.FillRectangle(sheen, ClientRectangle);
                }
                using (var fine = new Pen(Color.FromArgb(60, CyberPalette.Primary), 1F)) {
                    g.DrawLine(fine, 0, Height - 6, Width, Height - 6);
                }
                int cx = Width / 2;
                using (var gem = new SolidBrush(CyberPalette.Primary)) {
                    g.FillPolygon(gem, new[] { new Point(cx, Height - 9), new Point(cx + 4, Height - 6), new Point(cx, Height - 3), new Point(cx - 4, Height - 6) });
                }
            } else if (tid == "frost-lab") {
                using (var dot = new SolidBrush(Color.FromArgb(36, CyberPalette.Primary))) {
                    for (int x = 14; x < Width - 8; x += 22)
                        for (int y = 10; y < Height - 10; y += 18)
                            g.FillEllipse(dot, x, y, 2F, 2F);
                }
            } else if (tid == "phantom" || tid == "phantom-spectrum" || tid == "phantom-smoke") {
                using (var gridPen = new Pen(Color.FromArgb(20, CyberPalette.Primary), 1F)) {
                    for (int x = Width - 260; x < Width - 8; x += 24) g.DrawLine(gridPen, x, 6, x, Height - 8);
                }
            }

            g.SmoothingMode = oldSmooth;
            CyberPalette.DrawSpectrum(args.Graphics, new Rectangle(0, Height - (CyberPalette.Theme.Multicolor ? 3 : 2), Width, CyberPalette.Theme.Multicolor ? 3 : 2));
            if (CyberPalette.Theme.Multicolor) {
                for (int x = Width - 200; x < Width - 12; x += 14) args.Graphics.DrawLine(diagonalPen, x, Height - 14, x + 5, Height - 19);
            }
            if (Animate && CyberPalette.Phantom) {
                args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                if (CyberPalette.Theme.Id == "phantom-smoke") DrawSmoke(args.Graphics);
                var glow = new Rectangle(0, Math.Max(0, Height - 18), Math.Max(1, Width), 18);
                using (var brush = new LinearGradientBrush(glow, Color.Transparent, Color.FromArgb(62, CyberPalette.Primary), 90F)) args.Graphics.FillRectangle(brush, glow);
                for (int trail = 0; trail < 2; ++trail) {
                    var position = (AnimationPhase * (trail == 0 ? 1 : -0.7) + trail * 0.5) % 1.0;
                    if (position < 0) position += 1;
                    var region = new RectangleF((float)(position * (Width + 240) - 240), Height - 11 + trail * 5, 240, trail == 0 ? 3.5F : 2.5F);
                    using (var brush = new LinearGradientBrush(region, Color.Transparent, CyberPalette.Primary, 0F)) {
                        brush.InterpolationColors = new ColorBlend { Colors = new[] { Color.Transparent, Color.FromArgb(190, CyberPalette.Primary), Color.White, Color.FromArgb(190, CyberPalette.Secondary), Color.Transparent }, Positions = new[] { 0F, 0.4F, 0.5F, 0.62F, 1F } };
                        args.Graphics.FillRectangle(brush, region);
                    }
                }
                var count = CyberPalette.Theme.Multicolor ? 22 : 14;
                for (int i = 0; i < count; ++i) {
                    var x = (float)(((AnimationPhase * 0.7 + i / (double)count) % 1.0) * Width);
                    var y = Height - 13 + (float)Math.Sin(AnimationPhase * Math.PI * 2 + i * 1.8) * 3.5F;
                    args.Graphics.FillEllipse(i % 2 == 0 ? glowPrimary : glowSecondary, x - 3, y - 3, 8, 8);
                    args.Graphics.FillEllipse(sparkBrushes[i % 6], x, y, 2.5F, 2.5F);
                }
            }
        }
    }

    public sealed class ThemeMotionCheckBox : CheckBox {
        string stateText = "已开启";
        bool hover, pressed;
        public string StateText { get { return stateText; } set { if (stateText != value) { stateText = value; Invalidate(); } } }
        public ThemeMotionCheckBox() {
            AutoSize = false; AutoCheck = true; ThreeState = false; Cursor = Cursors.Hand;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        protected override void OnCheckedChanged(EventArgs args) { base.OnCheckedChanged(args); Invalidate(); }
        protected override void OnPaint(PaintEventArgs args) {
            var background = BackColor != Color.Transparent ? BackColor : CyberPalette.EffectiveParentBack(this);
            var g = args.Graphics;
            g.Clear(background);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var enabled = Enabled;
            var checkedNow = Checked;
            var lockedChecked = checkedNow && !enabled;

            // Sleek modern 18x18 rounded checkbox (covers x=4..22 for direct click targets)
            int edge = 18;
            int top = Math.Max(2, (Height - edge) / 2);
            var box = new RectangleF(4F, top, edge, edge);
            float radius = 4.5F;

            var accent = enabled ? CyberPalette.Cyan : CyberPalette.Muted;
            var idleFill = hover && enabled ? CyberPalette.Blend(CyberPalette.Input, CyberPalette.Primary, 0.10) : CyberPalette.Input;
            var lockedFill = CyberPalette.Blend(CyberPalette.Input, CyberPalette.Muted, 0.45);
            var boxFill = checkedNow && enabled
                ? (pressed ? CyberPalette.Blend(accent, Color.Black, 0.14) : (hover ? CyberPalette.Blend(accent, Color.White, 0.10) : accent))
                : (lockedChecked ? lockedFill : idleFill);

            // Soft subtle focus/hover halo (never a detached chunky double square!)
            if (enabled && (hover || pressed || Focused)) {
                var haloCol = checkedNow ? Color.FromArgb(pressed ? 90 : 52, CyberPalette.Cyan) : Color.FromArgb(pressed ? 75 : 42, CyberPalette.Primary);
                using (var halo = new SolidBrush(haloCol)) CyberPalette.FillRounded(g, halo, new RectangleF(box.Left - 2.5F, box.Top - 2.5F, box.Width + 5F, box.Height + 5F), radius + 2F);
            }

            using (var fill = new SolidBrush(boxFill)) CyberPalette.FillRounded(g, fill, box, radius);

            var borderCol = checkedNow && enabled ? accent
                : lockedChecked ? CyberPalette.Blend(CyberPalette.Muted, CyberPalette.Cyan, 0.30)
                : enabled ? (hover || pressed ? CyberPalette.Blend(CyberPalette.Border, CyberPalette.Primary, 0.65) : CyberPalette.Blend(CyberPalette.Border, CyberPalette.Text, 0.25))
                : Color.FromArgb(120, CyberPalette.Muted);
            using (var pen = new Pen(borderCol, checkedNow && enabled ? 1.5F : 1.4F)) CyberPalette.DrawRounded(g, pen, box, radius);

            if (checkedNow) {
                var tickCol = enabled ? CyberPalette.ButtonText(CyberPalette.Cyan) : CyberPalette.Surface;
                using (var pen = new Pen(tickCol, 2.0F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round }) {
                    g.DrawLines(pen, new[] {
                        new PointF(box.Left + edge * 0.24F, box.Top + edge * 0.53F),
                        new PointF(box.Left + edge * 0.43F, box.Top + edge * 0.72F),
                        new PointF(box.Left + edge * 0.78F, box.Top + edge * 0.29F)
                    });
                }
            } else if (!enabled) {
                using (var dash = new Pen(CyberPalette.Muted, 1.1F) { DashStyle = DashStyle.Dash }) {
                    CyberPalette.DrawRounded(g, dash, new RectangleF(box.Left + 3F, box.Top + 3F, edge - 6F, edge - 6F), 2.5F);
                }
            }

            if (lockedChecked) {
                var badge = new RectangleF(box.Right - 6F, box.Top - 4F, 9F, 9F);
                using (var body = new SolidBrush(CyberPalette.Muted)) CyberPalette.FillRounded(g, body, new RectangleF(badge.Left, badge.Top + 3.5F, badge.Width, badge.Height - 3.5F), 1.5F);
                using (var shackle = new Pen(CyberPalette.Muted, 1.3F)) g.DrawArc(shackle, badge.Left + 1.8F, badge.Top, badge.Width - 3.6F, 6.5F, 180, 180);
            }

            // Sleek rounded status pill on the right
            var statusLabel = lockedChecked ? "锁定" : stateText;
            var pillFont = Font;
            int pillTextW = TextRenderer.MeasureText(statusLabel, pillFont).Width;
            int pillW = Math.Min(Math.Max(46, pillTextW + 12), Math.Max(46, Width / 2));
            int pillH = Math.Min(Height - 6, Math.Max(20, Font.Height + 6));
            int pillTop = Math.Max(2, (Height - pillH) / 2);
            var pillRect = new RectangleF(Width - pillW - 3F, pillTop, pillW, pillH);

            var pillFill = checkedNow && enabled
                ? Color.FromArgb(CyberPalette.Theme.Dark ? 36 : 26, CyberPalette.Cyan)
                : Color.FromArgb(CyberPalette.Theme.Dark ? 24 : 18, CyberPalette.Muted);
            var pillBorder = checkedNow && enabled
                ? Color.FromArgb(CyberPalette.Theme.Dark ? 95 : 85, CyberPalette.Cyan)
                : Color.FromArgb(CyberPalette.Theme.Dark ? 65 : 75, CyberPalette.Border);
            using (var pBrush = new SolidBrush(pillFill)) CyberPalette.FillRounded(g, pBrush, pillRect, pillH * 0.45F);
            using (var pPen = new Pen(pillBorder, 1F)) CyberPalette.DrawRounded(g, pPen, pillRect, pillH * 0.45F);

            var statusColor = checkedNow && enabled ? CyberPalette.Cyan : (enabled ? CyberPalette.Muted : Color.FromArgb(140, CyberPalette.Muted));
            TextRenderer.DrawText(g, statusLabel, pillFont, Rectangle.Round(pillRect), statusColor, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);

            int textLeft = (int)box.Right + 9;
            int textWidth = Math.Max(0, (int)pillRect.Left - textLeft - 6);
            TextRenderer.DrawText(g, Text, Font, new Rectangle(textLeft, 0, textWidth, Height), enabled ? CyberPalette.Text : CyberPalette.Muted, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }
        protected override void OnEnabledChanged(EventArgs args) { base.OnEnabledChanged(args); Cursor = Enabled ? Cursors.Hand : Cursors.Default; Invalidate(); }
        protected override void OnTextChanged(EventArgs args) { base.OnTextChanged(args); Invalidate(); }
        protected override void OnMouseEnter(EventArgs args) { base.OnMouseEnter(args); hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs args) { base.OnMouseLeave(args); hover = false; Invalidate(); }
        protected override void OnMouseDown(MouseEventArgs args) { base.OnMouseDown(args); if (args.Button == MouseButtons.Left) { pressed = true; Invalidate(); } }
        protected override void OnMouseUp(MouseEventArgs args) { base.OnMouseUp(args); if (!pressed) return; pressed = false; Invalidate(); }
        protected override void OnMouseCaptureChanged(EventArgs args) { base.OnMouseCaptureChanged(args); if (!pressed) return; pressed = false; Invalidate(); }
    }

    public sealed class CyberWorkspaceTabs : TabControl {
        public CyberWorkspaceTabs() { Appearance = TabAppearance.FlatButtons; ItemSize = new Size(1, 1); SizeMode = TabSizeMode.Fixed; Multiline = true; TabStop = false; }
        public override Rectangle DisplayRectangle { get { return new Rectangle(0, 0, ClientSize.Width, ClientSize.Height); } }
        protected override void WndProc(ref Message message) {
            if (message.Msg == 0x1328 && !DesignMode) { message.Result = new IntPtr(1); return; }
            base.WndProc(ref message);
        }
    }

    public sealed class CyberNavigationButton : Button {
        public bool Selected;
        bool hover;
        protected override void OnPaint(PaintEventArgs args) {
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(CyberPalette.Background);
            var rect = new RectangleF(1F, 1F, Math.Max(1F, Width - 3F), Math.Max(1F, Height - 3F));
            float navRadius = CyberPalette.ThemeRadius(6F);
            var fill = Selected ? CyberPalette.Selection : (hover ? CyberPalette.Blend(CyberPalette.Background, CyberPalette.Surface, 0.85) : CyberPalette.Background);
            if (Selected || hover) {
                using (var brush = new SolidBrush(fill)) CyberPalette.FillRounded(g, brush, rect, navRadius);
            }
            if (Selected) {
                using (var pen = new Pen(CyberPalette.Blend(CyberPalette.Border, CyberPalette.Primary, 0.42), 1F)) CyberPalette.DrawRounded(g, pen, rect, navRadius);
                var pill = new RectangleF(2.5F, 7F, 3.2F, Math.Max(6F, Height - 14F));
                using (var accentBrush = new LinearGradientBrush(pill, CyberPalette.Primary, CyberPalette.Secondary, 90F)) CyberPalette.FillRounded(g, accentBrush, pill, CyberPalette.ThemeRadius(1.8F));
            }
            var textCol = !Enabled ? CyberPalette.Muted : (Selected ? CyberPalette.Readable(CyberPalette.Primary, fill) : (hover ? CyberPalette.Text : CyberPalette.Muted));
            var font = Selected ? new Font(Font, FontStyle.Bold) : Font;
            try {
                TextRenderer.DrawText(g, Text, font, new Rectangle(14, 0, Math.Max(0, Width - 20), Height), textCol, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            } finally {
                if (!ReferenceEquals(font, Font)) font.Dispose();
            }
            if (Focused && ShowFocusCues) {
                using (var focusPen = new Pen(Color.FromArgb(140, CyberPalette.Cyan), 1F) { DashStyle = DashStyle.Dot }) CyberPalette.DrawRounded(g, focusPen, new RectangleF(3F, 3F, Math.Max(1F, Width - 7F), Math.Max(1F, Height - 7F)), 5F);
            }
        }
        protected override void OnMouseEnter(EventArgs args) { base.OnMouseEnter(args); hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs args) { base.OnMouseLeave(args); hover = false; Invalidate(); }
    }

    public sealed partial class TraceWindow {
        readonly CyberWorkspaceTabs workspaces = new CyberWorkspaceTabs { Name = "WorkspaceTabs", Dock = DockStyle.Fill };
        readonly FlowLayoutPanel cyberNavigation = new FlowLayoutPanel { Name = "WorkspaceNavigation", Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Margin = new Padding(0) };
        readonly Dictionary<TabPage, CyberNavigationButton> workspaceNavigation = new Dictionary<TabPage, CyberNavigationButton>();
        readonly ComboBox captureSection = new ComboBox { Name = "CaptureSectionSelector", Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList };
        readonly Label editionBadge = new Label { Name = "EditionBadge", AutoSize = true, Padding = new Padding(12, 5, 12, 5), Text = "ENGINE / CONNECTING", Font = new Font("Consolas", 9F, FontStyle.Bold) };
        TabPage captureWorkspace, logManagementWorkspace;
        bool finishingCyber, changingTheme, cyberEditionKnown;
        bool navigationLayoutPending;
        ThemePreferences themePreferences;
        CyberHeaderPanel cyberHeader;
        readonly System.Windows.Forms.Timer themeAnimation = new System.Windows.Forms.Timer { Interval = 65 };
        readonly System.Diagnostics.Stopwatch themeAnimationClock = new System.Diagnostics.Stopwatch();
        readonly ThemeMotionCheckBox themeMotion = new ThemeMotionCheckBox { Name = "ThemeMotionToggle", Text = "动态光效", Dock = DockStyle.Fill, Margin = new Padding(0) };
        readonly ComboBox themeSelector = new ComboBox { Name = "ThemeSelector", Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, DropDownWidth = 255 };
        readonly Button primaryColor = new Button { Name = "ThemeAccentButton", Text = "主色", Dock = DockStyle.Fill };
        readonly Button secondaryColor = new Button { Name = "ThemeSecondaryButton", Text = "辅色", Dock = DockStyle.Fill };
        readonly Label themeStatus = new Label { Name = "ThemeStatus", Dock = DockStyle.Fill, Text = "外观仅保存在本机，不影响采集。", Font = new Font("Microsoft YaHei UI", 8F), Margin = new Padding(0), AutoEllipsis = true };
        readonly Label themeCaption = new Label { Name = "ThemeCaption", Dock = DockStyle.Fill, Font = new Font("Consolas", 8.5F), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true };

        void BuildCyberWindow(Control captureBody) {
            var root = new TableLayoutPanel { Name = "CyberRoot", Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(16, 0, 16, 0) };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 88)); root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); root.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
            var header = new CyberHeaderPanel { Name = "CyberHeader", Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Padding = new Padding(6, 8, 2, 14) };
            cyberHeader = header;
            header.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55)); header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
            try { Icon = Icon.ExtractAssociatedIcon(typeof(TraceWindow).Assembly.Location); } catch (Exception) { }
            var brand = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Margin = new Padding(0) };
            brand.RowStyles.Add(new RowStyle(SizeType.Absolute, 36)); brand.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            brand.Controls.Add(new Label { Name = "BrandTitle", Text = "V8 TRACE / 浏览器采集", Dock = DockStyle.Fill, Font = new Font("Microsoft YaHei UI", 17F, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true }, 0, 0);
            brand.Controls.Add(themeCaption, 0, 1);
            var status = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1 };
            status.RowStyles.Add(new RowStyle(SizeType.Absolute, 30)); status.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            editionBadge.Anchor = AnchorStyles.Right | AnchorStyles.Top;
            editionBadge.Paint += PaintEditionBadge;
            status.Controls.Add(editionBadge, 0, 0);
            phase.Dock = DockStyle.Fill; phase.AutoEllipsis = true; phase.TextAlign = ContentAlignment.MiddleRight; status.Controls.Add(phase, 0, 1);
            header.Controls.Add(brand, 0, 0); header.Controls.Add(status, 1, 0);
            root.Controls.Add(header, 0, 0);
            var body = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Margin = new Padding(0) };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 198)); body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            var navigation = new TableLayoutPanel { Name = "CyberSidebar", Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(0, 12, 14, 6), Margin = new Padding(0) };
            navigation.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            navigation.RowStyles.Add(new RowStyle(SizeType.Absolute, 28)); navigation.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); navigation.RowStyles.Add(new RowStyle(SizeType.Absolute, 206));
            navigation.Paint += delegate(object s, PaintEventArgs e) {
                using (var pen = new Pen(Color.FromArgb(CyberPalette.Theme.Dark ? 85 : 140, CyberPalette.Border), 1F)) {
                    e.Graphics.DrawLine(pen, navigation.Width - 1, 10, navigation.Width - 1, navigation.Height - 10);
                }
            };
            navigation.Controls.Add(new Label { Text = "WORKSPACE / 工作区", Dock = DockStyle.Fill, Font = new Font("Consolas", 8F, FontStyle.Bold), Margin = new Padding(4, 0, 0, 0) }, 0, 0);
            navigation.Controls.Add(cyberNavigation, 0, 1);
            cyberNavigation.ClientSizeChanged += delegate { QueueCyberNavigationLayout(); };
            cyberNavigation.Layout += delegate { QueueCyberNavigationLayout(); };
            navigation.Controls.Add(BuildAppearance(), 0, 2);
            body.Controls.Add(navigation, 0, 0); body.Controls.Add(workspaces, 1, 0); root.Controls.Add(body, 0, 1);
            captureWorkspace = new TabPage("采集工作台") { Name = "CaptureWorkspace", Padding = new Padding(6, 6, 0, 0) }; captureWorkspace.Controls.Add(captureBody); workspaces.TabPages.Add(captureWorkspace);
            logManagementWorkspace = new TabPage("日志管理") { Name = "LogManagementTab", Padding = new Padding(0) }; logManagementWorkspace.Controls.Add(BuildLogManagement()); workspaces.TabPages.Add(logManagementWorkspace);
            workspaces.SelectedIndexChanged += delegate { UpdateCyberNavigation(); if (workspaces.SelectedTab == logManagementWorkspace) EnsureLogList(); };
            workspaces.Selecting += delegate(object sender, TabControlCancelEventArgs args) { if (logsDeleting && args.TabPage != logManagementWorkspace) args.Cancel = true; };
            footer.Text = "原始证据完整保留  /  采集结果与证据完整性分别呈现"; footer.Dock = DockStyle.Fill; footer.TextAlign = ContentAlignment.MiddleLeft;
            root.Controls.Add(footer, 0, 2); Controls.Add(root);
        }
        void PaintEditionBadge(object sender, PaintEventArgs args) {
            var badge = (Label)sender;
            var g = args.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(CyberPalette.Surface);
            var rect = new RectangleF(0.5F, 0.5F, Math.Max(1F, badge.Width - 1.5F), Math.Max(1F, badge.Height - 1.5F));
            var accent = advancedAnalysis ? CyberPalette.Pink : CyberPalette.Cyan;
            var fill = CyberPalette.Blend(CyberPalette.Input, accent, CyberPalette.Theme.Dark ? 0.14 : 0.08);
            var border = Color.FromArgb(CyberPalette.Theme.Dark ? 120 : 110, accent);
            using (var b = new SolidBrush(fill)) CyberPalette.FillRounded(g, b, rect, rect.Height * 0.45F);
            using (var p = new Pen(border, 1F)) CyberPalette.DrawRounded(g, p, rect, rect.Height * 0.45F);
            TextRenderer.DrawText(g, badge.Text, badge.Font, badge.ClientRectangle, CyberPalette.Readable(accent, fill), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
        void FinishCyberWindow() {
            finishingCyber = true;
            var evidence = FindCyberControl(this, "EvidenceTabs") as TabControl;
            foreach (var name in new[] { "ConfigurationTab", "IndexedEvidenceTab", "CausalityTab", "McpTab", "CasePromptTab", "ArsenalTab" }) {
                TabPage page = null;
                foreach (TabPage candidate in config.TabPages) if (candidate.Name == name) page = candidate;
                if (page != null) config.TabPages.Remove(page);
                if (page == null && evidence != null) {
                    foreach (TabPage candidate in evidence.TabPages) if (candidate.Name == name) page = candidate;
                    if (page != null) evidence.TabPages.Remove(page);
                }
                if (page != null) workspaces.TabPages.Add(page);
            }
            foreach (TabPage page in config.TabPages) captureSection.Items.Add(page.Text);
            config.SelectedIndex = 0; captureSection.SelectedIndex = 0;
            captureSection.SelectedIndexChanged += delegate { if (captureSection.SelectedIndex >= 0) config.SelectedIndex = captureSection.SelectedIndex; };
            config.SelectedIndexChanged += delegate { if (captureSection.SelectedIndex != config.SelectedIndex) captureSection.SelectedIndex = config.SelectedIndex; };
            var number = 0;
            foreach (TabPage page in workspaces.TabPages) {
                var selected = page;
                var button = new CyberNavigationButton { Name = "Navigate_" + page.Name, Text = (++number).ToString("00") + "   " + page.Text, Width = 176, Height = 38, Margin = new Padding(0, 0, 0, 4), AccessibleName = page.Text, FlatStyle = FlatStyle.Flat, TabStop = true };
                button.Click += delegate { workspaces.SelectedTab = selected; }; workspaceNavigation.Add(page, button); cyberNavigation.Controls.Add(button);
            }
            workspaces.SelectedIndex = 0;
            finishingCyber = false; ApplyCyberTheme(false); ApplyResponsiveCyberLayout(); UpdateCyberNavigation();
        }
        Control BuildAppearance() {
            var panel = new TableLayoutPanel { Name = "ThemeSettings", Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Margin = new Padding(0), Padding = new Padding(0, 10, 0, 0) };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            foreach (var height in new[] { 24, 32, 32, 32, 34, 38 }) panel.RowStyles.Add(new RowStyle(SizeType.Absolute, height));
            panel.Controls.Add(new Label { Text = "外观 / APPEARANCE", Dock = DockStyle.Fill, Font = new Font("Consolas", 8F, FontStyle.Bold), Margin = new Padding(2, 0, 0, 0), TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
            foreach (var theme in ThemePreferences.Themes) themeSelector.Items.Add(theme);
            themeSelector.Margin = new Padding(0, 0, 0, 6);
            themeSelector.SelectedItem = themePreferences.Current; panel.Controls.Add(themeSelector, 0, 1);
            var colors = new TableLayoutPanel { Name = "ThemeColorActions", Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = new Padding(0) }; colors.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50)); colors.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            colors.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            primaryColor.Margin = new Padding(0, 0, 4, 6); secondaryColor.Margin = new Padding(4, 0, 0, 6);
            colors.Controls.Add(primaryColor, 0, 0); colors.Controls.Add(secondaryColor, 1, 0); panel.Controls.Add(colors, 0, 2);
            var reset = new Button { Name = "ThemeResetButton", Text = "恢复当前主题配色", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 6) }; panel.Controls.Add(reset, 0, 3);
            themeMotion.Checked = themePreferences.Motion; panel.Controls.Add(themeMotion, 0, 4); panel.Controls.Add(themeStatus, 0, 5);
            themeSelector.SelectedIndexChanged += delegate { if (changingTheme || themeSelector.SelectedItem == null) return; themePreferences.Selected = ((ThemeDefinition)themeSelector.SelectedItem).Id; ApplyCyberTheme(true); };
            primaryColor.Click += delegate { ChooseThemeColor(true); }; secondaryColor.Click += delegate { ChooseThemeColor(false); };
            reset.Click += delegate { themePreferences.ResetCurrent(); ApplyCyberTheme(true); };
            themeMotion.CheckedChanged += delegate { if (changingTheme) return; themePreferences.Motion = themeMotion.Checked; UpdateThemeAnimation(); SaveThemePreference(); };
            themeAnimation.Tick += delegate {
                if (!Visible || WindowState == FormWindowState.Minimized || !CyberPalette.Phantom) { UpdateThemeAnimation(); return; }
                if (cyberHeader != null) { cyberHeader.AnimationPhase = themeAnimationClock.Elapsed.TotalSeconds / 5.0; cyberHeader.Invalidate(CyberPalette.Theme.Id == "phantom-smoke" ? cyberHeader.ClientRectangle : new Rectangle(0, Math.Max(0, cyberHeader.Height - 24), cyberHeader.Width, 24)); }
            };
            Shown += delegate { UpdateThemeAnimation(); }; VisibleChanged += delegate { UpdateThemeAnimation(); }; Resize += delegate { UpdateThemeAnimation(); ApplyResponsiveCyberLayout(); };
            return panel;
        }
        void ChooseThemeColor(bool primary) {
            using (var dialog = new ColorDialog { Color = primary ? themePreferences.Primary : themePreferences.Secondary, FullOpen = true, AnyColor = true }) {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                themePreferences.SetColors(primary ? dialog.Color : themePreferences.Primary, primary ? themePreferences.Secondary : dialog.Color); ApplyCyberTheme(true);
            }
        }
        void ApplyCyberTheme(bool save) {
            changingTheme = true; SuspendLayout();
            try {
                CyberPalette.Theme = themePreferences.Current; CyberPalette.Primary = themePreferences.Primary; CyberPalette.Secondary = themePreferences.Secondary;
                ink = CyberPalette.Text; accent = CyberPalette.Cyan;
                CyberPalette.Apply(this); BackColor = CyberPalette.Background; cyberNavigation.BackColor = CyberPalette.Background;
                if (cyberHeader != null) foreach (Control content in cyberHeader.Controls) content.BackColor = Color.Transparent;
                start.BackColor = CyberPalette.Primary; start.ForeColor = CyberPalette.ButtonText(CyberPalette.Primary);
                stop.ForeColor = CyberPalette.Danger; pauseRecording.ForeColor = CyberPalette.Cyan;
                foreach (var button in workspaceNavigation.Values) { button.BackColor = CyberPalette.Background; button.FlatAppearance.BorderSize = 0; }
                foreach (Control control in Controls.Find("CyberRoot", true)) control.BackColor = CyberPalette.Background;
                foreach (Control control in Controls.Find("CyberSidebar", true)) control.BackColor = CyberPalette.Background;
                foreach (Control control in Controls.Find("ThemeSettings", true)) control.BackColor = CyberPalette.Background;
                foreach (Control control in Controls.Find("ThemeColorActions", true)) control.BackColor = CyberPalette.Background;
                themeMotion.BackColor = CyberPalette.Background;
                footer.ForeColor = CyberPalette.Muted; phase.ForeColor = CyberPalette.Cyan; themeStatus.ForeColor = CyberPalette.Muted;
                themeCaption.Text = "ALCOHOL   /   V8 TRACE / 浏览器采集"; themeCaption.ForeColor = CyberPalette.Pink;
                foreach (Control control in Controls.Find("BrandTitle", true)) { control.Text = "V8 TRACE / 浏览器采集"; control.ForeColor = CyberPalette.Theme.Dark ? CyberPalette.Cyan : CyberPalette.Text; }
                if (themePreferences.Current.Id == "classic-simple") foreach (var metric in new[] { eventCount, byteCount, gapCount, elapsed }) metric.ForeColor = CyberPalette.Text;
                primaryColor.BackColor = CyberPalette.Primary; primaryColor.ForeColor = CyberPalette.ButtonText(CyberPalette.Primary); primaryColor.AccessibleDescription = ThemePreferences.Hex(CyberPalette.Primary);
                secondaryColor.BackColor = CyberPalette.Secondary; secondaryColor.ForeColor = CyberPalette.ButtonText(CyberPalette.Secondary); secondaryColor.AccessibleDescription = ThemePreferences.Hex(CyberPalette.Secondary);
                StyleLogActions(); foreach (DataGridViewRow row in logGrid.Rows) if (row.Tag is LogStorageItem && !((LogStorageItem)row.Tag).CanClean) row.DefaultCellStyle.ForeColor = CyberPalette.Muted;
                RefreshCyberEdition(false); ApplyOwnTitleBar();
                var evidence = FindCyberControl(this, "EvidenceTabs") as TabControl; if (evidence != null) StyleEvidenceNavigation(evidence);
                if (save) SaveThemePreference();
                else if (!String.IsNullOrEmpty(themePreferences.Warning)) themeStatus.Text = themePreferences.Warning;
            } finally { ResumeLayout(true); changingTheme = false; UpdateThemeAnimation(); Invalidate(true); }
        }
        void SaveThemePreference() { try { themePreferences.Save(); themeStatus.Text = "已保存 · 下次启动自动恢复。"; } catch (Exception error) { themeStatus.Text = "本次已应用；保存失败：" + error.Message; } }
        Font compactMetricFont, fullMetricFont;
        void QueueCyberNavigationLayout() {
            if (navigationLayoutPending || !IsHandleCreated || closing || IsDisposed) return;
            int width = Math.Max(90, cyberNavigation.ClientSize.Width - cyberNavigation.Padding.Horizontal), height = ClientSize.Height < 760 ? 30 : 38, gap = ClientSize.Height < 760 ? 3 : 4;
            if (workspaceNavigation.Values.All(button => button.Width == width && button.Height == height && button.Margin.Bottom == gap)) return;
            navigationLayoutPending = true;
            BeginInvoke((MethodInvoker)delegate { navigationLayoutPending = false; if (!closing && !IsDisposed) ApplyResponsiveCyberLayout(); });
        }
        void ResizeCyberNavigationButtons() {
            int width = Math.Max(90, cyberNavigation.ClientSize.Width - cyberNavigation.Padding.Horizontal), height = ClientSize.Height < 760 ? 30 : 38, gap = ClientSize.Height < 760 ? 3 : 4;
            cyberNavigation.SuspendLayout();
            try { foreach (var button in workspaceNavigation.Values) { if (button.Width != width) button.Width = width; if (button.Height != height) button.Height = height; if (button.Margin.Bottom != gap) button.Margin = new Padding(0, 0, 0, gap); } }
            finally { cyberNavigation.ResumeLayout(true); }
        }
        void ApplyResponsiveCyberLayout() {
            var compact = ClientSize.Width < 1140;
            if (compactMetricFont == null) { compactMetricFont = new Font("Segoe UI", 14F, FontStyle.Bold); fullMetricFont = new Font("Segoe UI", 18F, FontStyle.Bold); }
            foreach (var metric in new[] { eventCount, byteCount, gapCount, elapsed }) metric.Font = compact ? compactMetricFont : fullMetricFont;
            category.Width = compact ? 92 : 126; filter.Width = compact ? 90 : 176; refresh.Width = compact ? 94 : 120;
            ResizeCyberNavigationButtons();
        }
        void UpdateThemeAnimation() {
            if (IsDisposed || Disposing) return;
            var active = themePreferences != null && themePreferences.Motion && CyberPalette.Phantom && Visible && !closing && WindowState != FormWindowState.Minimized && CyberPalette.SystemAllowsMotion;
            themeMotion.Enabled = true;
            themeMotion.StateText = !themePreferences.Motion ? "已关闭" : !CyberPalette.Phantom ? "静态主题" : !CyberPalette.SystemAllowsMotion ? "遵循系统" : active ? "已开启" : "已暂停";
            themeMotion.AccessibleDescription = "动态光效" + (themePreferences.Motion ? "偏好已开启。" : "偏好已关闭。") + themeMotion.StateText + "；只重绘顶部装饰区域，最小化或系统关闭动画时自动停止。";
            if (active) { if (!themeAnimationClock.IsRunning) themeAnimationClock.Start(); themeAnimation.Start(); } else { themeAnimation.Stop(); themeAnimationClock.Stop(); }
            if (cyberHeader != null) { cyberHeader.Animate = active; cyberHeader.Invalidate(); }
        }
        static Control FindCyberControl(Control root, string name) {
            if (root.Name == name) return root;
            foreach (Control child in root.Controls) { var found = FindCyberControl(child, name); if (found != null) return found; }
            return null;
        }
        void UpdateCyberNavigation() {
            if (finishingCyber) return;
            foreach (var item in workspaceNavigation) { item.Value.Selected = item.Key == workspaces.SelectedTab; item.Value.Invalidate(); }
        }
        void RefreshCyberEdition(bool known) {
            cyberEditionKnown |= known;
            editionBadge.Text = cyberEditionKnown ? (advancedAnalysis ? "PROFESSIONAL" : "COMMUNITY") + "  /  ALCOHOL" : "ENGINE / CONNECTING";
            editionBadge.ForeColor = advancedAnalysis ? CyberPalette.Pink : CyberPalette.Cyan;
            editionBadge.BackColor = CyberPalette.Input;
            editionBadge.Invalidate();
        }
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
        protected override void WndProc(ref Message message) { base.WndProc(ref message); if ((message.Msg == 0x001A || message.Msg == 0x031A) && themePreferences != null) UpdateThemeAnimation(); }
        protected override void OnHandleCreated(EventArgs args) {
            base.OnHandleCreated(args);
            ApplyOwnTitleBar();
        }
        void ApplyOwnTitleBar() { if (!IsHandleCreated) return; try { int dark = CyberPalette.Theme.Dark ? 1 : 0; if (DwmSetWindowAttribute(Handle, 20, ref dark, 4) != 0) DwmSetWindowAttribute(Handle, 19, ref dark, 4); } catch (Exception) { } }
    }
}
