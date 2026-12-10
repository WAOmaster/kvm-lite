// The window: Connect / Screens / Options / Log tabs, the layout editor, screen dimming, the drag catcher.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Windows.Forms;
using Microsoft.Win32;

namespace KvmLite
{
    partial class MainForm
    {
        TextBox tbName, tbCode, tbPeers, tbLog;
        CheckBox chkShowCode;
        NumericUpDown nudPort;
        Button btnStart, btnStop, btnFind, btnNewCode;
        Label lblStatus;
        ListView lvPeers;
        LayoutEditor layoutEditor;
        NotifyIcon tray;
        CatcherForm catcher;
        readonly List<Form> dimForms = new List<Form>();
        readonly bool startHidden;
        public static bool IsAdmin;

        public MainForm(bool hidden)
        {
            startHidden = hidden || cfg.StartHidden;
            Text = "KvmLite - share mouse, keyboard, clipboard and files";
            AutoScaleMode = AutoScaleMode.Font;
            Font = SystemFonts.MessageBoxFont;
            StartPosition = FormStartPosition.CenterScreen;
            Icon = SystemIcons.Application;
            ClientSize = new Size(760, 620);
            MinimumSize = new Size(620, 520);

            var tabs = new TabControl { Dock = DockStyle.Fill };
            tabs.TabPages.Add(BuildConnectTab());
            tabs.TabPages.Add(BuildScreensTab());
            tabs.TabPages.Add(BuildOptionsTab());
            var logPage = new TabPage("Log");
            tbLog = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill };
            logPage.Controls.Add(tbLog);
            tabs.TabPages.Add(logPage);
            Controls.Add(tabs);

            lblStatus = new Label { Text = "Stopped", Dock = DockStyle.Bottom, Height = 30, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(8, 0, 0, 0), Font = new Font(Font, FontStyle.Bold) };
            Controls.Add(lblStatus);

            tray = new NotifyIcon { Icon = SystemIcons.Application, Text = "KvmLite", Visible = true };
            tray.DoubleClick += delegate { ShowWindow(); };
            var menu = new ContextMenu();
            menu.MenuItems.Add("Open", delegate { ShowWindow(); });
            menu.MenuItems.Add("Exit", delegate { Close(); });
            tray.ContextMenu = menu;
            Resize += delegate { if (WindowState == FormWindowState.Minimized) Hide(); };

            catcher = new CatcherForm();
            catcher.FilesEntered += OnCatcherFilesEntered;
            catcher.Dropped += OnCatcherDropped;

            var timer = new Timer { Interval = 1000 };
            timer.Tick += delegate { try { OnTick(); } catch (Exception ex) { LogLine("Timer error: " + ex.Message); } };
            timer.Start();

            SystemEvents.DisplaySettingsChanged += OnDisplayChanged;
            Geo.Refresh();
            LoadLayout();
            Pkg.CleanTemp();
            if (IsAdmin) LogLine("Running with admin rights: admin windows can be controlled too.");
        }

        void ShowWindow() { Show(); WindowState = FormWindowState.Normal; Activate(); }

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden && !IsHandleCreated) { CreateHandle(); value = false; OnShownHidden(); }
            base.SetVisibleCore(value);
        }

        bool shownOnce;
        void OnShownHidden()
        {
            if (shownOnce) return;
            shownOnce = true;
            BeginInvoke((Action)AutoStartIfWanted);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (!shownOnce) { shownOnce = true; AutoStartIfWanted(); }
        }

        void AutoStartIfWanted()
        {
            if ((cfg.AutoStart || startHidden) && cfg.Password.Length >= 6) StartSharing();
        }

        void OnDisplayChanged(object s, EventArgs e) { Geo.Refresh(); var l = dfLink; if (l != null) l.SendInfo(); }

        protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); Native.AddClipboardFormatListener(Handle); }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            StopSharing();
            Native.RemoveClipboardFormatListener(Handle);
            SystemEvents.DisplaySettingsChanged -= OnDisplayChanged;
            Native.RestoreCursor();
            tray.Visible = false;
            base.OnFormClosing(e);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == Native.WM_CLIPBOARDUPDATE) { try { OnClipboardChanged(); } catch (Exception ex) { LogLine("Clipboard error: " + ex.Message); } }
            base.WndProc(ref m);
        }

        // ---------------------------------------------------------------- tabs
        static TableLayoutPanel Grid()
        {
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10), AutoScroll = true };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            return t;
        }

        static Label L(string text) { return new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 7, 3, 3) }; }

        static void Span(TableLayoutPanel t, Control c) { t.Controls.Add(c); t.SetColumnSpan(c, 2); }

        TabPage BuildConnectTab()
        {
            var page = new TabPage("Connect");
            var t = Grid();

            t.Controls.Add(L("This PC's name:"));
            tbName = new TextBox { Text = cfg.Name, Width = 220 };
            t.Controls.Add(tbName);

            t.Controls.Add(L("This PC's address:"));
            t.Controls.Add(new Label { Text = LocalAddresses(), AutoSize = true, Margin = new Padding(3, 7, 3, 3), Font = new Font(Font, FontStyle.Bold) });

            t.Controls.Add(L("Pairing code (same on all):"));
            var codeRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
            tbCode = new TextBox { Text = cfg.Password, UseSystemPasswordChar = true, Width = 200 };
            chkShowCode = new CheckBox { Text = "Show", AutoSize = true, Margin = new Padding(6, 5, 3, 3) };
            chkShowCode.CheckedChanged += delegate { tbCode.UseSystemPasswordChar = !chkShowCode.Checked; };
            btnNewCode = new Button { Text = "New code", AutoSize = true };
            btnNewCode.Click += delegate { tbCode.Text = NewCode(); chkShowCode.Checked = true; };
            codeRow.Controls.AddRange(new Control[] { tbCode, chkShowCode, btnNewCode });
            t.Controls.Add(codeRow);

            t.Controls.Add(L("Port (same on all):"));
            nudPort = new NumericUpDown { Minimum = 1024, Maximum = 65535, Value = Math.Max(1024, cfg.Port), Width = 100 };
            t.Controls.Add(nudPort);

            t.Controls.Add(L("Other PCs' addresses:"));
            tbPeers = new TextBox { Text = cfg.Peers, Multiline = true, Height = 64, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical };
            t.Controls.Add(tbPeers);
            Span(t, new Label { AutoSize = true, ForeColor = SystemColors.GrayText, Text = "One per line. You only need one other PC's address: the rest are learned. Or press Find PCs after Start." });

            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
            btnStart = new Button { Text = "Start", AutoSize = true };
            btnStop = new Button { Text = "Stop", AutoSize = true, Enabled = false };
            btnFind = new Button { Text = "Find PCs", AutoSize = true, Enabled = false };
            btnStart.Click += delegate { StartSharing(); };
            btnStop.Click += delegate { StopSharing(); };
            btnFind.Click += delegate { FindPcs(); };
            buttons.Controls.AddRange(new Control[] { btnStart, btnStop, btnFind });
            Span(t, buttons);

            lvPeers = new ListView { View = View.Details, FullRowSelect = true, Height = 130, Dock = DockStyle.Fill, HeaderStyle = ColumnHeaderStyle.Nonclickable };
            lvPeers.Columns.Add("PC", 160); lvPeers.Columns.Add("Address", 140); lvPeers.Columns.Add("Status", 110); lvPeers.Columns.Add("Jump to it", 120);
            Span(t, lvPeers);

            Span(t, new Label
            {
                AutoSize = true, MaximumSize = new Size(700, 0),
                Text = "Hotkeys (on the PC whose keyboard you use):\r\n" +
                       "  Scroll Lock - bring the pointer back to this PC\r\n" +
                       "  Ctrl+Alt+F1..F8 - jump to PC 1..8 (numbers on the Screens tab)\r\n" +
                       "  Ctrl+Alt+Shift+S - keep the pointer on the current screen    Ctrl+Alt+Shift+G - game mode\r\n" +
                       "  Ctrl+Alt+Shift+L - lock all PCs\r\n" +
                       (IsAdmin ? "Admin mode: admin windows can be controlled too. (Dragging files across screens is blocked by Windows in this mode - use copy/paste.)"
                                : "Normal mode (no admin): admin windows, UAC prompts and the lock screen can't be controlled. See install-admin.cmd.")
            });
            page.Controls.Add(t);
            return page;
        }

        TabPage BuildScreensTab()
        {
            var page = new TabPage("Screens");
            var help = new Label
            {
                Dock = DockStyle.Top, Height = 44, Padding = new Padding(8, 6, 8, 0),
                Text = "Drag the PCs so they match where the screens sit on your desk. Drag one off the grid to remove it. " +
                       "Changes are shared with every connected PC. The number is the Ctrl+Alt+F key that jumps to it."
            };
            layoutEditor = new LayoutEditor { Dock = DockStyle.Fill };
            layoutEditor.GetLayout = () => layout;
            layoutEditor.SelfName = () => cfg.Name;
            layoutEditor.Known = KnownPcs;
            layoutEditor.Changed += OnLayoutEdited;
            page.Controls.Add(layoutEditor);
            page.Controls.Add(help);
            return page;
        }

        // name -> (address, connected) for every PC we know about
        List<Tuple<string, string, bool>> KnownPcs()
        {
            var list = new List<Tuple<string, string, bool>> { Tuple.Create(cfg.Name, "", true) };
            var n = net;
            if (n != null)
                foreach (var p in n.Peers)
                    if (p.Name.Length > 0 && !list.Any(x => string.Equals(x.Item1, p.Name, StringComparison.OrdinalIgnoreCase)))
                        list.Add(Tuple.Create(p.Name, p.EP.Address.ToString(), n.IsConnected(p)));
            var h = dfHost;
            if (h != null)
                foreach (var s in h.Screens)
                    if (!list.Any(x => string.Equals(x.Item1, s.Name, StringComparison.OrdinalIgnoreCase)))
                        list.Add(Tuple.Create(s.Name, "Deskflow", true));
            foreach (var e in layout.Entries)
                if (e.Name.Length > 0 && !list.Any(x => string.Equals(x.Item1, e.Name, StringComparison.OrdinalIgnoreCase)))
                    list.Add(Tuple.Create(e.Name, e.Address, false));
            return list;
        }

        TabPage BuildOptionsTab()
        {
            var page = new TabPage("Options");
            var t = Grid();
            Action save = SaveQuiet;

            Func<string, bool, Action<bool>, CheckBox> Chk = (text, value, set) =>
            {
                var c = new CheckBox { Text = text, Checked = value, AutoSize = true };
                c.CheckedChanged += delegate { set(c.Checked); save(); };
                Span(t, c);
                return c;
            };
            Func<string, int, int, int, Action<int>, NumericUpDown> Num = (text, value, min, max, set) =>
            {
                t.Controls.Add(L(text));
                var n = new NumericUpDown { Minimum = min, Maximum = max, Value = Math.Max(min, Math.Min(max, value)), Width = 90 };
                n.ValueChanged += delegate { set((int)n.Value); save(); };
                t.Controls.Add(n);
                return n;
            };
            Action<string> Head = text => Span(t, new Label { Text = text, AutoSize = true, Font = new Font(Font, FontStyle.Bold), Margin = new Padding(3, 12, 3, 3) });

            Head("Clipboard and files");
            Chk("Share the clipboard (text, formatted text, pictures)", cfg.ShareClipboard, v => cfg.ShareClipboard = v);
            Chk("Share files: copy/paste and drag across screens", cfg.ShareFiles, v => cfg.ShareFiles = v);
            Num("Largest transfer (MB):", cfg.MaxTransferMB, 1, 4096, v => cfg.MaxTransferMB = v);

            Head("Switching screens (each PC uses its own setting)");
            Num("Wait at the edge before switching (ms):", cfg.EdgeDelayMs, 0, 2000, v => cfg.EdgeDelayMs = v);
            Num("Ignore corners (pixels, 0 = off):", cfg.CornerPx, 0, 200, v => cfg.CornerPx = v);
            Chk("Switch only when the edge is touched twice quickly", cfg.DoubleTap, v => cfg.DoubleTap = v);
            Chk("Don't switch while a mouse button is held (file drags still work)", cfg.NoSwitchWhileButton, v => cfg.NoSwitchWhileButton = v);

            Head("While this PC drives another");
            Chk("Dim this PC's screens", cfg.DimInactive, v => cfg.DimInactive = v);
            Chk("Hide this PC's pointer", cfg.HideCursor, v => cfg.HideCursor = v);
            Chk("Match Caps Lock and Num Lock on the other PC", cfg.SyncLocks, v => cfg.SyncLocks = v);

            Head("Mac and Linux (Deskflow, Synergy, Barrier) - applies at next Start");
            t.Controls.Add(L("Join a Deskflow PC (its address):"));
            var tbJoin = new TextBox { Text = cfg.DfJoin, Width = 220 };
            tbJoin.TextChanged += delegate { cfg.DfJoin = tbJoin.Text.Trim(); save(); };
            t.Controls.Add(tbJoin);
            Span(t, new Label { AutoSize = true, MaximumSize = new Size(640, 0), ForeColor = SystemColors.GrayText,
                Text = "This PC becomes a screen of that Deskflow PC. In Deskflow, add a screen named exactly \"" + cfg.Name + "\". Needs no admin and no firewall change." });
            Chk("Let Deskflow PCs connect to this PC (port " + cfg.DfPort + "; Windows may ask an administrator to allow it - install-admin.cmd does)", cfg.DfServe, v => cfg.DfServe = v);
            Chk("Encrypt Deskflow connections (TLS) - must match Deskflow's own setting", cfg.DfTls, v => cfg.DfTls = v);
            var dfButtons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
            var btnFp = new Button { Text = "Show this PC's fingerprint", AutoSize = true };
            btnFp.Click += delegate
            {
                try { using (var c = DfTls.LoadOrCreate()) MessageBox.Show(this, "Deskflow will ask you to confirm this fingerprint:\r\n\r\n" + DfTls.Pretty(DfTls.Fingerprint(c)), "KvmLite"); }
                catch (Exception ex) { MessageBox.Show(this, "Could not create the certificate: " + ex.Message); }
            };
            var btnForget = new Button { Text = "Forget trusted Deskflow PCs", AutoSize = true };
            btnForget.Click += delegate { cfg.DfTrusted = ""; dfRefused.Clear(); save(); LogLine("Forgot all trusted Deskflow PCs."); };
            dfButtons.Controls.AddRange(new Control[] { btnFp, btnForget });
            Span(t, dfButtons);

            Head("Other");
            Chk("Keep this PC awake while I'm working on another PC", cfg.KeepAwake, v => cfg.KeepAwake = v);
            Chk("Connect automatically when opened", cfg.AutoStart, v => cfg.AutoStart = v);
            if (Settings.Installed) Span(t, new Label { Text = "Starts with Windows automatically (admin install).", AutoSize = true });
            else Chk("Start with Windows", StartWithWindows, v => StartWithWindows = v);
            Chk("Start hidden in the tray", cfg.StartHidden, v => cfg.StartHidden = v);

            page.Controls.Add(t);
            return page;
        }

        // ---------------------------------------------------------------- helpers
        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

        static bool StartWithWindows
        {
            get { using (var k = Registry.CurrentUser.OpenSubKey(RunKey)) return k != null && k.GetValue("KvmLite") != null; }
            set
            {
                using (var k = Registry.CurrentUser.CreateSubKey(RunKey))
                {
                    if (value) k.SetValue("KvmLite", "\"" + Application.ExecutablePath + "\" --tray");
                    else k.DeleteValue("KvmLite", false);
                }
            }
        }

        static string NewCode()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            var b = new byte[12];
            using (var r = RandomNumberGenerator.Create()) r.GetBytes(b);
            var s = new char[14]; int j = 0;
            for (int i = 0; i < 12; i++) { if (i == 4 || i == 8) s[j++] = '-'; s[j++] = alphabet[b[i] % alphabet.Length]; }
            return new string(s);
        }

        static string LocalAddresses()
        {
            try
            {
                var ips = Dns.GetHostAddresses(Dns.GetHostName())
                             .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                             .Select(a => a.ToString()).ToArray();
                return ips.Length > 0 ? string.Join("  /  ", ips) : "(no network found)";
            }
            catch { return "(unknown)"; }
        }

        void ReadConnectFields()
        {
            cfg.Name = PcLayout.Clean(tbName.Text);
            cfg.Password = tbCode.Text.Trim();
            cfg.Port = (int)nudPort.Value;
            cfg.Peers = tbPeers.Text.Trim();
        }

        void SetRunning(bool running)
        {
            foreach (Control c in new Control[] { tbName, tbCode, nudPort, tbPeers, btnNewCode }) c.Enabled = !running;
            btnStart.Enabled = !running; btnStop.Enabled = running; btnFind.Enabled = running;
            RefreshPeers();
        }

        void FindPcs()
        {
            if (net == null) return;
            LogLine("Looking for PCs on this network with the same pairing code...");
            int count = 0;
            var t = new Timer { Interval = 1000 };
            t.Tick += delegate { var n = net; if (n != null) n.Discover(); if (++count >= 3 || n == null) { t.Stop(); t.Dispose(); } };
            net.Discover();
            t.Start();
        }

        void RefreshPeers()
        {
            if (lvPeers == null || IsDisposed) return;
            var n = net;
            var order = layout.Ordered();
            lvPeers.BeginUpdate();
            lvPeers.Items.Clear();
            if (n != null)
                foreach (var p in n.Peers)
                {
                    bool up = n.IsConnected(p);
                    int idx = order.FindIndex(e => (p.Name.Length > 0 && string.Equals(e.Name, p.Name, StringComparison.OrdinalIgnoreCase)));
                    var it = new ListViewItem(new[] { p.Label, p.EP.ToString(), up ? "Connected" : "Waiting...", idx >= 0 && idx < 8 ? "Ctrl+Alt+F" + (idx + 1) : "" });
                    if (!up) it.ForeColor = SystemColors.GrayText;
                    lvPeers.Items.Add(it);
                }
            var dh = dfHost;
            if (dh != null)
                foreach (var s in dh.Screens)
                {
                    int idx = order.FindIndex(e => string.Equals(e.Name, s.Name, StringComparison.OrdinalIgnoreCase));
                    lvPeers.Items.Add(new ListViewItem(new[] { s.Name, "Deskflow", "Connected", idx >= 0 && idx < 8 ? "Ctrl+Alt+F" + (idx + 1) : "" }));
                }
            var dl = dfLink;
            if (dl != null)
            {
                var it = new ListViewItem(new[] { "Deskflow PC", cfg.DfJoin.Trim(), dl.Connected ? "Joined" : "Waiting...", "" });
                if (!dl.Connected) it.ForeColor = SystemColors.GrayText;
                lvPeers.Items.Add(it);
            }
            lvPeers.EndUpdate();
            if (layoutEditor != null) layoutEditor.Invalidate();
        }

        void LogLine(string s)
        {
            if (IsDisposed || tbLog == null) return;
            if (InvokeRequired) { try { BeginInvoke((Action)(() => LogLine(s))); } catch { } return; }
            if (tbLog.TextLength > 40000) tbLog.Text = tbLog.Text.Substring(20000);
            tbLog.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + s + Environment.NewLine);
        }

        void SetStatus(string s)
        {
            if (IsDisposed || lblStatus == null) return;
            if (InvokeRequired) { try { BeginInvoke((Action)(() => SetStatus(s))); } catch { } return; }
            lblStatus.Text = s;
            tray.Text = ("KvmLite: " + s).Length > 63 ? "KvmLite" : "KvmLite: " + s;
        }

        // called from anywhere (hooks, receive thread); does the work later on the UI thread
        void UpdateVisuals()
        {
            Ui(() =>
            {
                Mode m; string who; bool locked, game;
                lock (state)
                {
                    m = mode;
                    who = m == Mode.Controlling && target != null ? target.Label : m == Mode.Controlling && dfTarget != null ? dfTarget.Name + " (Deskflow)"
                        : m == Mode.Controlled && controller != null ? controller.Label : m == Mode.Controlled && dfDriving ? "the Deskflow PC" : "";
                    locked = lockedToScreen; game = gameMode;
                }
                string extra = (locked ? "  [locked to screen]" : "") + (game ? "  [game mode]" : "");
                if (m == Mode.Controlling) SetStatus("Driving " + who + "  (Scroll Lock = back)" + extra);
                else if (m == Mode.Controlled) SetStatus("Being driven by " + who);
                else SetStatus(net == null ? "Stopped" : (net.Connected.Length + " other PC(s) connected" + extra));

                bool driving = m == Mode.Controlling;
                if (driving && cfg.HideCursor) Native.HideCursor(); else Native.ShowCursorIfHidden();
                if (driving && cfg.DimInactive) { if (dimForms.Count == 0) foreach (var s in Screen.AllScreens) { var f = new DimForm(s.Bounds); dimForms.Add(f); f.Show(); } }
                else { foreach (var f in dimForms) f.Close(); dimForms.Clear(); }
            });
        }
    }

    // ---------------------------------------------------------------- layout editor
    class LayoutEditor : Control
    {
        public Func<PcLayout> GetLayout;
        public Func<string> SelfName;
        public Func<List<Tuple<string, string, bool>>> Known;
        public event Action<PcLayout> Changed;

        const int Cols = 7, Rows = 5, OX = 3, OY = 2;
        string dragName; Point dragPos;

        public LayoutEditor() { DoubleBuffered = true; ResizeRedraw = true; }

        float S { get { return Font.Height / 15f; } }
        int CellW { get { return (int)(110 * S); } }
        int CellH { get { return (int)(64 * S); } }
        Rectangle GridRect { get { int w = CellW * Cols, h = CellH * Rows; return new Rectangle(Math.Max(8, (Width - w) / 2), 8, w, h); } }
        Rectangle CellRect(int x, int y) { var g = GridRect; return new Rectangle(g.Left + (x + OX) * CellW, g.Top + (y + OY) * CellH, CellW, CellH); }

        List<string> Unplaced(PcLayout l)
        {
            return Known == null ? new List<string>() : Known().Select(k => k.Item1).Where(n => l.Find(n) == null).ToList();
        }

        Rectangle ChipRect(int i)
        {
            var g = GridRect; int w = CellW - 8, h = (int)(30 * S);
            return new Rectangle(g.Left + i * (w + 8), g.Bottom + (int)(34 * S), w, h);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(SystemColors.Window);
            if (GetLayout == null) return;
            var l = GetLayout();
            var known = Known != null ? Known() : new List<Tuple<string, string, bool>>();
            string self = SelfName();
            var order = l.Ordered();

            using (var pen = new Pen(Color.FromArgb(220, 220, 220)))
                for (int x = -OX; x < Cols - OX; x++)
                    for (int y = -OY; y < Rows - OY; y++)
                        g.DrawRectangle(pen, CellRect(x, y));

            foreach (var en in l.Entries)
            {
                if (en.X < -OX || en.X >= Cols - OX || en.Y < -OY || en.Y >= Rows - OY || en.Name == dragName) continue;
                var k = known.FirstOrDefault(x => string.Equals(x.Item1, en.Name, StringComparison.OrdinalIgnoreCase));
                bool up = k != null && k.Item3;
                bool isSelf = string.Equals(en.Name, self, StringComparison.OrdinalIgnoreCase);
                int idx = order.IndexOf(en);
                DrawBox(g, Rectangle.Inflate(CellRect(en.X, en.Y), -6, -6), en.Name.Length > 0 ? en.Name : en.Address + " (waiting)",
                        (isSelf ? "this PC" : up ? "connected" : "offline") + (idx >= 0 && idx < 8 ? "   F" + (idx + 1) : ""), isSelf, up);
            }

            var un = Unplaced(l);
            g.DrawString(un.Count > 0 ? "Not placed yet (drag onto the grid):" : "", Font, SystemBrushes.GrayText, GridRect.Left, GridRect.Bottom + 10 * S);
            for (int i = 0; i < un.Count; i++)
                if (un[i] != dragName)
                {
                    var k = known.First(x => x.Item1 == un[i]);
                    DrawBox(g, ChipRect(i), un[i], "", false, k.Item3);
                }

            if (dragName != null)
                DrawBox(g, new Rectangle(dragPos.X - CellW / 2 + 6, dragPos.Y - CellH / 2 + 6, CellW - 12, CellH - 12), dragName, "", false, true);
        }

        void DrawBox(Graphics g, Rectangle r, string title, string sub, bool self, bool up)
        {
            var fill = self ? Color.FromArgb(220, 235, 255) : up ? Color.FromArgb(225, 245, 225) : Color.FromArgb(240, 240, 240);
            var edge = self ? Color.FromArgb(60, 120, 220) : up ? Color.FromArgb(60, 160, 80) : Color.Gray;
            using (var b = new SolidBrush(fill)) g.FillRectangle(b, r);
            using (var p = new Pen(edge, 2)) g.DrawRectangle(p, r);
            using (var bold = new Font(Font, FontStyle.Bold))
            {
                var fmt = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter };
                var top = new Rectangle(r.X, r.Y, r.Width, sub.Length > 0 ? r.Height * 3 / 5 : r.Height);
                g.DrawString(title, bold, Brushes.Black, top, fmt);
                if (sub.Length > 0) g.DrawString(sub, Font, Brushes.DimGray, new Rectangle(r.X, r.Y + r.Height / 2, r.Width, r.Height / 2), fmt);
            }
        }

        string HitName(Point p)
        {
            var l = GetLayout();
            foreach (var en in l.Entries) if (en.Name.Length > 0 && CellRect(en.X, en.Y).Contains(p)) return en.Name;
            var un = Unplaced(l);
            for (int i = 0; i < un.Count; i++) if (ChipRect(i).Contains(p)) return un[i];
            return null;
        }

        protected override void OnMouseDown(MouseEventArgs e) { dragName = HitName(e.Location); dragPos = e.Location; if (dragName != null) Capture = true; }
        protected override void OnMouseMove(MouseEventArgs e) { if (dragName != null) { dragPos = e.Location; Invalidate(); } }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            if (dragName == null) return;
            string name = dragName; dragName = null; Capture = false;
            var l = GetLayout().Clone();
            var moving = l.Find(name);
            var g = GridRect;
            if (!g.Contains(e.Location))
            {
                if (moving != null) l.Entries.Remove(moving);
            }
            else
            {
                int x = (e.X - g.Left) / CellW - OX, y = (e.Y - g.Top) / CellH - OY;
                var other = l.At(x, y);
                if (other == moving && moving != null) { Invalidate(); return; }
                if (other != null)
                {
                    if (moving != null) { other.X = moving.X; other.Y = moving.Y; }
                    else l.Entries.Remove(other);
                }
                if (moving == null)
                {
                    var k = Known().FirstOrDefault(t => t.Item1 == name);
                    moving = new LayoutEntry { Name = name, Address = k != null ? k.Item2 : "" };
                    l.Entries.Add(moving);
                }
                moving.X = x; moving.Y = y;
            }
            Invalidate();
            var h = Changed;
            if (h != null) h(l);
        }
    }

    // ---------------------------------------------------------------- dims a screen; clicks pass through
    class DimForm : Form
    {
        public DimForm(Rectangle bounds)
        {
            FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; StartPosition = FormStartPosition.Manual;
            Bounds = bounds; BackColor = Color.Black; Opacity = 0.45; TopMost = true;
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ExStyle |= Native.WS_EX_TRANSPARENT | Native.WS_EX_LAYERED | Native.WS_EX_TOOLWINDOW | Native.WS_EX_NOACTIVATE | Native.WS_EX_TOPMOST;
                return cp;
            }
        }
    }

    // ---------------------------------------------------------------- almost invisible drop target used when dragging files across an edge
    class CatcherForm : Form
    {
        public event Action<string[]> FilesEntered, Dropped;
        string[] files;

        public CatcherForm()
        {
            FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; StartPosition = FormStartPosition.Manual;
            Size = new Size(120, 120); BackColor = Color.White; Opacity = 0.02; TopMost = true; AllowDrop = true;
            DragEnter += (s, e) =>
            {
                files = e.Data.GetDataPresent(DataFormats.FileDrop) ? e.Data.GetData(DataFormats.FileDrop) as string[] : null;
                e.Effect = files != null ? DragDropEffects.Copy : DragDropEffects.None;
                if (files != null && FilesEntered != null) FilesEntered(files);
            };
            DragOver += (s, e) => { e.Effect = files != null ? DragDropEffects.Copy : DragDropEffects.None; };
            DragDrop += (s, e) => { var f = files; files = null; if (Dropped != null) Dropped(f); };
        }

        public void ShowAt(Point p)
        {
            Location = new Point(p.X - Width / 2, p.Y - Height / 2);
            if (!Visible) Show();
        }

        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.ExStyle |= Native.WS_EX_TOOLWINDOW | Native.WS_EX_NOACTIVATE | Native.WS_EX_TOPMOST; return cp; }
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--selftest") return SelfTest.Run();
            if (args.Length > 0 && args[0] == "--msi-setup") return MsiSetup.Run(args);
            Native.RestoreCursor();   // in case a previous run ended while the pointer was hidden
            bool created;
            using (var mutex = new System.Threading.Mutex(true, Environment.GetEnvironmentVariable("KVMLITE_MULTI") == "1"
                                 ? "Local\\KvmLite." + AppDomain.CurrentDomain.BaseDirectory.ToLowerInvariant().GetHashCode().ToString("x")
                                 : "Local\\KvmLite.single", out created))
            {
                if (!created) { MessageBox.Show("KvmLite is already running (look in the tray)."); return 1; }
                Native.SetDpiAware();
                try { MainForm.IsAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.ThreadException += (s, e) => { Native.RestoreCursor(); MessageBox.Show("KvmLite error: " + e.Exception.Message); };
                AppDomain.CurrentDomain.UnhandledException += (s, e) => Native.RestoreCursor();
                Application.Run(new MainForm(args.Contains("--tray")));
            }
            return 0;
        }
    }
}
