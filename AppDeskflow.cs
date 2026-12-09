// Deskflow PCs (Mac / Linux / Windows running Deskflow, Synergy or Barrier) taking part in KvmLite.
//  * server mode: Deskflow PCs connect to this PC (TCP 24800) and appear as screens in the layout.
//  * client mode: this PC joins a Deskflow PC as one of its screens (outgoing connection only: no admin, no firewall rule).
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Windows.Forms;

namespace KvmLite
{
    partial class MainForm
    {
        DfServerHost dfHost;
        DfClientLink dfLink;
        DfScreen dfTarget;                 // Deskflow screen this PC is driving (server mode)
        Point dfPos;
        bool dfDriving;                    // a Deskflow PC is driving this one (client mode)
        class DfPressed { public ushort Vk, Scan; public bool Ext; public char Uni; }
        readonly Dictionary<int, DfPressed> dfPressed = new Dictionary<int, DfPressed>();   // client mode: Deskflow key button -> what was pressed here
        readonly Dictionary<uint, uint> dfSentKeys = new Dictionary<uint, uint>();          // server mode: physical key -> KeyID sent on press
        byte[] dfClip; long dfClipVer;
        bool winDown, rAltDown;
        readonly object dfAsk = new object();
        readonly HashSet<string> dfRefused = new HashSet<string>();

        bool DfActive { get { return dfDriving && mode == Mode.Controlled && controller == null; } }

        void StartDeskflow()
        {
            if (!cfg.DfServe && cfg.DfJoin.Trim().Length == 0) return;
            X509Certificate2 cert = null;
            if (cfg.DfTls)
            {
                try { cert = DfTls.LoadOrCreate(); }
                catch (Exception ex) { LogLine("Deskflow: could not create the encryption certificate: " + ex.Message); return; }
                LogLine("Deskflow: this PC's certificate fingerprint is " + DfTls.Pretty(DfTls.Fingerprint(cert)));
            }
            long maxClip = Math.Min((long)cfg.MaxTransferMB << 20, 64L << 20);

            if (cfg.DfServe)
            {
                try
                {
                    var h = new DfServerHost(cfg.DfPort, cert, DfTrust, maxClip);
                    h.Log += LogLine;
                    h.ScreenState += OnDfScreen;
                    h.ClipboardFromScreen += (s, data) => Ui(() => ApplyClip(DfToPkg(data), s.Name));
                    dfHost = h;
                    LogLine("Deskflow PCs can connect to this PC on port " + cfg.DfPort + (cert != null ? " (TLS on)." : " (TLS off)."));
                }
                catch (SocketException ex) { LogLine("Deskflow: port " + cfg.DfPort + " is busy (is Deskflow itself running here?): " + ex.Message); }
            }

            string join = cfg.DfJoin.Trim();
            if (join.Length > 0)
            {
                string host = join; int port = 24800, p;
                int colon = join.LastIndexOf(':');
                if (colon > 0 && int.TryParse(join.Substring(colon + 1), out p) && p > 0 && p < 65536) { host = join.Substring(0, colon); port = p; }
                var l = new DfClientLink(host, port, cfg.Name, cert, DfTrust, () => Geo.Virtual, Native.CursorPos, maxClip);
                l.Log += LogLine;
                l.StateChanged += up => { if (!up) DfLeave(); Ui(RefreshPeers); UpdateVisuals(); };
                l.Enter += DfEnter;
                l.Leave += DfLeave;
                l.MoveAbs += (x, y) => { lock (state) { if (DfActive) { vpos = new Point(x, y); Native.MoveAbs(vpos); } } };
                l.MoveRel += (dx, dy) => { lock (state) { if (DfActive) Native.Mouse(Native.MOUSEEVENTF_MOVE, dx, dy, 0); } };
                l.Button += (b, down) => { lock (state) { if (DfActive && b >= 1 && b <= 5) InjectButton(new[] { 0, 0, 2, 1, 3, 4 }[b], down); } };
                l.Wheel += (dx, dy) =>
                {
                    lock (state)
                    {
                        if (!DfActive) return;
                        if (dy != 0) Native.Mouse(Native.WHEEL, 0, 0, (uint)dy);
                        if (dx != 0) Native.Mouse(Native.HWHEEL, 0, 0, (uint)dx);
                    }
                };
                l.Key += DfKey;
                l.Clipboard += data => Ui(() => ApplyClip(DfToPkg(data), "the Deskflow PC"));
                dfLink = l;
                LogLine("Joining Deskflow PC " + host + ":" + port + " as \"" + cfg.Name + "\" (Deskflow needs a screen with exactly this name).");
            }
        }

        void StopDeskflow()
        {
            lock (state)
            {
                if (dfTarget != null) { dfTarget = null; if (mode == Mode.Controlling && target == null) mode = Mode.Local; }
                if (dfDriving) { DfReleaseKeys(); ReleaseInjected(); dfDriving = false; if (mode == Mode.Controlled && controller == null) mode = Mode.Local; }
                dfSentKeys.Clear();
            }
            var h = dfHost; dfHost = null; if (h != null) h.Dispose();
            var l = dfLink; dfLink = null; if (l != null) l.Dispose();
        }

        // TLS: a Deskflow PC is trusted once the user has checked its fingerprint (same idea as Deskflow's own prompt)
        bool DfTrust(string who, string fp)
        {
            if (cfg.DfTrusted.Split(',').Contains(fp)) return true;
            lock (dfAsk)
            {
                if (cfg.DfTrusted.Split(',').Contains(fp)) return true;
                if (dfRefused.Contains(fp)) return false;
                bool yes = false;
                try
                {
                    Invoke((Action)(() =>
                    {
                        yes = MessageBox.Show(this,
                            who + " wants to connect. Its security fingerprint is:\r\n\r\n" + DfTls.Pretty(fp) +
                            "\r\n\r\nCheck that it matches the fingerprint Deskflow shows on that PC. Trust it?",
                            "KvmLite - new Deskflow PC", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
                    }));
                }
                catch { return false; }
                if (!yes) { dfRefused.Add(fp); LogLine("Did not trust " + who + "."); return false; }
                cfg.DfTrusted = string.Join(",", cfg.DfTrusted.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Concat(new[] { fp }));
                SaveQuiet();
                return true;
            }
        }

        // ================================================================ server mode: this PC drives Deskflow screens
        void OnDfScreen(DfScreen s, bool up)
        {
            if (up) Ui(() => DfScreenArrived(s));
            else
            {
                lock (state)
                {
                    if (dfTarget == s)
                    {
                        dfTarget = null; dfSentKeys.Clear();
                        if (target == null) { mode = Mode.Local; var c = Geo.Center(); Native.SetCursorPos(c.X, c.Y); }
                    }
                }
                UpdateVisuals();
            }
            Ui(RefreshPeers);
        }

        void DfScreenArrived(DfScreen s)
        {
            var l = layout.Clone();
            if (l.Find(s.Name) != null) return;
            if (l.Entries.Count >= 8) { LogLine("The layout is full (8 PCs), so \"" + s.Name + "\" was not placed."); return; }
            var me = l.Find(cfg.Name);
            int y = me != null ? me.Y : 0, x = me != null ? me.X + 1 : 0;
            while (l.At(x, y) != null) x++;
            l.Entries.Add(new LayoutEntry { Name = s.Name, Address = "", X = x, Y = y });
            layout = l;
            PublishLayout();
            LogLine("Placed \"" + s.Name + "\" on the Screens tab - drag it where it really sits.");
        }

        DfScreen DfFor(LayoutEntry e)
        {
            var h = dfHost;
            return e == null || h == null || IsSelf(e) || e.Name.Length == 0 ? null : h.Find(e.Name);
        }

        int DfMask()
        {
            bool altGr = rAltDown && ctrlDown;
            int m = (shiftDown ? 1 : 0) | (winDown ? 0x10 : 0);
            m |= altGr ? 0x20 : (ctrlDown ? 2 : 0) | (altDown ? 4 : 0);
            if (Native.Toggled(Native.VK_CAPITAL)) m |= 0x1000;
            if (Native.Toggled(Native.VK_NUMLOCK)) m |= 0x2000;
            return m;
        }

        static Point DfEdgePoint(Rectangle r, Edge e, float f)
        {
            f = Math.Max(0, Math.Min(1, f));
            switch (e)
            {
                case Edge.Left: return new Point(r.Left + 1, r.Top + (int)(f * (r.Height - 1)));
                case Edge.Right: return new Point(r.Right - 2, r.Top + (int)(f * (r.Height - 1)));
                case Edge.Top: return new Point(r.Left + (int)(f * (r.Width - 1)), r.Top + 1);
                default: return new Point(r.Left + (int)(f * (r.Width - 1)), r.Bottom - 2);
            }
        }

        // caller holds state. travel = direction the pointer was moving (null = middle of the screen)
        void EnterDf(DfScreen s, Edge? travel, float frac)
        {
            if (target != null && net != null) net.SendReliable(target, Proto.ChControl, Proto.Release, null);
            target = null;
            if (dfTarget != null && dfTarget != s) DfLeaveTarget();
            var r = s.Rect;
            dfPos = travel.HasValue ? DfEdgePoint(r, Geo.Opposite(travel.Value), frac) : new Point(r.Left + r.Width / 2, r.Top + r.Height / 2);
            if (mode != Mode.Controlling) { park = Geo.Center(); Native.SetCursorPos(park.X, park.Y); }
            mode = Mode.Controlling;
            dfTarget = s;
            s.Enter(dfPos.X, dfPos.Y, DfMask());
            var clip = dfClip;
            if (clip != null && s.ClipVersionSent != dfClipVer && cfg.ShareClipboard)
            {
                s.ClipVersionSent = dfClipVer;
                ThreadPool.QueueUserWorkItem(_ => s.Clipboard(clip));
            }
            UpdateVisuals();
        }

        // caller holds state
        void DfLeaveTarget()
        {
            if (dfTarget == null) return;
            dfTarget.Leave();
            dfTarget = null;
            dfSentKeys.Clear();
        }

        // caller holds state; dfTarget != null
        void DfForwardMouse(int msg, Native.MSLLHOOKSTRUCT ms, Point pt, int btn)
        {
            var s = dfTarget;
            if (msg == Native.WM_MOUSEMOVE)
            {
                int dx = pt.X - park.X, dy = pt.Y - park.Y;
                if (dx == 0 && dy == 0) return;
                if (gameMode) { s.MoveRel(dx, dy); return; }
                var r = s.Rect;
                int nx = dfPos.X + dx, ny = dfPos.Y + dy;
                Edge? gone = nx < r.Left ? Edge.Left : nx >= r.Right ? Edge.Right : ny < r.Top ? Edge.Top : ny >= r.Bottom ? (Edge?)Edge.Bottom : null;
                if (gone.HasValue && !lockedToScreen)
                {
                    var e = gone.Value;
                    float frac = e == Edge.Left || e == Edge.Right ? (ny - r.Top) / (float)Math.Max(1, r.Height) : (nx - r.Left) / (float)Math.Max(1, r.Width);
                    frac = Math.Max(0, Math.Min(1, frac));
                    var dest = layout.Neighbor(s.Name, e);
                    if (IsSelf(dest))
                    {
                        DfLeaveTarget();
                        mode = Mode.Local;
                        var home = Geo.EdgePoint(Geo.Opposite(e), frac, 3);
                        Native.SetCursorPos(home.X, home.Y);
                        UpdateVisuals();
                        return;
                    }
                    var kp = PeerFor(dest);
                    if (kp != null) { DfLeaveTarget(); target = kp; SendEnter(kp, (byte)Geo.Opposite(e), frac); UpdateVisuals(); return; }
                    var ds = DfFor(dest);
                    if (ds != null && ds != s) { EnterDf(ds, e, frac); return; }
                }
                nx = Math.Max(r.Left, Math.Min(r.Right - 1, nx));
                ny = Math.Max(r.Top, Math.Min(r.Bottom - 1, ny));
                dfPos = new Point(nx, ny);
                s.MoveAbs(nx, ny);
            }
            else if (btn >= 0 && btn <= 4) s.Button(new[] { 1, 3, 2, 4, 5 }[btn], !IsUp(msg));
            else if (msg == Native.WM_MOUSEWHEEL) s.Wheel(0, (short)(ms.mouseData >> 16));
            else if (msg == Native.WM_MOUSEHWHEEL) s.Wheel((short)(ms.mouseData >> 16), 0);
        }

        // caller holds state; dfTarget != null
        void DfForwardKey(uint vk, uint scan, bool ext, bool up)
        {
            uint key = (scan & 0xFF) | (ext ? 0x100u : 0) | (scan == 0 ? 0x200u + vk : 0);
            int button = (int)(key & 0xFFFF);
            uint id;
            if (up)
            {
                if (!dfSentKeys.TryGetValue(key, out id)) return;
                dfSentKeys.Remove(key);
                dfTarget.KeyUp(id, DfMask(), button);
                return;
            }
            if (dfSentKeys.TryGetValue(key, out id)) { dfTarget.KeyRepeat(id, DfMask(), 1, button); return; }
            id = DfKeys.ToKeyId(vk, scan, ext, shiftDown, Native.Toggled(Native.VK_CAPITAL), rAltDown && ctrlDown);
            if (id == 0) return;
            dfSentKeys[key] = id;
            dfTarget.KeyDown(id, DfMask(), button);
        }

        void TrackDfModifiers(uint vk, bool up)
        {
            if (vk == 0x5B || vk == 0x5C) winDown = !up;
            else if (vk == 0xA5) rAltDown = !up;
        }

        // ================================================================ client mode: a Deskflow PC drives this one
        void DfEnter(int x, int y, int mask)
        {
            lock (state)
            {
                if (mode == Mode.Controlling) GoHome(null);
                ReleaseInjected();
                controller = null; target = null;
                mode = Mode.Controlled;
                dfDriving = true;
                remoteLocked = false; remoteRelative = false;
                vpos = new Point(x, y);
                Native.MoveAbs(vpos);
                if (cfg.SyncLocks)
                {
                    if (Native.Toggled(Native.VK_CAPITAL) != ((mask & 0x1000) != 0)) Native.TapVk(Native.VK_CAPITAL);
                    if (Native.Toggled(Native.VK_NUMLOCK) != ((mask & 0x2000) != 0)) Native.TapVk(Native.VK_NUMLOCK);
                }
            }
            UpdateVisuals();
        }

        void DfLeave()
        {
            lock (state)
            {
                if (!dfDriving) return;
                DfReleaseKeys();
                ReleaseInjected();
                dfDriving = false;
                if (mode == Mode.Controlled && controller == null) mode = Mode.Local;
            }
            UpdateVisuals();
        }

        // caller holds state
        void DfReleaseKeys()
        {
            foreach (var p in dfPressed.Values) DfUp(p);
            dfPressed.Clear();
        }

        void DfKey(string kind, uint id, int mask, int button, int count)
        {
            lock (state)
            {
                if (!DfActive) return;
                DfPressed p;
                if (kind == "up")
                {
                    if (dfPressed.TryGetValue(button, out p)) { dfPressed.Remove(button); DfUp(p); }
                    return;
                }
                if (kind == "repeat")
                {
                    if (dfPressed.TryGetValue(button, out p)) for (int i = 0; i < Math.Min(count, 20); i++) DfDown(p);
                    return;
                }
                if (dfPressed.TryGetValue(button, out p)) { dfPressed.Remove(button); DfUp(p); }
                var t = DfKeys.FromKeyId(id);
                if (t == null) return;
                p = new DfPressed();
                bool shortcut = (mask & (0x02 | 0x04 | 0x08 | 0x10)) != 0 && (mask & 0x20) == 0;
                bool shiftHere = (mask & 1) != 0;
                if (t.Unicode || t.Char && !shortcut && (t.AltGr || t.Shift != shiftHere)) p.Uni = t.Ch;   // type the character itself
                else { p.Vk = t.Vk; p.Ext = DfKeys.IsExtended(t.Vk) || id == 0xEF8D; p.Scan = DfKeys.ScanOf(t.Vk); }
                dfPressed[button] = p;
                DfDown(p);
            }
        }

        // caller holds state
        void DfDown(DfPressed p)
        {
            if (p.Uni != 0) { Native.Unicode(p.Uni, false); return; }
            heldKeys.Add(p.Vk | ((uint)(p.Scan & 0x7FFF) << 16) | (p.Ext ? 0x80000000u : 0));
            Native.Key(p.Vk, p.Scan, p.Ext, false);
        }

        void DfUp(DfPressed p)
        {
            if (p.Uni != 0) { Native.Unicode(p.Uni, true); return; }
            heldKeys.Remove(p.Vk | ((uint)(p.Scan & 0x7FFF) << 16) | (p.Ext ? 0x80000000u : 0));
            Native.Key(p.Vk, p.Scan, p.Ext, true);
        }

        // ================================================================ clipboard both ways
        void DfShareClipboard(string text, string html, IDataObject d)
        {
            if (dfHost == null && dfLink == null) return;
            var c = new DfClip { Text = text, Html = DfClipboard.Fragment(html) };
            try { var img = Get(d, DataFormats.Bitmap) as Image; if (img != null) c.Dib = DfClipboard.ImageToDib(img); } catch { }
            if (c.Text == null && c.Html == null && c.Dib == null) return;
            var bytes = DfClipboard.Marshal(c);
            if (bytes.Length > (64 << 20)) { LogLine("Clipboard too big for Deskflow PCs, not shared with them."); return; }
            lock (state) { dfClip = bytes; dfClipVer++; }
            var l = dfLink;
            if (l != null) l.SetClipboard(bytes);
        }

        PkgContent DfToPkg(byte[] data)
        {
            var c = DfClipboard.Unmarshal(data);
            var p = new PkgContent { Text = c.Text, Html = c.Html != null ? DfClipboard.WrapCfHtml(c.Html) : null };
            if (c.Dib != null)
            {
                try
                {
                    using (var img = DfClipboard.DibToImage(c.Dib))
                    using (var ms = new MemoryStream()) { if (img != null) { img.Save(ms, ImageFormat.Png); p.Png = ms.ToArray(); } }
                }
                catch (Exception ex) { LogLine("Got a picture from a Deskflow PC that could not be read: " + ex.Message); }
            }
            return p;
        }
    }
}
