// What KvmLite does: watch this PC's mouse/keyboard, send them to whichever PC the pointer is on,
// replay what other PCs send, keep the layout and clipboard in step.
using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace KvmLite
{
    partial class MainForm : Form
    {
        static readonly Edge[] Edges = { Edge.Left, Edge.Right, Edge.Top, Edge.Bottom };
        const int ChunkSize = 1200;

        readonly Settings cfg = Settings.Load();
        volatile PcLayout layout = new PcLayout();
        Net net;

        readonly object state = new object();
        Mode mode = Mode.Local;
        Peer target, controller;            // who I drive / who drives me
        Point park, vpos;
        bool lockedToScreen, gameMode;      // set here when this PC drives others
        bool remoteLocked, remoteRelative;  // set by the PC driving this one
        readonly HashSet<uint> heldKeys = new HashSet<uint>();    // keys I injected and still hold
        readonly HashSet<int> heldButtons = new HashSet<int>();
        readonly HashSet<uint> localKeys = new HashSet<uint>();   // physical keys whose press stayed on this PC
        readonly HashSet<int> localButtons = new HashSet<int>();
        readonly HashSet<uint> swallowUps = new HashSet<uint>();
        bool ctrlDown, altDown, shiftDown;
        bool atEdge, tapOk; long edgeSince, lastEdgeTap = -100000;

        readonly Stopwatch clock = Stopwatch.StartNew();
        long Now { get { return clock.ElapsedMilliseconds; } }
        long lastPhysical = -100000, lastActivitySent = -100000, lastPeerActivity = -100000, lastAwake = -100000;

        IntPtr mouseHook, keyHook;
        Native.HookProc mouseProc, keyProc;   // fields keep the delegates alive

        // clipboard and files
        int suppressClipUntil;
        string lastClipHash;
        int clipGen, pkgIdSeq;
        class RxPkg { public uint Id; public FileStream Fs; public string Path; public long Total; public bool Ignore; }
        readonly Dictionary<string, RxPkg> rxPkgs = new Dictionary<string, RxPkg>();   // receive thread only

        // file drag across the edge
        bool catcherArmed; Peer catcherPeer; Edge catcherEdge; float catcherFrac;

        // ================================================================ start / stop
        void StartSharing()
        {
            ReadConnectFields();
            if (cfg.Password.Length < 6) { MessageBox.Show(this, "Use a pairing code of at least 6 characters, the same on all PCs (press New code to make one)."); return; }
            if (cfg.Name.Length == 0) { MessageBox.Show(this, "Give this PC a name."); return; }
            try { cfg.Save(); } catch (Exception ex) { LogLine("Could not save settings: " + ex.Message); }

            try { net = new Net(cfg.Port, cfg.Password, cfg.Name); }
            catch (SocketException ex) { MessageBox.Show(this, "Port " + cfg.Port + " is busy (is KvmLite already running?). " + ex.Message); net = null; return; }
            net.Log += LogLine;
            net.PeerState += OnPeerState;
            net.Message += OnMessage;

            LoadLayout();
            foreach (var line in cfg.Peers.Split(new[] { '\r', '\n', ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var ep = ParseEndpoint(line.Trim());
                if (ep != null) net.AddStatic(ep); else LogLine("Could not find a PC called \"" + line.Trim() + "\".");
            }
            AddStaticFromLayout();
            net.Start();
            StartDeskflow();

            Geo.Refresh();
            mouseProc = MouseHook; keyProc = KeyHook;
            IntPtr mod = Native.GetModuleHandle(null);
            mouseHook = Native.SetWindowsHookEx(Native.WH_MOUSE_LL, mouseProc, mod, 0);
            keyHook = Native.SetWindowsHookEx(Native.WH_KEYBOARD_LL, keyProc, mod, 0);
            if (mouseHook == IntPtr.Zero || keyHook == IntPtr.Zero) LogLine("Warning: could not watch the mouse/keyboard (error " + Marshal.GetLastWin32Error() + ").");

            SetRunning(true);
            SetStatus("Waiting for other PCs...");
            LogLine("Started as \"" + cfg.Name + "\" on port " + cfg.Port + ".");
        }

        void StopSharing()
        {
            if (mouseHook != IntPtr.Zero) { Native.UnhookWindowsHookEx(mouseHook); mouseHook = IntPtr.Zero; }
            if (keyHook != IntPtr.Zero) { Native.UnhookWindowsHookEx(keyHook); keyHook = IntPtr.Zero; }
            StopDeskflow();
            lock (state) { ReleaseInjected(); mode = Mode.Local; target = null; controller = null; catcherArmed = false; }
            Interlocked.Increment(ref clipGen);   // cancels clipboard transfers
            var n = net; net = null;
            if (n != null) n.Dispose();
            lock (rxPkgs) { foreach (var r in rxPkgs.Values) CloseRx(r); rxPkgs.Clear(); }
            UpdateVisuals();
            if (IsDisposed) return;
            SetRunning(false);
            SetStatus("Stopped");
        }

        IPEndPoint ParseEndpoint(string text)
        {
            if (text.Length == 0) return null;
            string host = text; int port = cfg.Port;
            int colon = text.LastIndexOf(':');
            int p;
            if (colon > 0 && int.TryParse(text.Substring(colon + 1), out p) && p > 0 && p < 65536) { host = text.Substring(0, colon); port = p; }
            IPAddress ip;
            if (!IPAddress.TryParse(host, out ip))
            {
                try { ip = Dns.GetHostAddresses(host).First(a => a.AddressFamily == AddressFamily.InterNetwork); }
                catch { return null; }
            }
            return ip.AddressFamily == AddressFamily.InterNetwork ? new IPEndPoint(ip, port) : null;
        }

        void OnPeerState(Peer peer, bool up)
        {
            if (up)
            {
                LogLine("Connected to " + peer.Label + " (" + peer.EP.Address + ").");
                Ui(() => PeerArrived(peer));
            }
            else
            {
                LogLine("Lost " + peer.Label + ".");
                lock (state)
                {
                    if (target == peer) { target = null; mode = Mode.Local; }
                    if (controller == peer) { ReleaseInjected(); controller = null; mode = Mode.Local; }
                }
                UpdateVisuals();
            }
            Ui(RefreshPeers);
        }

        void PeerArrived(Peer peer)
        {
            if (net == null) return;
            // remember PCs that connected by themselves (discovery, or they listed us)
            string ip = peer.EP.Address.ToString();
            var known = cfg.Peers.Split(new[] { '\r', '\n', ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).ToList();
            if (!known.Contains(ip) && !known.Contains(peer.EP.ToString()))
            {
                known.Add(peer.EP.Port == cfg.Port ? ip : peer.EP.ToString());
                cfg.Peers = string.Join(Environment.NewLine, known);
                tbPeers.Text = cfg.Peers;
                net.AddStatic(peer.EP);
                SaveQuiet();
            }
            if (AutoPlace(peer)) PublishLayout();
            else if (layout.Version > 0) net.SendReliable(peer, Proto.ChControl, Proto.Layout, Encoding.UTF8.GetBytes(layout.Serialize()));
            SetStatus(net.Connected.Length + " other PC(s) connected");
        }

        // ================================================================ layout
        void LoadLayout()
        {
            var l = PcLayout.Parse(cfg.LayoutText);
            if (l.Entries.Count == 0 && cfg.LegacyEdge.Length > 0 && cfg.Peers.Length > 0)
            {
                // settings from version 1 (two PCs, "other PC sits to my ...")
                Edge e;
                try { e = (Edge)Enum.Parse(typeof(Edge), cfg.LegacyEdge); } catch { e = Edge.Right; }
                int dx, dy; Geo.Delta(e, out dx, out dy);
                var ep = ParseEndpoint(cfg.Peers.Split('\n')[0].Trim());
                l.Entries.Add(new LayoutEntry { Name = cfg.Name, X = 0, Y = 0 });
                if (ep != null) l.Entries.Add(new LayoutEntry { Name = "", Address = ep.Address.ToString(), X = dx, Y = dy });
                l.Version = 1;
            }
            if (l.Find(cfg.Name) == null)
            {
                int x = 0;
                while (l.At(x, 0) != null) x++;
                l.Entries.Add(new LayoutEntry { Name = cfg.Name, X = x, Y = 0 });
            }
            layout = l;
            if (layoutEditor != null) layoutEditor.Invalidate();
        }

        // place a newly seen PC to the right of the others; returns true if the layout changed
        bool AutoPlace(Peer peer)
        {
            if (peer.Name.Length == 0) return false;
            var l = layout.Clone();
            if (l.Find(peer.Name) != null) return false;
            var unnamed = l.Entries.FirstOrDefault(e => e.Name.Length == 0 && e.Address == peer.EP.Address.ToString());
            if (unnamed != null) unnamed.Name = peer.Name;
            else
            {
                if (l.Entries.Count >= 8) return false;
                var me = l.Find(cfg.Name);
                int y = me != null ? me.Y : 0, x = me != null ? me.X + 1 : 0;
                while (l.At(x, y) != null) x++;
                l.Entries.Add(new LayoutEntry { Name = peer.Name, Address = peer.EP.Address.ToString(), X = x, Y = y });
            }
            layout = l;
            return true;
        }

        void PublishLayout()
        {
            var l = layout.Clone();
            l.Version = Math.Max(DateTime.UtcNow.Ticks, layout.Version + 1);
            layout = l;
            cfg.LayoutText = l.Serialize();
            SaveQuiet();
            if (layoutEditor != null) layoutEditor.Invalidate();
            if (net == null) return;
            var body = Encoding.UTF8.GetBytes(cfg.LayoutText);
            foreach (var p in net.Connected) net.SendReliable(p, Proto.ChControl, Proto.Layout, body);
        }

        void ReceiveLayout(string text)
        {
            var l = PcLayout.Parse(text);
            if (l.Version <= layout.Version) return;
            // fill in addresses we know better (the sender may not know its own)
            if (net != null)
                foreach (var e in l.Entries)
                {
                    var p = net.Connected.FirstOrDefault(x => string.Equals(x.Name, e.Name, StringComparison.OrdinalIgnoreCase));
                    if (p != null) e.Address = p.EP.Address.ToString();
                }
            layout = l;
            cfg.LayoutText = l.Serialize();
            SaveQuiet();
            AddStaticFromLayout();
            if (layoutEditor != null) layoutEditor.Invalidate();
            LogLine("Screen layout updated from another PC.");
        }

        void AddStaticFromLayout()
        {
            if (net == null) return;
            foreach (var e in layout.Entries)
            {
                IPAddress ip;
                if (IsSelf(e) || !IPAddress.TryParse(e.Address, out ip)) continue;
                net.AddStatic(new IPEndPoint(ip, cfg.Port));
            }
        }

        public void OnLayoutEdited(PcLayout l)
        {
            layout = l;
            PublishLayout();
        }

        bool IsSelf(LayoutEntry e) { return e != null && string.Equals(e.Name, cfg.Name, StringComparison.OrdinalIgnoreCase); }

        Peer PeerFor(LayoutEntry e)
        {
            var n = net;
            if (e == null || n == null || IsSelf(e)) return null;
            var conn = n.Connected;
            if (e.Name.Length > 0)
            {
                var byName = conn.FirstOrDefault(p => string.Equals(p.Name, e.Name, StringComparison.OrdinalIgnoreCase));
                if (byName != null) return byName;
            }
            return conn.FirstOrDefault(p => e.Name.Length == 0 && p.EP.Address.ToString() == e.Address);
        }

        // ================================================================ hooks (UI thread, keep fast)
        static int ButtonOf(int msg, uint mouseData)
        {
            switch (msg)
            {
                case Native.WM_LBUTTONDOWN: case Native.WM_LBUTTONUP: return 0;
                case Native.WM_RBUTTONDOWN: case Native.WM_RBUTTONUP: return 1;
                case Native.WM_MBUTTONDOWN: case Native.WM_MBUTTONUP: return 2;
                case Native.WM_XBUTTONDOWN: case Native.WM_XBUTTONUP: return (mouseData >> 16) == 2 ? 4 : 3;
                default: return -1;
            }
        }

        static bool IsUp(int msg) { return msg == Native.WM_LBUTTONUP || msg == Native.WM_RBUTTONUP || msg == Native.WM_MBUTTONUP || msg == Native.WM_XBUTTONUP; }

        IntPtr MouseHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (nCode >= 0 && net != null)
                {
                    var ms = (Native.MSLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.MSLLHOOKSTRUCT));
                    int msg = wParam.ToInt32();
                    bool injected = (ms.flags & 1) != 0;
                    var pt = new Point(ms.pt.X, ms.pt.Y);
                    int btn = ButtonOf(msg, ms.mouseData);
                    if (!injected) lastPhysical = Now;
                    lock (state)
                    {
                        if (mode == Mode.Controlling)
                        {
                            if (injected) return (IntPtr)1;
                            // a button pressed before switching is released here, so this PC never keeps it stuck
                            if (btn >= 0 && IsUp(msg) && localButtons.Remove(btn)) return Native.CallNextHookEx(mouseHook, nCode, wParam, lParam);
                            ForwardMouse(msg, ms, pt, btn);
                            return (IntPtr)1;
                        }
                        if (!injected)
                        {
                            if (btn >= 0)
                            {
                                if (IsUp(msg)) { localButtons.Remove(btn); if (btn == 0 && catcherArmed) HideCatcher(); }
                                else localButtons.Add(btn);
                            }
                            if (msg == Native.WM_MOUSEMOVE)
                            {
                                if (mode == Mode.Controlled) Takeback();
                                else if (TryEdge(pt)) return (IntPtr)1;
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { LogLine("Mouse hook error: " + ex.Message); }
            return Native.CallNextHookEx(mouseHook, nCode, wParam, lParam);
        }

        // caller holds state; mode is Local
        bool TryEdge(Point pt)
        {
            if (lockedToScreen || gameMode) return false;
            var lay = layout;
            bool any = false;
            foreach (var e in Edges)
            {
                if (!Geo.AtEdge(pt, e)) continue;
                var n = lay.Neighbor(cfg.Name, e);
                var p = PeerFor(n);
                var ds = p == null ? DfFor(n) : null;
                if (p == null && ds == null) continue;
                any = true;
                if (!atEdge) { atEdge = true; edgeSince = Now; tapOk = Now - lastEdgeTap < 600; lastEdgeTap = Now; }
                if (Geo.InCorner(pt, cfg.CornerPx)) return false;
                if (localButtons.Count > 0)
                {
                    if (cfg.ShareFiles && p != null && localButtons.Count == 1 && localButtons.Contains(0)) { ArmCatcher(pt, e, p); return false; }
                    if (cfg.NoSwitchWhileButton) return false;
                }
                if (cfg.DoubleTap && !tapOk) return false;
                if (Now - edgeSince < cfg.EdgeDelayMs) return false;
                atEdge = false;
                if (p != null) EnterPeer(p, e, Geo.Fraction(pt, e)); else EnterDf(ds, e, Geo.Fraction(pt, e));
                return true;
            }
            if (!any) atEdge = false;
            return false;
        }

        // caller holds state. travel = direction the pointer was moving (null = drop it in the middle)
        void EnterPeer(Peer p, Edge? travel, float frac)
        {
            byte appear = travel.HasValue ? (byte)Geo.Opposite(travel.Value) : Proto.CenterEdge;
            DfLeaveTarget();
            SendEnter(p, appear, frac);
            if (mode != Mode.Controlling) { park = Geo.Center(); Native.SetCursorPos(park.X, park.Y); }
            mode = Mode.Controlling;
            target = p;
            UpdateVisuals();
        }

        void SendEnter(Peer p, byte appear, float frac)
        {
            var b = new byte[7];
            b[0] = appear;
            Buffer.BlockCopy(BitConverter.GetBytes(frac), 0, b, 1, 4);
            b[5] = cfg.SyncLocks ? (byte)((Native.Toggled(Native.VK_CAPITAL) ? 1 : 0) | (Native.Toggled(Native.VK_NUMLOCK) ? 2 : 0)) : (byte)0xFF;
            b[6] = LockFlags();
            net.SendReliable(p, Proto.ChControl, Proto.Enter, b);
        }

        byte LockFlags() { return (byte)((lockedToScreen ? 1 : 0) | (gameMode ? 2 : 0)); }

        // caller holds state
        void GoHome(Point? place)
        {
            if (target != null && net != null) net.SendReliable(target, Proto.ChControl, Proto.Release, null);
            DfLeaveTarget();
            target = null;
            mode = Mode.Local;
            if (place.HasValue) Native.SetCursorPos(place.Value.X, place.Value.Y);
            UpdateVisuals();
        }

        void SwitchTo(Peer p)
        {
            if (p == target && dfTarget == null) return;
            DfLeaveTarget();
            if (target != null && target != p) net.SendReliable(target, Proto.ChControl, Proto.Release, null);
            target = p;
            SendEnter(p, Proto.CenterEdge, 0.5f);
            UpdateVisuals();
        }

        // caller holds state. Someone touched this PC's own mouse while another PC was driving it.
        void Takeback()
        {
            DfReleaseKeys();
            ReleaseInjected();
            dfDriving = false;
            var c = controller;
            controller = null;
            mode = Mode.Local;
            if (c != null && net != null) net.SendReliable(c, Proto.ChControl, Proto.Takeback, null);
            UpdateVisuals();
        }

        void ForwardMouse(int msg, Native.MSLLHOOKSTRUCT ms, Point pt, int btn)
        {
            if (dfTarget != null) { DfForwardMouse(msg, ms, pt, btn); return; }
            var t = target;
            if (t == null) return;
            if (msg == Native.WM_MOUSEMOVE)
            {
                int dx = pt.X - park.X, dy = pt.Y - park.Y;
                if (dx == 0 && dy == 0) return;
                var b = new byte[5];
                Buffer.BlockCopy(BitConverter.GetBytes((short)Math.Max(-32000, Math.Min(32000, dx))), 0, b, 0, 2);
                Buffer.BlockCopy(BitConverter.GetBytes((short)Math.Max(-32000, Math.Min(32000, dy))), 0, b, 2, 2);
                b[4] = (byte)(gameMode ? 1 : 0);
                net.SendUnreliable(t, Proto.Move, b);
            }
            else if (btn >= 0)
                net.SendReliable(t, Proto.ChControl, Proto.Button, new[] { (byte)btn, (byte)(IsUp(msg) ? 0 : 1) });
            else if (msg == Native.WM_MOUSEWHEEL || msg == Native.WM_MOUSEHWHEEL)
            {
                var w = new byte[3];
                w[0] = (byte)(msg == Native.WM_MOUSEHWHEEL ? 1 : 0);
                Buffer.BlockCopy(BitConverter.GetBytes((short)(ms.mouseData >> 16)), 0, w, 1, 2);
                net.SendReliable(t, Proto.ChControl, Proto.Wheel, w);
            }
        }

        IntPtr KeyHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (nCode >= 0 && net != null)
                {
                    var kb = (Native.KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.KBDLLHOOKSTRUCT));
                    if ((kb.flags & 0x10) == 0)   // physical keys only
                    {
                        bool up = (kb.flags & 0x80) != 0;
                        uint vk = kb.vkCode;
                        lastPhysical = Now;
                        lock (state)
                        {
                            TrackModifiers(vk, up);
                            if (up && swallowUps.Remove(vk)) return (IntPtr)1;
                            if (!up && Hotkey(vk)) { swallowUps.Add(vk); return (IntPtr)1; }
                            if (mode == Mode.Controlling)
                            {
                                if (up && localKeys.Remove(vk)) return Native.CallNextHookEx(keyHook, nCode, wParam, lParam);
                                if (dfTarget != null) { DfForwardKey(vk, kb.scanCode, (kb.flags & 1) != 0, up); return (IntPtr)1; }
                                var t = target;
                                if (t != null)
                                {
                                    var b = new byte[6];
                                    Buffer.BlockCopy(BitConverter.GetBytes((ushort)vk), 0, b, 0, 2);
                                    Buffer.BlockCopy(BitConverter.GetBytes((ushort)kb.scanCode), 0, b, 2, 2);
                                    b[4] = (byte)((kb.flags & 1) != 0 ? 1 : 0);
                                    b[5] = (byte)(up ? 1 : 0);
                                    net.SendReliable(t, Proto.ChControl, Proto.Key, b);
                                }
                                return (IntPtr)1;
                            }
                            if (up) localKeys.Remove(vk); else localKeys.Add(vk);
                        }
                    }
                }
            }
            catch (Exception ex) { LogLine("Keyboard hook error: " + ex.Message); }
            return Native.CallNextHookEx(keyHook, nCode, wParam, lParam);
        }

        void TrackModifiers(uint vk, bool up)
        {
            TrackDfModifiers(vk, up);
            if (vk == 0xA2 || vk == 0xA3 || vk == 0x11) ctrlDown = !up;
            else if (vk == 0xA4 || vk == 0xA5 || vk == 0x12) altDown = !up;
            else if (vk == 0xA0 || vk == 0xA1 || vk == 0x10) shiftDown = !up;
        }

        // caller holds state. Hotkeys always act on this PC's own keyboard.
        bool Hotkey(uint vk)
        {
            if (vk == Native.VK_SCROLL && mode == Mode.Controlling) { GoHome(null); return true; }
            if (ctrlDown && altDown && !shiftDown && vk >= 0x70 && vk <= 0x77)   // Ctrl+Alt+F1..F8
            {
                var list = layout.Ordered();
                int n = (int)vk - 0x70;
                if (n >= list.Count) return true;
                var e = list[n];
                if (IsSelf(e)) { if (mode == Mode.Controlling) GoHome(Geo.Center()); return true; }
                var p = PeerFor(e);
                if (p == null)
                {
                    var ds = DfFor(e);
                    if (ds == null) { LogLine(e.Name + " is not connected."); return true; }
                    if (mode == Mode.Controlled) Takeback();
                    EnterDf(ds, null, 0.5f);
                    return true;
                }
                if (mode == Mode.Controlled) Takeback();
                if (mode == Mode.Controlling) SwitchTo(p); else EnterPeer(p, null, 0.5f);
                return true;
            }
            if (ctrlDown && altDown && shiftDown)
            {
                if (vk == 0x53)   // S: lock the pointer to the current screen
                {
                    lockedToScreen = !lockedToScreen;
                    SendLockFlags();
                    LogLine(lockedToScreen ? "Pointer locked to the current screen (Ctrl+Alt+Shift+S to unlock)." : "Pointer unlocked.");
                    UpdateVisuals();
                    return true;
                }
                if (vk == 0x47)   // G: game mode
                {
                    gameMode = !gameMode;
                    SendLockFlags();
                    LogLine(gameMode ? "Game mode on: raw mouse movement, pointer stays on this screen." : "Game mode off.");
                    UpdateVisuals();
                    return true;
                }
                if (vk == 0x4C) { LockAll(); return true; }   // L: lock every PC
            }
            return false;
        }

        void SendLockFlags()
        {
            if (mode == Mode.Controlling && target != null) net.SendReliable(target, Proto.ChControl, Proto.SetLock, new[] { LockFlags() });
        }

        void LockAll()
        {
            if (mode == Mode.Controlling) GoHome(null);
            foreach (var p in net.Connected) net.SendReliable(p, Proto.ChControl, Proto.LockAll, null);
            ThreadPool.QueueUserWorkItem(_ => { Thread.Sleep(150); Native.LockWorkStation(); });
        }

        // ================================================================ messages from other PCs (receive thread)
        void OnMessage(Peer peer, byte kind, byte[] b)
        {
            try
            {
                switch (kind)
                {
                    case Proto.Enter:
                        if (b.Length < 7) return;
                        lock (state)
                        {
                            if (mode == Mode.Controlling && target != null && target != peer)
                                net.SendReliable(target, Proto.ChControl, Proto.Release, null);   // both pushed at once: the newcomer wins
                            DfLeaveTarget();
                            if (dfDriving) { DfReleaseKeys(); dfDriving = false; }
                            target = null;
                            controller = peer;
                            mode = Mode.Controlled;
                            remoteLocked = (b[6] & 1) != 0; remoteRelative = (b[6] & 2) != 0;
                            float frac = BitConverter.ToSingle(b, 1);
                            if (float.IsNaN(frac)) frac = 0.5f;
                            vpos = b[0] == Proto.CenterEdge ? Geo.Center() : Geo.EdgePoint((Edge)(b[0] & 3), frac, 1);
                            Native.MoveAbs(vpos);
                            if (b[5] != 0xFF && cfg.SyncLocks)
                            {
                                if (Native.Toggled(Native.VK_CAPITAL) != ((b[5] & 1) != 0)) Native.TapVk(Native.VK_CAPITAL);
                                if (Native.Toggled(Native.VK_NUMLOCK) != ((b[5] & 2) != 0)) Native.TapVk(Native.VK_NUMLOCK);
                            }
                        }
                        UpdateVisuals();
                        break;

                    case Proto.Move:
                        if (b.Length < 4) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlled || peer != controller) return;
                            int dx = BitConverter.ToInt16(b, 0), dy = BitConverter.ToInt16(b, 2);
                            if (b.Length > 4 && b[4] != 0)   // game mode: raw relative movement
                            {
                                Native.Mouse(Native.MOUSEEVENTF_MOVE, dx, dy, 0);
                                vpos = Native.CursorPos();
                                return;
                            }
                            if (!remoteLocked && !Geo.InCorner(vpos, cfg.CornerPx))
                                foreach (var e in Edges)
                                {
                                    if (!Geo.LeavesThrough(vpos, dx, dy, e) || layout.Neighbor(cfg.Name, e) == null) continue;
                                    var lb = new byte[5];
                                    lb[0] = (byte)e;
                                    Buffer.BlockCopy(BitConverter.GetBytes(Geo.Fraction(vpos, e)), 0, lb, 1, 4);
                                    ReleaseInjected();
                                    mode = Mode.Local;
                                    controller = null;
                                    net.SendReliable(peer, Proto.ChControl, Proto.Leave, lb);
                                    UpdateVisuals();
                                    return;
                                }
                            vpos = Geo.Clamp(new Point(vpos.X + dx, vpos.Y + dy));
                            Native.MoveAbs(vpos);
                        }
                        break;

                    case Proto.Leave:   // the PC I drive pushed the pointer off one of its edges
                        if (b.Length < 5) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlling || peer != target) return;
                            var e = (Edge)(b[0] & 3);
                            float frac = BitConverter.ToSingle(b, 1);
                            if (float.IsNaN(frac)) frac = 0.5f;
                            var lay = layout;
                            var dest = lay.Neighbor(peer.Name, e);
                            if (dest == null)
                            {
                                var src = lay.Entries.FirstOrDefault(x => x.Name.Length == 0 && x.Address == peer.EP.Address.ToString());
                                if (src != null) { int dx, dy; Geo.Delta(e, out dx, out dy); dest = lay.At(src.X + dx, src.Y + dy); }
                            }
                            if (IsSelf(dest)) { target = null; mode = Mode.Local; Native.SetCursorPos(Geo.EdgePoint(Geo.Opposite(e), frac, 3).X, Geo.EdgePoint(Geo.Opposite(e), frac, 3).Y); }
                            else
                            {
                                var dp = PeerFor(dest);
                                var ds = dp == null ? DfFor(dest) : null;
                                if (dp != null) { target = dp; SendEnter(dp, (byte)Geo.Opposite(e), frac); }
                                else if (ds != null) EnterDf(ds, e, frac);
                                else SendEnter(peer, (byte)e, frac);   // nothing reachable there: bounce back
                            }
                        }
                        UpdateVisuals();
                        break;

                    case Proto.Takeback:
                        lock (state) { if (mode == Mode.Controlling && peer == target) { target = null; mode = Mode.Local; } }
                        UpdateVisuals();
                        break;

                    case Proto.Release:
                        lock (state) { if (mode == Mode.Controlled && peer == controller) { ReleaseInjected(); controller = null; mode = Mode.Local; } }
                        UpdateVisuals();
                        break;

                    case Proto.SetLock:
                        if (b.Length < 1) return;
                        lock (state) { if (peer == controller) { remoteLocked = (b[0] & 1) != 0; remoteRelative = (b[0] & 2) != 0; } }
                        break;

                    case Proto.Button:
                        if (b.Length < 2) return;
                        lock (state) { if (mode == Mode.Controlled && peer == controller) InjectButton(b[0], b[1] != 0); }
                        break;

                    case Proto.Wheel:
                        if (b.Length < 3) return;
                        lock (state)
                        {
                            if (mode == Mode.Controlled && peer == controller)
                                Native.Mouse(b[0] == 1 ? Native.HWHEEL : Native.WHEEL, 0, 0, (uint)(int)BitConverter.ToInt16(b, 1));
                        }
                        break;

                    case Proto.Key:
                        if (b.Length < 6) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlled || peer != controller) return;
                            ushort vk = BitConverter.ToUInt16(b, 0), scan = BitConverter.ToUInt16(b, 2);
                            bool ext = b[4] != 0, up = b[5] != 0;
                            uint id = vk | ((uint)(scan & 0x7FFF) << 16) | (ext ? 0x80000000u : 0);
                            if (up) heldKeys.Remove(id); else heldKeys.Add(id);
                            Native.Key(vk, scan, ext, up);
                        }
                        break;

                    case Proto.LockAll:
                        LogLine(peer.Label + " locked all PCs.");
                        ThreadPool.QueueUserWorkItem(_ => Native.LockWorkStation());
                        break;

                    case Proto.Layout:
                        string text = Encoding.UTF8.GetString(b);
                        Ui(() => ReceiveLayout(text));
                        break;

                    case Proto.Activity:
                        lastPeerActivity = Now;
                        break;

                    case Proto.PkgBegin:
                    case Proto.PkgChunk:
                    case Proto.PkgEnd:
                    case Proto.PkgAbort:
                        ReceivePackage(peer, kind, b);
                        break;
                }
            }
            catch (Exception ex) { LogLine("Error handling a message: " + ex.Message); }
        }

        void InjectButton(int button, bool down)
        {
            uint f; uint data = 0;
            switch (button)
            {
                case 0: f = down ? Native.LEFTDOWN : Native.LEFTUP; break;
                case 1: f = down ? Native.RIGHTDOWN : Native.RIGHTUP; break;
                case 2: f = down ? Native.MIDDLEDOWN : Native.MIDDLEUP; break;
                case 3: f = down ? Native.XDOWN : Native.XUP; data = 1; break;
                case 4: f = down ? Native.XDOWN : Native.XUP; data = 2; break;
                default: return;
            }
            if (down) heldButtons.Add(button); else heldButtons.Remove(button);
            Native.Mouse(f, 0, 0, data);
        }

        // caller holds state. Never leave a key or button stuck down on this PC.
        void ReleaseInjected()
        {
            foreach (var id in heldKeys.ToArray())
                Native.Key((ushort)(id & 0xFFFF), (ushort)((id >> 16) & 0x7FFF), (id & 0x80000000u) != 0, true);
            heldKeys.Clear();
            foreach (var btn in heldButtons.ToArray()) InjectButton(btn, false);
            heldButtons.Clear();
        }

        // ================================================================ clipboard
        void OnClipboardChanged()
        {
            if (net == null || !cfg.ShareClipboard) return;
            if (Environment.TickCount - suppressClipUntil < 0) return;   // we just wrote it ourselves
            IDataObject d = null;
            for (int i = 0; i < 5 && d == null; i++) { try { d = Clipboard.GetDataObject(); } catch (ExternalException) { Thread.Sleep(30); } }
            if (d == null) return;
            string text = Get(d, DataFormats.UnicodeText) as string, rtf = Get(d, DataFormats.Rtf) as string, html = Get(d, DataFormats.Html) as string;
            var files = cfg.ShareFiles ? Get(d, DataFormats.FileDrop) as string[] : null;
            byte[] png = null;
            if (text == null && rtf == null && html == null && files == null || Get(d, DataFormats.Bitmap) != null && files == null)
            {
                try
                {
                    var img = Get(d, DataFormats.Bitmap) as Image;
                    if (img != null) using (var ms = new MemoryStream()) { img.Save(ms, ImageFormat.Png); png = ms.ToArray(); }
                }
                catch { }
            }
            if (text == null && rtf == null && html == null && files == null && png == null) return;

            string h = ClipHash(text, rtf, html, png, files);
            if (h == lastClipHash) return;
            lastClipHash = h;
            DfShareClipboard(text, html, d);
            var peers = net.Connected;
            if (peers.Length == 0) return;
            int gen = Interlocked.Increment(ref clipGen);
            long max = (long)cfg.MaxTransferMB << 20;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err;
                string path = null;
                try { path = Pkg.Build(text, rtf, html, png, files, false, max, out err); }
                catch (Exception ex) { err = ex.Message; }
                if (path == null) { LogLine("Clipboard not shared: " + err + "."); return; }
                LogLine("Sharing clipboard" + (files != null ? " (" + files.Length + " item(s))" : "") + "...");
                SendPackage(path, peers, () => clipGen != gen);
            });
        }

        static object Get(IDataObject d, string format)
        {
            try { return d.GetDataPresent(format) ? d.GetData(format) : null; } catch { return null; }
        }

        static string ClipHash(string text, string rtf, string html, byte[] png, string[] files)
        {
            using (var sha = SHA256.Create())
            {
                var sb = new StringBuilder();
                sb.Append(text).Append('\0').Append(rtf).Append('\0').Append(html).Append('\0');
                if (files != null) foreach (var f in files) { sb.Append(f).Append('|'); try { sb.Append(File.GetLastWriteTimeUtc(f).Ticks); } catch { } }
                var a = Encoding.UTF8.GetBytes(sb.ToString());
                sha.TransformBlock(a, 0, a.Length, null, 0);
                if (png != null) sha.TransformBlock(png, 0, png.Length, null, 0);
                sha.TransformFinalBlock(new byte[0], 0, 0);
                return Convert.ToBase64String(sha.Hash);
            }
        }

        // sends one package file to several PCs at once, then deletes it
        void SendPackage(string path, Peer[] peers, Func<bool> cancel)
        {
            int left = peers.Length;
            foreach (var peer in peers)
            {
                var p = peer;
                new Thread(() =>
                {
                    try { SendPackageTo(p, path, cancel); }
                    catch (Exception ex) { LogLine("Sending to " + p.Label + " failed: " + ex.Message); }
                    finally { if (Interlocked.Decrement(ref left) == 0) try { File.Delete(path); } catch { } }
                }) { IsBackground = true, Name = "send-pkg" }.Start();
            }
        }

        void SendPackageTo(Peer peer, string path, Func<bool> cancel)
        {
            var n = net;
            if (n == null) return;
            uint id = (uint)Interlocked.Increment(ref pkgIdSeq);
            var idb = BitConverter.GetBytes(id);
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read))
            {
                var begin = new byte[12];
                Buffer.BlockCopy(idb, 0, begin, 0, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(fs.Length), 0, begin, 4, 8);
                if (!n.SendReliableBlocking(peer, Proto.ChBulk, Proto.PkgBegin, begin, cancel)) return;
                var buf = new byte[ChunkSize];
                int r;
                while ((r = fs.Read(buf, 0, buf.Length)) > 0)
                {
                    var c = new byte[4 + r];
                    Buffer.BlockCopy(idb, 0, c, 0, 4);
                    Buffer.BlockCopy(buf, 0, c, 4, r);
                    if (!n.SendReliableBlocking(peer, Proto.ChBulk, Proto.PkgChunk, c, cancel))
                    {
                        n.SendReliable(peer, Proto.ChBulk, Proto.PkgAbort, idb);
                        return;
                    }
                }
                n.SendReliableBlocking(peer, Proto.ChBulk, Proto.PkgEnd, idb, null);
            }
        }

        static void CloseRx(RxPkg r)
        {
            if (r.Fs != null) { try { r.Fs.Dispose(); } catch { } r.Fs = null; }
            if (r.Path != null) { try { File.Delete(r.Path); } catch { } }
        }

        void ReceivePackage(Peer peer, byte kind, byte[] b)
        {
            if (b.Length < 4) return;
            uint id = BitConverter.ToUInt32(b, 0);
            RxPkg r;
            lock (rxPkgs)
            {
                rxPkgs.TryGetValue(peer.Key, out r);
                switch (kind)
                {
                    case Proto.PkgBegin:
                        if (b.Length < 12) return;
                        if (r != null) CloseRx(r);
                        long len = BitConverter.ToInt64(b, 4);
                        r = new RxPkg { Id = id, Total = len };
                        if (len < 6 || len > ((long)cfg.MaxTransferMB << 20) + 65536)
                        {
                            r.Ignore = true;
                            LogLine(peer.Label + " sent something too big (" + (len >> 20) + " MB). Raise the limit in Options to accept it.");
                        }
                        else
                        {
                            r.Path = Path.Combine(Pkg.TempDir(), "rx-" + Guid.NewGuid().ToString("N") + ".pkg");
                            r.Fs = new FileStream(r.Path, FileMode.Create, FileAccess.Write);
                        }
                        rxPkgs[peer.Key] = r;
                        return;
                    case Proto.PkgChunk:
                        if (r == null || r.Id != id || r.Ignore || r.Fs == null) return;
                        if (r.Fs.Length + b.Length - 4 > r.Total) { CloseRx(r); rxPkgs.Remove(peer.Key); return; }
                        r.Fs.Write(b, 4, b.Length - 4);
                        return;
                    case Proto.PkgAbort:
                        if (r != null && r.Id == id) { CloseRx(r); rxPkgs.Remove(peer.Key); }
                        return;
                    case Proto.PkgEnd:
                        if (r == null || r.Id != id) return;
                        rxPkgs.Remove(peer.Key);
                        if (r.Ignore || r.Fs == null) return;
                        bool complete = r.Fs.Length == r.Total;
                        r.Fs.Dispose(); r.Fs = null;
                        if (!complete) { CloseRx(r); return; }
                        break;
                    default: return;
                }
            }
            string pkgPath = r.Path;
            string from = peer.Label;
            ThreadPool.QueueUserWorkItem(_ => FinishPackage(pkgPath, from));
        }

        void FinishPackage(string path, string from)
        {
            try
            {
                bool drop;
                using (var fs = File.OpenRead(path)) { var h = new byte[5]; fs.Read(h, 0, 5); drop = (h[4] & 1) != 0; }
                if (drop && !cfg.ShareFiles) return;
                if (!drop && !cfg.ShareClipboard) return;
                string stamp = DateTime.Now.ToString("yyyy-MM-dd HHmmss");
                string outDir = drop
                    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "KvmLite", stamp)
                    : Path.Combine(Pkg.TempDir(), "clip", stamp + "-" + Guid.NewGuid().ToString("N").Substring(0, 6));
                var content = Pkg.Parse(path, outDir, cfg.ShareFiles);
                if (drop)
                {
                    LogLine("Got " + content.TopLevel.Count + " dropped item(s) from " + from + " in " + outDir);
                    Ui(() =>
                    {
                        tray.ShowBalloonTip(4000, "KvmLite", "Files from " + from + " saved to Downloads\\KvmLite", ToolTipIcon.Info);
                        try { Process.Start("explorer.exe", "\"" + outDir + "\""); } catch { }
                    });
                }
                else Ui(() => ApplyClip(content, from));
            }
            catch (Exception ex) { LogLine("Could not read what " + from + " sent: " + ex.Message); }
            finally { try { File.Delete(path); } catch { } }
        }

        void ApplyClip(PkgContent c, string from)
        {
            if (!cfg.ShareClipboard) return;
            var o = new DataObject();
            bool any = false;
            if (!string.IsNullOrEmpty(c.Text)) { o.SetData(DataFormats.UnicodeText, true, c.Text); any = true; }
            if (!string.IsNullOrEmpty(c.Rtf)) { o.SetData(DataFormats.Rtf, true, c.Rtf); any = true; }
            if (!string.IsNullOrEmpty(c.Html)) { o.SetData(DataFormats.Html, true, c.Html); any = true; }
            if (c.Png != null)
            {
                try { using (var ms = new MemoryStream(c.Png)) using (var img = Image.FromStream(ms)) { o.SetImage(new Bitmap(img)); any = true; } }
                catch (ArgumentException) { LogLine("Got a picture that could not be read, skipped."); }
            }
            if (c.TopLevel.Count > 0)
            {
                var sc = new StringCollection();
                sc.AddRange(c.TopLevel.ToArray());
                o.SetFileDropList(sc);
                any = true;
            }
            if (!any) return;
            suppressClipUntil = Environment.TickCount + 1000;
            try
            {
                Clipboard.SetDataObject(o, true, 5, 100);
                LogLine("Clipboard updated from " + from + (c.TopLevel.Count > 0 ? " (" + c.TopLevel.Count + " file item(s), paste with Ctrl+V)" : "") + ".");
            }
            catch (ExternalException) { LogLine("Could not write the clipboard (another app kept it busy)."); }
        }

        // ================================================================ dragging files across an edge
        void ArmCatcher(Point pt, Edge e, Peer p)
        {
            if (catcherArmed) return;
            catcherArmed = true; catcherPeer = p; catcherEdge = e; catcherFrac = Geo.Fraction(pt, e);
            Ui(() => catcher.ShowAt(pt));
        }

        void HideCatcher()
        {
            catcherArmed = false;
            Ui(() => catcher.Hide());
        }

        // UI thread: a file drag reached the catcher at the edge
        void OnCatcherFilesEntered(string[] files)
        {
            lock (state)
            {
                if (mode != Mode.Local || !catcherArmed || net == null || !net.IsConnected(catcherPeer)) return;
                catcher.ShowAt(Geo.Center());   // the drop must land on the catcher, which now sits under the parked pointer
                EnterPeer(catcherPeer, catcherEdge, catcherFrac);
            }
        }

        // UI thread: the button was released while driving another PC
        void OnCatcherDropped(string[] files)
        {
            Peer p;
            lock (state) { p = mode == Mode.Controlling ? target : null; catcherArmed = false; }
            catcher.Hide();
            if (p == null || files == null || files.Length == 0 || net == null) return;
            SendDrop(files, p);
        }

        void SendDrop(string[] files, Peer p)
        {
            long max = (long)cfg.MaxTransferMB << 20;
            LogLine("Sending " + files.Length + " item(s) to " + p.Label + "...");
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err, path = null;
                try { path = Pkg.Build(null, null, null, null, files, true, max, out err); }
                catch (Exception ex) { err = ex.Message; }
                if (path == null) { LogLine("Files not sent: " + err + "."); return; }
                SendPackage(path, new[] { p }, () => net == null);
            });
        }

        // ================================================================ timer: activity, keep-awake, peer list
        void OnTick()
        {
            var n = net;
            if (n != null && Now - lastPhysical < 30000 && Now - lastActivitySent > 10000)
            {
                lastActivitySent = Now;
                foreach (var p in n.Connected) n.SendUnreliable(p, Proto.Activity, null);
            }
            if (n != null && cfg.KeepAwake && Now - lastPeerActivity < 60000 && Now - lastAwake > 20000)
            {
                lastAwake = Now;
                Native.SetThreadExecutionState(Native.ES_DISPLAY_REQUIRED | Native.ES_SYSTEM_REQUIRED);
            }
            RefreshPeers();
        }

        void SaveQuiet() { try { cfg.Save(); } catch (Exception ex) { LogLine("Could not save settings: " + ex.Message); } }

        void Ui(Action a)
        {
            // always queued: callers may be inside a mouse/keyboard hook or holding the state lock
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke(a); } catch { }
        }
    }
}
