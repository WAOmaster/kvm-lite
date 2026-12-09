// KvmLite - share one mouse, keyboard and clipboard between two Windows PCs.
// Runs as a normal user: no install, no service, no admin rights, no inbound firewall rule.
// Both PCs send UDP to each other, so each firewall treats the other's packets as replies.
// Traffic is encrypted (AES-CBC) and authenticated (HMAC-SHA256) with a key from the shared password.
// Build: build.cmd (uses the C# compiler that ships with Windows 10/11).
using System;
using System.Collections.Generic;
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
    enum Edge { Left = 0, Right = 1, Top = 2, Bottom = 3 }
    enum Mode { Local, Controlling, Controlled }

    static class Proto
    {
        public const byte Version = 1;
        // unreliable
        public const byte Heartbeat = 1, Ack = 2, Move = 3;
        // reliable, ordered
        public const byte Enter = 10, Leave = 11, Button = 12, Wheel = 13, Key = 14,
                          ClipBegin = 15, ClipChunk = 16, Release = 17;
    }

    // ---------------------------------------------------------------- transport
    class Transport : IDisposable
    {
        const int Window = 64, RetransmitMs = 150, TimeoutMs = 3000, HelloMs = 1000, HeartbeatMs = 500;

        readonly UdpClient udp;
        readonly byte[] helloKey;
        readonly byte[] master;
        readonly object gate = new object();
        readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();
        readonly Stopwatch clock = Stopwatch.StartNew();
        readonly byte[] myNonce = new byte[16];
        byte[] peerNonce, encKey;
        HMACSHA256 mac;
        AesCryptoServiceProvider aes;
        bool established, reportedConnected;
        long lastHeard = -100000, lastHello = -100000, lastHeartbeat;
        ulong sendCounter, lastUnreliableCounter;
        uint sendSeq = 1, nextExpected = 1;
        class Pending { public byte[] Plain; public long LastSent = -1; }
        readonly SortedDictionary<uint, Pending> unacked = new SortedDictionary<uint, Pending>();
        readonly Dictionary<uint, byte[]> rxBuffer = new Dictionary<uint, byte[]>();
        Thread rxThread, timerThread;
        volatile bool running;
        long lastBadLog = -100000;

        public double DropRate;            // self-test only: simulate packet loss on receive
        readonly Random dropRng = new Random();

        public event Action<byte, byte[]> Message;   // raised on the receive thread, in order
        public event Action<bool> ConnectionChanged;
        public event Action<string> Log;

        public bool Connected { get { lock (gate) return IsConnected(); } }

        public Transport(int localPort, IPEndPoint peer, string password)
        {
            master = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("KvmLite.v1.salt"), 60000).GetBytes(32);
            helloKey = Hmac(master, Encoding.ASCII.GetBytes("hello"));
            rng.GetBytes(myNonce);
            udp = new UdpClient(AddressFamily.InterNetwork);
            try { udp.Client.IOControl(-1744830452 /*SIO_UDP_CONNRESET*/, new byte[] { 0, 0, 0, 0 }, null); } catch { }
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, localPort));
            udp.Connect(peer);   // only accept packets from the configured peer
        }

        public void Start()
        {
            running = true;
            rxThread = new Thread(RxLoop) { IsBackground = true, Name = "rx" };
            timerThread = new Thread(TimerLoop) { IsBackground = true, Name = "timer" };
            rxThread.Start();
            timerThread.Start();
        }

        public void Dispose()
        {
            running = false;
            try { udp.Close(); } catch { }
            if (timerThread != null) timerThread.Join(500);
            if (rxThread != null) rxThread.Join(500);
        }

        long Now { get { return clock.ElapsedMilliseconds; } }
        bool IsConnected() { return established && Now - lastHeard < TimeoutMs; }

        static byte[] Hmac(byte[] key, byte[] data) { using (var h = new HMACSHA256(key)) return h.ComputeHash(data); }

        static bool FixedEq(byte[] a, int ao, byte[] b, int bo, int n)
        {
            int d = 0;
            for (int i = 0; i < n; i++) d |= a[ao + i] ^ b[bo + i];
            return d == 0;
        }

        static byte[] Sub(byte[] a, int off, int n) { var r = new byte[n]; Buffer.BlockCopy(a, off, r, 0, n); return r; }

        void RaiseLog(string s) { var h = Log; if (h != null) h(s); }

        // ---- handshake: HELLO = [1][ver][myNonce16][echoNonce16][mac16]
        void SendHello()
        {
            var p = new byte[50];
            p[0] = 1; p[1] = Proto.Version;
            lock (gate)
            {
                Buffer.BlockCopy(myNonce, 0, p, 2, 16);
                if (peerNonce != null) Buffer.BlockCopy(peerNonce, 0, p, 18, 16);
                lastHello = Now;
            }
            var m = Hmac(helloKey, Sub(p, 0, 34));
            Buffer.BlockCopy(m, 0, p, 34, 16);
            Send(p);
        }

        void HandleHello(byte[] p)
        {
            if (p.Length != 50 || p[1] != Proto.Version) return;
            var m = Hmac(helloKey, Sub(p, 0, 34));
            if (!FixedEq(m, 0, p, 34, 16))
            {
                if (Now - lastBadLog > 5000) { lastBadLog = Now; RaiseLog("Other PC answered but the password does not match."); }
                return;
            }
            bool reply = false;
            lock (gate)
            {
                lastHeard = Now;
                if (peerNonce == null || !FixedEq(peerNonce, 0, p, 2, 16))
                {
                    peerNonce = Sub(p, 2, 16);
                    NewSession();
                    reply = true;
                }
                if (FixedEq(myNonce, 0, p, 18, 16) && !established) { established = true; reply = true; }
            }
            if (reply) SendHello();
            UpdateConnected();
        }

        void NewSession()
        {
            // caller holds gate. Keys depend on both nonces, so old packets never verify.
            bool mineFirst = false;
            for (int i = 0; i < 16; i++) { if (myNonce[i] != peerNonce[i]) { mineFirst = myNonce[i] < peerNonce[i]; break; } }
            var both = new byte[32];
            Buffer.BlockCopy(mineFirst ? myNonce : peerNonce, 0, both, 0, 16);
            Buffer.BlockCopy(mineFirst ? peerNonce : myNonce, 0, both, 16, 16);
            var k = Hmac(master, both);
            encKey = Sub(Hmac(k, new byte[] { (byte)'e' }), 0, 16);
            if (mac != null) mac.Dispose();
            mac = new HMACSHA256(Hmac(k, new byte[] { (byte)'m' }));
            if (aes == null) aes = new AesCryptoServiceProvider { Mode = CipherMode.CBC, Padding = PaddingMode.PKCS7 };
            established = false;
            sendSeq = 1; nextExpected = 1; sendCounter = 0; lastUnreliableCounter = 0;
            unacked.Clear(); rxBuffer.Clear();
        }

        // ---- data: [2][counter8][iv16][ciphertext][mac16]; plain = [kind][seq4][body]
        byte[] Seal(byte[] plain)
        {
            // caller holds gate
            ulong ctr = ++sendCounter;
            var iv = new byte[16]; rng.GetBytes(iv);
            byte[] ct;
            using (var e = aes.CreateEncryptor(encKey, iv)) ct = e.TransformFinalBlock(plain, 0, plain.Length);
            var p = new byte[25 + ct.Length + 16];
            p[0] = 2;
            Buffer.BlockCopy(BitConverter.GetBytes(ctr), 0, p, 1, 8);
            Buffer.BlockCopy(iv, 0, p, 9, 16);
            Buffer.BlockCopy(ct, 0, p, 25, ct.Length);
            var m = mac.ComputeHash(p, 0, 25 + ct.Length);
            Buffer.BlockCopy(m, 0, p, 25 + ct.Length, 16);
            return p;
        }

        static byte[] Build(byte kind, uint seq, byte[] body)
        {
            var p = new byte[5 + (body == null ? 0 : body.Length)];
            p[0] = kind;
            Buffer.BlockCopy(BitConverter.GetBytes(seq), 0, p, 1, 4);
            if (body != null) Buffer.BlockCopy(body, 0, p, 5, body.Length);
            return p;
        }

        void Send(byte[] p) { try { udp.Send(p, p.Length); } catch { } }

        public bool SendUnreliable(byte kind, byte[] body)
        {
            byte[] pkt;
            lock (gate) { if (!established) return false; pkt = Seal(Build(kind, 0, body)); }
            Send(pkt);
            return true;
        }

        public bool SendReliable(byte kind, byte[] body)
        {
            lock (gate)
            {
                if (!established) return false;
                uint seq = sendSeq++;
                unacked[seq] = new Pending { Plain = Build(kind, seq, body) };
            }
            Pump(false);
            return true;
        }

        void Pump(bool retransmit)
        {
            var outp = new List<byte[]>();
            lock (gate)
            {
                if (!established) return;
                long now = Now; int i = 0;
                foreach (var kv in unacked)
                {
                    if (i++ >= Window) break;
                    var pd = kv.Value;
                    if (pd.LastSent < 0 || (retransmit && now - pd.LastSent >= RetransmitMs))
                    {
                        outp.Add(Seal(pd.Plain));
                        pd.LastSent = now;
                    }
                }
            }
            foreach (var p in outp) Send(p);
        }

        void HandleData(byte[] p)
        {
            if (p.Length < 25 + 16 + 16) return;
            var deliver = new List<byte[]>();
            bool sendAck = false, pump = false; uint ackVal = 0;
            lock (gate)
            {
                if (mac == null) return;
                int macOff = p.Length - 16;
                var m = mac.ComputeHash(p, 0, macOff);
                if (!FixedEq(m, 0, p, macOff, 16)) return;
                ulong ctr = BitConverter.ToUInt64(p, 1);
                byte[] plain;
                using (var d = aes.CreateDecryptor(encKey, Sub(p, 9, 16))) plain = d.TransformFinalBlock(p, 25, macOff - 25);
                if (plain.Length < 5) return;
                lastHeard = Now;
                established = true;   // a valid packet proves the peer holds this session's keys
                byte kind = plain[0];
                uint seq = BitConverter.ToUInt32(plain, 1);
                if (seq == 0)
                {
                    if (ctr <= lastUnreliableCounter) return;   // replay or stale reorder
                    lastUnreliableCounter = ctr;
                    if (kind == Proto.Ack && plain.Length >= 9)
                    {
                        uint next = BitConverter.ToUInt32(plain, 5);
                        while (unacked.Count > 0) { uint first = unacked.Keys.First(); if (first >= next) break; unacked.Remove(first); }
                        pump = true;
                    }
                    else if (kind != Proto.Heartbeat) deliver.Add(plain);
                }
                else
                {
                    if (seq >= nextExpected && seq - nextExpected < 4096 && !rxBuffer.ContainsKey(seq)) rxBuffer[seq] = plain;
                    byte[] b;
                    while (rxBuffer.TryGetValue(nextExpected, out b)) { rxBuffer.Remove(nextExpected); deliver.Add(b); nextExpected++; }
                    sendAck = true; ackVal = nextExpected;
                }
            }
            if (sendAck) SendUnreliable(Proto.Ack, BitConverter.GetBytes(ackVal));
            if (pump) Pump(false);
            UpdateConnected();
            var h = Message;
            if (h != null) foreach (var d in deliver) h(d[0], Sub(d, 5, d.Length - 5));
        }

        void UpdateConnected()
        {
            bool now, changed;
            lock (gate) { now = IsConnected(); changed = now != reportedConnected; reportedConnected = now; }
            if (changed) { var h = ConnectionChanged; if (h != null) h(now); }
        }

        void RxLoop()
        {
            var any = new IPEndPoint(IPAddress.Any, 0);
            while (running)
            {
                byte[] p;
                try { p = udp.Receive(ref any); }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (!running) break; continue; }
                if (DropRate > 0 && dropRng.NextDouble() < DropRate) continue;
                try
                {
                    if (p.Length == 0) continue;
                    if (p[0] == 1) HandleHello(p);
                    else if (p[0] == 2) HandleData(p);
                }
                catch (Exception ex) { RaiseLog("Ignored a bad packet: " + ex.Message); }
            }
        }

        void TimerLoop()
        {
            while (running)
            {
                Thread.Sleep(20);
                try
                {
                    bool hello, heartbeat;
                    lock (gate)
                    {
                        long now = Now;
                        if (established && now - lastHeard > TimeoutMs) established = false;   // peer gone; keep keys, re-handshake
                        hello = !established && now - lastHello >= HelloMs;
                        heartbeat = established && now - lastHeartbeat >= HeartbeatMs;
                        if (heartbeat) lastHeartbeat = now;
                    }
                    if (hello) SendHello();
                    if (heartbeat) SendUnreliable(Proto.Heartbeat, null);
                    Pump(true);
                    UpdateConnected();
                }
                catch (Exception ex) { RaiseLog("Timer error: " + ex.Message); }
            }
        }
    }

    // ---------------------------------------------------------------- geometry
    static class Geo
    {
        public static Rectangle[] Screens = new Rectangle[0];
        public static Rectangle Virtual;

        public static void Refresh()
        {
            Screens = Screen.AllScreens.Select(s => s.Bounds).ToArray();
            Virtual = SystemInformation.VirtualScreen;
        }

        public static void Set(Rectangle[] screens)   // self-test
        {
            Screens = screens;
            var v = screens[0];
            foreach (var s in screens) v = Rectangle.Union(v, s);
            Virtual = v;
        }

        public static bool OnScreen(int x, int y)
        {
            foreach (var s in Screens) if (s.Contains(x, y)) return true;
            return false;
        }

        public static Edge Opposite(Edge e)
        {
            switch (e) { case Edge.Left: return Edge.Right; case Edge.Right: return Edge.Left; case Edge.Top: return Edge.Bottom; default: return Edge.Top; }
        }

        // cursor is touching this edge of the desktop (nothing beyond it)
        public static bool AtEdge(Point p, Edge e)
        {
            switch (e)
            {
                case Edge.Left: return !OnScreen(p.X - 1, p.Y);
                case Edge.Right: return !OnScreen(p.X + 1, p.Y);
                case Edge.Top: return !OnScreen(p.X, p.Y - 1);
                default: return !OnScreen(p.X, p.Y + 1);
            }
        }

        // moving by (dx,dy) from p would push off the desktop through edge e
        public static bool LeavesThrough(Point p, int dx, int dy, Edge e)
        {
            switch (e)
            {
                case Edge.Left: return dx < 0 && !OnScreen(p.X + dx, p.Y);
                case Edge.Right: return dx > 0 && !OnScreen(p.X + dx, p.Y);
                case Edge.Top: return dy < 0 && !OnScreen(p.X, p.Y + dy);
                default: return dy > 0 && !OnScreen(p.X, p.Y + dy);
            }
        }

        public static float Fraction(Point p, Edge e)
        {
            var v = Virtual;
            float f = (e == Edge.Left || e == Edge.Right) ? (p.Y - v.Top) / (float)Math.Max(1, v.Height)
                                                          : (p.X - v.Left) / (float)Math.Max(1, v.Width);
            return Math.Max(0f, Math.Min(1f, f));
        }

        public static Point EdgePoint(Edge e, float f, int inset)
        {
            var v = Virtual;
            int x, y;
            switch (e)
            {
                case Edge.Left: x = v.Left + inset; y = v.Top + (int)(f * (v.Height - 1)); break;
                case Edge.Right: x = v.Right - 1 - inset; y = v.Top + (int)(f * (v.Height - 1)); break;
                case Edge.Top: x = v.Left + (int)(f * (v.Width - 1)); y = v.Top + inset; break;
                default: x = v.Left + (int)(f * (v.Width - 1)); y = v.Bottom - 1 - inset; break;
            }
            return Clamp(new Point(x, y));
        }

        public static Point Clamp(Point p)
        {
            if (OnScreen(p.X, p.Y) || Screens.Length == 0) return p;
            Point best = p; long bestD = long.MaxValue;
            foreach (var s in Screens)
            {
                int x = Math.Max(s.Left, Math.Min(s.Right - 1, p.X));
                int y = Math.Max(s.Top, Math.Min(s.Bottom - 1, p.Y));
                long d = (long)(x - p.X) * (x - p.X) + (long)(y - p.Y) * (y - p.Y);
                if (d < bestD) { bestD = d; best = new Point(x, y); }
            }
            return best;
        }
    }

    // ---------------------------------------------------------------- Win32
    static class Native
    {
        public const int WH_KEYBOARD_LL = 13, WH_MOUSE_LL = 14;
        public const int WM_MOUSEMOVE = 0x200, WM_LBUTTONDOWN = 0x201, WM_LBUTTONUP = 0x202, WM_RBUTTONDOWN = 0x204, WM_RBUTTONUP = 0x205,
                         WM_MBUTTONDOWN = 0x207, WM_MBUTTONUP = 0x208, WM_MOUSEWHEEL = 0x20A, WM_XBUTTONDOWN = 0x20B, WM_XBUTTONUP = 0x20C,
                         WM_MOUSEHWHEEL = 0x20E, WM_CLIPBOARDUPDATE = 0x031D;
        public const uint MOUSEEVENTF_MOVE = 1, LEFTDOWN = 2, LEFTUP = 4, RIGHTDOWN = 8, RIGHTUP = 0x10, MIDDLEDOWN = 0x20, MIDDLEUP = 0x40,
                          XDOWN = 0x80, XUP = 0x100, WHEEL = 0x800, HWHEEL = 0x1000, VIRTUALDESK = 0x4000, ABSOLUTE = 0x8000;
        public const uint KEYEVENTF_EXTENDEDKEY = 1, KEYEVENTF_KEYUP = 2, KEYEVENTF_SCANCODE = 8;

        public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)] public struct MSLLHOOKSTRUCT { public POINT pt; public uint mouseData, flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct KBDLLHOOKSTRUCT { public uint vkCode, scanCode, flags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr extra; }
        [StructLayout(LayoutKind.Explicit)] public struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
        [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public InputUnion u; }

        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SetWindowsHookEx(int idHook, HookProc fn, IntPtr hMod, uint threadId);
        [DllImport("user32.dll")] public static extern bool UnhookWindowsHookEx(IntPtr h);
        [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr h, int nCode, IntPtr wParam, IntPtr lParam);
        [DllImport("kernel32.dll")] public static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint n, INPUT[] inputs, int size);
        [DllImport("user32.dll")] public static extern bool AddClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] public static extern bool RemoveClipboardFormatListener(IntPtr hwnd);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
        [DllImport("shcore.dll")] static extern int SetProcessDpiAwareness(int v);
        [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
        [DllImport("kernel32.dll")] public static extern bool AttachConsole(int pid);

        public static void SetDpiAware()
        {
            try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; } catch { }
            try { if (SetProcessDpiAwareness(2) == 0) return; } catch { }
            try { SetProcessDPIAware(); } catch { }
        }

        public static void Mouse(uint flags, int dx, int dy, uint data)
        {
            var i = new INPUT { type = 0 };
            i.u.mi = new MOUSEINPUT { dx = dx, dy = dy, mouseData = data, dwFlags = flags };
            SendInput(1, new[] { i }, Marshal.SizeOf(typeof(INPUT)));
        }

        public static void Key(ushort vk, ushort scan, bool ext, bool up)
        {
            var i = new INPUT { type = 1 };
            uint f = (up ? KEYEVENTF_KEYUP : 0) | (ext ? KEYEVENTF_EXTENDEDKEY : 0);
            if (scan != 0) { f |= KEYEVENTF_SCANCODE; i.u.ki = new KEYBDINPUT { wVk = 0, wScan = scan, dwFlags = f }; }
            else i.u.ki = new KEYBDINPUT { wVk = vk, wScan = 0, dwFlags = f };
            SendInput(1, new[] { i }, Marshal.SizeOf(typeof(INPUT)));
        }

        public static void MoveAbs(Point p)
        {
            var v = Geo.Virtual;
            int nx = (int)Math.Round((p.X - v.Left) * 65535.0 / Math.Max(1, v.Width - 1));
            int ny = (int)Math.Round((p.Y - v.Top) * 65535.0 / Math.Max(1, v.Height - 1));
            Mouse(MOUSEEVENTF_MOVE | ABSOLUTE | VIRTUALDESK, nx, ny, 0);
        }
    }

    // ---------------------------------------------------------------- settings
    class Settings
    {
        public string Peer = "", Password = "";
        public int Port = 24850;
        public Edge PeerEdge = Edge.Right;
        public bool ShareClipboard = true, AutoStart = false;

        static string PortablePath { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "KvmLite.ini"); } }
        static string AppDataPath { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "KvmLite", "KvmLite.ini"); } }

        public static Settings Load()
        {
            var s = new Settings();
            string path = File.Exists(PortablePath) ? PortablePath : AppDataPath;
            if (!File.Exists(path)) return s;
            try
            {
                foreach (var line in File.ReadAllLines(path))
                {
                    int eq = line.IndexOf('=');
                    if (eq < 1) continue;
                    string k = line.Substring(0, eq).Trim(), v = line.Substring(eq + 1).Trim();
                    switch (k)
                    {
                        case "peer": s.Peer = v; break;
                        case "port": int.TryParse(v, out s.Port); break;
                        case "edge": try { s.PeerEdge = (Edge)Enum.Parse(typeof(Edge), v); } catch { } break;
                        case "clipboard": s.ShareClipboard = v == "1"; break;
                        case "autostart": s.AutoStart = v == "1"; break;
                        case "password":
                            try { s.Password = Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser)); } catch { }
                            break;
                    }
                }
            }
            catch { }
            if (s.Port < 1 || s.Port > 65535) s.Port = 24850;
            return s;
        }

        public void Save()
        {
            string pw = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(Password), null, DataProtectionScope.CurrentUser));
            var lines = new[] { "peer=" + Peer, "port=" + Port, "edge=" + PeerEdge, "clipboard=" + (ShareClipboard ? "1" : "0"),
                                "autostart=" + (AutoStart ? "1" : "0"), "password=" + pw };
            try { File.WriteAllLines(PortablePath, lines); return; } catch { }
            Directory.CreateDirectory(Path.GetDirectoryName(AppDataPath));
            File.WriteAllLines(AppDataPath, lines);
        }
    }

    // ---------------------------------------------------------------- main window + logic
    class MainForm : Form
    {
        const int MaxClip = 4 * 1024 * 1024, ChunkSize = 1000;
        const int VK_SCROLL = 0x91;

        readonly Settings cfg = Settings.Load();
        Transport transport;
        readonly object state = new object();
        Mode mode = Mode.Local;
        Edge controlledEdge;        // when controlled: my edge the cursor came in through (and leaves by)
        Point park, vpos;
        readonly HashSet<uint> heldKeys = new HashSet<uint>();   // injected keys held down: vk | scan<<16 | ext<<31
        readonly HashSet<int> heldButtons = new HashSet<int>();
        IntPtr mouseHook, keyHook;
        Native.HookProc mouseProc, keyProc;   // fields keep the delegates alive

        // clipboard
        int suppressClipUntil;
        string lastClipHash;
        byte pendingClipFmt; byte[] pendingClip;
        int clipSendId, clipRxId; byte clipRxFmt; int clipRxLen; MemoryStream clipRx;

        TextBox tbPeer, tbPassword, tbLog;
        NumericUpDown nudPort;
        ComboBox cbEdge;
        CheckBox chkClip, chkAuto;
        Button btnStart, btnStop;
        Label lblStatus;
        NotifyIcon tray;

        public MainForm()
        {
            Text = "KvmLite - share mouse, keyboard, clipboard";
            AutoScaleMode = AutoScaleMode.Font;
            Font = SystemFonts.MessageBoxFont;
            FormBorderStyle = FormBorderStyle.Sizable;
            StartPosition = FormStartPosition.CenterScreen;
            Icon = SystemIcons.Application;

            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10), AutoSize = true };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

            t.Controls.Add(new Label { Text = "This PC's address:", AutoSize = true, Anchor = AnchorStyles.Left });
            t.Controls.Add(new Label { Text = LocalAddresses(), AutoSize = true, Anchor = AnchorStyles.Left, Font = new Font(Font, FontStyle.Bold) });

            t.Controls.Add(new Label { Text = "Other PC's address:", AutoSize = true, Anchor = AnchorStyles.Left });
            tbPeer = new TextBox { Text = cfg.Peer, Dock = DockStyle.Fill };
            t.Controls.Add(tbPeer);

            t.Controls.Add(new Label { Text = "Port (same on both):", AutoSize = true, Anchor = AnchorStyles.Left });
            nudPort = new NumericUpDown { Minimum = 1024, Maximum = 65535, Value = Math.Max(1024, cfg.Port), Width = 100 };
            t.Controls.Add(nudPort);

            t.Controls.Add(new Label { Text = "Password (same on both):", AutoSize = true, Anchor = AnchorStyles.Left });
            tbPassword = new TextBox { Text = cfg.Password, UseSystemPasswordChar = true, Dock = DockStyle.Fill };
            t.Controls.Add(tbPassword);

            t.Controls.Add(new Label { Text = "Other PC sits to my:", AutoSize = true, Anchor = AnchorStyles.Left });
            cbEdge = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 120 };
            cbEdge.Items.AddRange(new object[] { "Left", "Right", "Top", "Bottom" });
            cbEdge.SelectedIndex = (int)cfg.PeerEdge;
            t.Controls.Add(cbEdge);

            chkClip = new CheckBox { Text = "Share clipboard (text and pictures)", Checked = cfg.ShareClipboard, AutoSize = true };
            t.Controls.Add(chkClip); t.SetColumnSpan(chkClip, 2);
            chkAuto = new CheckBox { Text = "Connect automatically when opened", Checked = cfg.AutoStart, AutoSize = true };
            t.Controls.Add(chkAuto); t.SetColumnSpan(chkAuto, 2);

            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
            btnStart = new Button { Text = "Start", AutoSize = true };
            btnStop = new Button { Text = "Stop", AutoSize = true, Enabled = false };
            btnStart.Click += delegate { StartSharing(); };
            btnStop.Click += delegate { StopSharing(); };
            buttons.Controls.Add(btnStart); buttons.Controls.Add(btnStop);
            t.Controls.Add(buttons); t.SetColumnSpan(buttons, 2);

            lblStatus = new Label { Text = "Stopped", AutoSize = true, Font = new Font(Font.FontFamily, Font.Size * 1.3f, FontStyle.Bold) };
            t.Controls.Add(lblStatus); t.SetColumnSpan(lblStatus, 2);

            var help = new Label
            {
                AutoSize = true, MaximumSize = new Size(560, 0),
                Text = "Run this on both PCs with the same password and port, each pointing at the other's address. " +
                       "Push the mouse off the chosen edge to move to the other PC. Press Scroll Lock to bring the mouse back. " +
                       "If Windows Firewall asks, you can press Cancel - it still works."
            };
            t.Controls.Add(help); t.SetColumnSpan(help, 2);

            tbLog = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Height = 140 };
            t.Controls.Add(tbLog); t.SetColumnSpan(tbLog, 2);
            t.RowStyles.Clear();

            Controls.Add(t);
            ClientSize = new Size(600, 520);
            MinimumSize = new Size(480, 420);

            tray = new NotifyIcon { Icon = SystemIcons.Application, Text = "KvmLite", Visible = true };
            tray.DoubleClick += delegate { Show(); WindowState = FormWindowState.Normal; Activate(); };
            var menu = new ContextMenu();
            menu.MenuItems.Add("Open", delegate { Show(); WindowState = FormWindowState.Normal; Activate(); });
            menu.MenuItems.Add("Exit", delegate { Close(); });
            tray.ContextMenu = menu;
            Resize += delegate { if (WindowState == FormWindowState.Minimized) Hide(); };

            Microsoft.Win32.SystemEvents.DisplaySettingsChanged += OnDisplayChanged;
            Geo.Refresh();
        }

        void OnDisplayChanged(object s, EventArgs e) { Geo.Refresh(); }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (cfg.AutoStart && cfg.Peer.Length > 0 && cfg.Password.Length > 0) StartSharing();
        }

        protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); Native.AddClipboardFormatListener(Handle); }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            StopSharing();
            Native.RemoveClipboardFormatListener(Handle);
            Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= OnDisplayChanged;
            tray.Visible = false;
            base.OnFormClosing(e);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == Native.WM_CLIPBOARDUPDATE) OnClipboardChanged();
            base.WndProc(ref m);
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

        void LogLine(string s)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { try { BeginInvoke((Action)(() => LogLine(s))); } catch { } return; }
            if (tbLog.TextLength > 20000) tbLog.Text = tbLog.Text.Substring(10000);
            tbLog.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + s + Environment.NewLine);
        }

        void SetStatus(string s)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { try { BeginInvoke((Action)(() => SetStatus(s))); } catch { } return; }
            lblStatus.Text = s;
            tray.Text = ("KvmLite: " + s).Length > 63 ? "KvmLite" : "KvmLite: " + s;
        }

        // ---- start / stop
        void StartSharing()
        {
            string peerText = tbPeer.Text.Trim();
            string pw = tbPassword.Text;
            if (peerText.Length == 0) { MessageBox.Show(this, "Type the other PC's address (shown at the top of KvmLite on that PC)."); return; }
            if (pw.Length < 6) { MessageBox.Show(this, "Use a password of at least 6 characters, the same on both PCs."); return; }
            int port = (int)nudPort.Value, peerPort = port;
            string host = peerText;
            int colon = peerText.LastIndexOf(':');
            if (colon > 0 && int.TryParse(peerText.Substring(colon + 1), out peerPort)) host = peerText.Substring(0, colon);
            else peerPort = port;
            IPAddress ip;
            if (!IPAddress.TryParse(host, out ip))
            {
                try { ip = Dns.GetHostAddresses(host).First(a => a.AddressFamily == AddressFamily.InterNetwork); }
                catch { MessageBox.Show(this, "Could not find a PC called \"" + host + "\". Try its number address instead."); return; }
            }

            cfg.Peer = peerText; cfg.Password = pw; cfg.Port = port; cfg.PeerEdge = (Edge)cbEdge.SelectedIndex;
            cfg.ShareClipboard = chkClip.Checked; cfg.AutoStart = chkAuto.Checked;
            try { cfg.Save(); } catch (Exception ex) { LogLine("Could not save settings: " + ex.Message); }

            try { transport = new Transport(port, new IPEndPoint(ip, peerPort), pw); }
            catch (SocketException ex)
            {
                MessageBox.Show(this, "Port " + port + " is busy (is KvmLite already running?). " + ex.Message);
                transport = null; return;
            }
            transport.Log += LogLine;
            transport.ConnectionChanged += OnConnectionChanged;
            transport.Message += OnMessage;
            transport.Start();

            Geo.Refresh();
            mouseProc = MouseHook; keyProc = KeyHook;
            IntPtr mod = Native.GetModuleHandle(null);
            mouseHook = Native.SetWindowsHookEx(Native.WH_MOUSE_LL, mouseProc, mod, 0);
            keyHook = Native.SetWindowsHookEx(Native.WH_KEYBOARD_LL, keyProc, mod, 0);
            if (mouseHook == IntPtr.Zero || keyHook == IntPtr.Zero) LogLine("Warning: could not watch the mouse/keyboard (error " + Marshal.GetLastWin32Error() + ").");

            foreach (Control c in new Control[] { tbPeer, tbPassword, nudPort, cbEdge }) c.Enabled = false;
            btnStart.Enabled = false; btnStop.Enabled = true;
            SetStatus("Waiting for the other PC...");
            LogLine("Started. Sending to " + ip + ":" + peerPort + ", listening on port " + port + ".");
        }

        void StopSharing()
        {
            if (mouseHook != IntPtr.Zero) { Native.UnhookWindowsHookEx(mouseHook); mouseHook = IntPtr.Zero; }
            if (keyHook != IntPtr.Zero) { Native.UnhookWindowsHookEx(keyHook); keyHook = IntPtr.Zero; }
            lock (state) { ReleaseInjected(); mode = Mode.Local; }
            if (transport != null) { transport.Dispose(); transport = null; }
            if (IsDisposed || tbPeer == null) return;
            foreach (Control c in new Control[] { tbPeer, tbPassword, nudPort, cbEdge }) c.Enabled = true;
            btnStart.Enabled = true; btnStop.Enabled = false;
            SetStatus("Stopped");
        }

        void OnConnectionChanged(bool up)
        {
            if (up)
            {
                SetStatus("Connected");
                LogLine("Connected to the other PC.");
                if (InvokeRequired) BeginInvoke((Action)SendPendingClip); else SendPendingClip();
            }
            else
            {
                lock (state) { ReleaseInjected(); mode = Mode.Local; }
                SetStatus("Waiting for the other PC...");
                LogLine("Lost the other PC. Waiting for it...");
            }
        }

        // ---- hooks (UI thread). Keep them fast.
        IntPtr MouseHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (nCode >= 0 && transport != null)
                {
                    var ms = (Native.MSLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.MSLLHOOKSTRUCT));
                    int msg = wParam.ToInt32();
                    bool injected = (ms.flags & 1) != 0;
                    var pt = new Point(ms.pt.X, ms.pt.Y);
                    lock (state)
                    {
                        if (mode == Mode.Controlling)
                        {
                            if (!injected) ForwardMouse(msg, ms, pt);
                            return (IntPtr)1;   // swallow: this PC's cursor stays parked
                        }
                        if (!injected && msg == Native.WM_MOUSEMOVE)
                        {
                            if (mode == Mode.Controlled)
                            {
                                // someone touched this PC's own mouse: take control back
                                ReleaseInjected();
                                mode = Mode.Local;
                                transport.SendReliable(Proto.Leave, BitConverter.GetBytes(-1f));
                                SetStatus("Connected");
                            }
                            else if (Geo.AtEdge(pt, cfg.PeerEdge) && transport.Connected)
                            {
                                float f = Geo.Fraction(pt, cfg.PeerEdge);
                                var body = new byte[5]; body[0] = (byte)cfg.PeerEdge;
                                Buffer.BlockCopy(BitConverter.GetBytes(f), 0, body, 1, 4);
                                if (transport.SendReliable(Proto.Enter, body))
                                {
                                    mode = Mode.Controlling;
                                    var pb = Screen.PrimaryScreen.Bounds;
                                    park = new Point(pb.Left + pb.Width / 2, pb.Top + pb.Height / 2);
                                    Native.SetCursorPos(park.X, park.Y);
                                    SetStatus("Controlling the other PC (Scroll Lock = back)");
                                    return (IntPtr)1;
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { LogLine("Mouse hook error: " + ex.Message); }
            return Native.CallNextHookEx(mouseHook, nCode, wParam, lParam);
        }

        void ForwardMouse(int msg, Native.MSLLHOOKSTRUCT ms, Point pt)
        {
            switch (msg)
            {
                case Native.WM_MOUSEMOVE:
                    int dx = pt.X - park.X, dy = pt.Y - park.Y;
                    if (dx != 0 || dy != 0)
                    {
                        var b = new byte[4];
                        Buffer.BlockCopy(BitConverter.GetBytes((short)Math.Max(-32000, Math.Min(32000, dx))), 0, b, 0, 2);
                        Buffer.BlockCopy(BitConverter.GetBytes((short)Math.Max(-32000, Math.Min(32000, dy))), 0, b, 2, 2);
                        transport.SendUnreliable(Proto.Move, b);
                    }
                    break;
                case Native.WM_LBUTTONDOWN: SendButton(0, true); break;
                case Native.WM_LBUTTONUP: SendButton(0, false); break;
                case Native.WM_RBUTTONDOWN: SendButton(1, true); break;
                case Native.WM_RBUTTONUP: SendButton(1, false); break;
                case Native.WM_MBUTTONDOWN: SendButton(2, true); break;
                case Native.WM_MBUTTONUP: SendButton(2, false); break;
                case Native.WM_XBUTTONDOWN: SendButton((ms.mouseData >> 16) == 2 ? 4 : 3, true); break;
                case Native.WM_XBUTTONUP: SendButton((ms.mouseData >> 16) == 2 ? 4 : 3, false); break;
                case Native.WM_MOUSEWHEEL:
                case Native.WM_MOUSEHWHEEL:
                    var w = new byte[3];
                    w[0] = (byte)(msg == Native.WM_MOUSEHWHEEL ? 1 : 0);
                    Buffer.BlockCopy(BitConverter.GetBytes((short)(ms.mouseData >> 16)), 0, w, 1, 2);
                    transport.SendReliable(Proto.Wheel, w);
                    break;
            }
        }

        void SendButton(int button, bool down) { transport.SendReliable(Proto.Button, new[] { (byte)button, (byte)(down ? 1 : 0) }); }

        IntPtr KeyHook(int nCode, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (nCode >= 0 && transport != null)
                {
                    var kb = (Native.KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(Native.KBDLLHOOKSTRUCT));
                    bool injected = (kb.flags & 0x10) != 0;
                    lock (state)
                    {
                        if (mode == Mode.Controlling && !injected)
                        {
                            bool up = (kb.flags & 0x80) != 0;
                            if (kb.vkCode == VK_SCROLL)
                            {
                                if (!up) ComeBack();
                                return (IntPtr)1;
                            }
                            var b = new byte[6];
                            Buffer.BlockCopy(BitConverter.GetBytes((ushort)kb.vkCode), 0, b, 0, 2);
                            Buffer.BlockCopy(BitConverter.GetBytes((ushort)kb.scanCode), 0, b, 2, 2);
                            b[4] = (byte)((kb.flags & 1) != 0 ? 1 : 0);
                            b[5] = (byte)(up ? 1 : 0);
                            transport.SendReliable(Proto.Key, b);
                            return (IntPtr)1;
                        }
                    }
                }
            }
            catch (Exception ex) { LogLine("Keyboard hook error: " + ex.Message); }
            return Native.CallNextHookEx(keyHook, nCode, wParam, lParam);
        }

        void ComeBack()
        {
            // caller holds state
            transport.SendReliable(Proto.Release, null);
            mode = Mode.Local;
            SetStatus("Connected");
        }

        // ---- messages from the other PC (receive thread)
        void OnMessage(byte kind, byte[] b)
        {
            try
            {
                switch (kind)
                {
                    case Proto.Enter:
                        if (b.Length < 5) return;
                        lock (state)
                        {
                            if (mode == Mode.Controlling) mode = Mode.Local;   // both pushed at once: the other side wins
                            controlledEdge = Geo.Opposite((Edge)(b[0] & 3));
                            vpos = Geo.EdgePoint(controlledEdge, BitConverter.ToSingle(b, 1), 1);
                            mode = Mode.Controlled;
                            Native.MoveAbs(vpos);
                        }
                        SetStatus("Controlled by the other PC");
                        break;
                    case Proto.Move:
                        if (b.Length < 4) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlled) return;
                            int dx = BitConverter.ToInt16(b, 0), dy = BitConverter.ToInt16(b, 2);
                            if (Geo.LeavesThrough(vpos, dx, dy, controlledEdge))
                            {
                                float f = Geo.Fraction(vpos, controlledEdge);
                                ReleaseInjected();
                                mode = Mode.Local;
                                transport.SendReliable(Proto.Leave, BitConverter.GetBytes(f));
                                SetStatus("Connected");
                            }
                            else
                            {
                                vpos = Geo.Clamp(new Point(vpos.X + dx, vpos.Y + dy));
                                Native.MoveAbs(vpos);
                            }
                        }
                        break;
                    case Proto.Leave:
                        if (b.Length < 4) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlling) return;
                            mode = Mode.Local;
                            float f = BitConverter.ToSingle(b, 0);
                            if (f >= 0 && f <= 1) { var p = Geo.EdgePoint(cfg.PeerEdge, f, 3); Native.SetCursorPos(p.X, p.Y); }
                        }
                        SetStatus("Connected");
                        break;
                    case Proto.Release:
                        lock (state) { if (mode == Mode.Controlled) { ReleaseInjected(); mode = Mode.Local; } }
                        SetStatus("Connected");
                        break;
                    case Proto.Button:
                        if (b.Length < 2) return;
                        lock (state) { if (mode == Mode.Controlled) InjectButton(b[0], b[1] != 0); }
                        break;
                    case Proto.Wheel:
                        if (b.Length < 3) return;
                        lock (state)
                        {
                            if (mode == Mode.Controlled)
                                Native.Mouse(b[0] == 1 ? Native.HWHEEL : Native.WHEEL, 0, 0, (uint)(int)BitConverter.ToInt16(b, 1));
                        }
                        break;
                    case Proto.Key:
                        if (b.Length < 6) return;
                        lock (state)
                        {
                            if (mode != Mode.Controlled) return;
                            ushort vk = BitConverter.ToUInt16(b, 0), scan = BitConverter.ToUInt16(b, 2);
                            bool ext = b[4] != 0, up = b[5] != 0;
                            uint id = vk | ((uint)scan << 16) | (ext ? 0x80000000u : 0);
                            if (up) heldKeys.Remove(id); else heldKeys.Add(id);
                            Native.Key(vk, scan, ext, up);
                        }
                        break;
                    case Proto.ClipBegin:
                        if (b.Length < 9) return;
                        int len = BitConverter.ToInt32(b, 1);
                        if (len < 0 || len > MaxClip) { clipRx = null; return; }
                        clipRxFmt = b[0]; clipRxLen = len; clipRxId = BitConverter.ToInt32(b, 5);
                        clipRx = new MemoryStream(len);
                        if (len == 0) FinishClip();
                        break;
                    case Proto.ClipChunk:
                        if (clipRx == null || b.Length < 4 || BitConverter.ToInt32(b, 0) != clipRxId) return;
                        int n = Math.Min(b.Length - 4, clipRxLen - (int)clipRx.Length);
                        clipRx.Write(b, 4, n);
                        if (clipRx.Length >= clipRxLen) FinishClip();
                        break;
                }
            }
            catch (Exception ex) { LogLine("Error handling message: " + ex.Message); }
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

        void ReleaseInjected()
        {
            // caller holds state. Never leave a key or button stuck down on this PC.
            foreach (var id in heldKeys.ToArray())
                Native.Key((ushort)(id & 0xFFFF), (ushort)((id >> 16) & 0x7FFF), (id & 0x80000000u) != 0, true);
            heldKeys.Clear();
            foreach (var btn in heldButtons.ToArray()) InjectButton(btn, false);
            heldButtons.Clear();
        }

        // ---- clipboard
        static string Hash(byte fmt, byte[] data)
        {
            using (var sha = SHA256.Create()) return fmt + ":" + Convert.ToBase64String(sha.ComputeHash(data));
        }

        void OnClipboardChanged()
        {
            if (!chkClip.Checked || transport == null) return;
            if (Environment.TickCount - suppressClipUntil < 0) return;   // we just wrote it ourselves
            byte fmt; byte[] data = ReadClipboard(out fmt);
            if (data == null) return;
            string h = Hash(fmt, data);
            if (h == lastClipHash) return;
            lastClipHash = h;
            if (!transport.Connected) { pendingClipFmt = fmt; pendingClip = data; return; }
            SendClip(fmt, data);
        }

        void SendPendingClip()
        {
            if (pendingClip == null || transport == null || !chkClip.Checked) return;
            var d = pendingClip; pendingClip = null;
            SendClip(pendingClipFmt, d);
        }

        byte[] ReadClipboard(out byte fmt)
        {
            fmt = 0;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    byte[] data = null;
                    if (Clipboard.ContainsText()) { fmt = 1; data = Encoding.UTF8.GetBytes(Clipboard.GetText()); }
                    else if (Clipboard.ContainsImage())
                    {
                        using (var img = Clipboard.GetImage())
                        using (var ms = new MemoryStream())
                        {
                            if (img == null) return null;
                            img.Save(ms, ImageFormat.Png);
                            fmt = 2; data = ms.ToArray();
                        }
                    }
                    else return null;
                    if (data.Length > MaxClip) { LogLine("Clipboard is too big to share (over 4 MB), skipped."); return null; }
                    return data;
                }
                catch (ExternalException) { Thread.Sleep(30); }   // another app has the clipboard open
            }
            return null;
        }

        void SendClip(byte fmt, byte[] data)
        {
            var t = transport;
            if (t == null) return;
            int id = ++clipSendId;
            var begin = new byte[9];
            begin[0] = fmt;
            Buffer.BlockCopy(BitConverter.GetBytes(data.Length), 0, begin, 1, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(id), 0, begin, 5, 4);
            if (!t.SendReliable(Proto.ClipBegin, begin)) return;
            for (int off = 0; off < data.Length; off += ChunkSize)
            {
                int n = Math.Min(ChunkSize, data.Length - off);
                var c = new byte[4 + n];
                Buffer.BlockCopy(BitConverter.GetBytes(id), 0, c, 0, 4);
                Buffer.BlockCopy(data, off, c, 4, n);
                t.SendReliable(Proto.ClipChunk, c);
            }
            LogLine("Sent clipboard (" + (fmt == 1 ? "text" : "picture") + ", " + (data.Length / 1024 + 1) + " KB).");
        }

        void FinishClip()
        {
            byte fmt = clipRxFmt; byte[] data = clipRx.ToArray(); clipRx = null;
            if (!IsDisposed) BeginInvoke((Action)(() => ApplyClip(fmt, data)));
        }

        void ApplyClip(byte fmt, byte[] data)
        {
            if (!chkClip.Checked) return;
            lastClipHash = Hash(fmt, data);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    suppressClipUntil = Environment.TickCount + 700;
                    if (fmt == 1)
                    {
                        string s = Encoding.UTF8.GetString(data);
                        if (s.Length == 0) return;
                        Clipboard.SetText(s);
                    }
                    else if (fmt == 2)
                    {
                        using (var ms = new MemoryStream(data))
                        using (var img = Image.FromStream(ms)) Clipboard.SetImage(img);
                    }
                    LogLine("Got clipboard from the other PC (" + (fmt == 1 ? "text" : "picture") + ").");
                    return;
                }
                catch (ExternalException) { Thread.Sleep(30); }
                catch (ArgumentException) { LogLine("Got a picture that could not be read, skipped."); return; }
            }
            LogLine("Could not write the clipboard (another app kept it busy).");
        }
    }

    // ---------------------------------------------------------------- self-test (KvmLite.exe --selftest)
    static class SelfTest
    {
        static readonly List<string> lines = new List<string>();
        static bool ok = true;

        static void Check(bool cond, string what) { lines.Add((cond ? "PASS  " : "FAIL  ") + what); if (!cond) ok = false; }

        static bool WaitFor(Func<bool> cond, int ms)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < ms) { if (cond()) return true; Thread.Sleep(20); }
            return cond();
        }

        public static int Run()
        {
            try { RunAll(); }
            catch (Exception ex) { Check(false, "unexpected error: " + ex); }
            lines.Add(ok ? "ALL PASSED" : "SOME FAILED");
            string text = string.Join(Environment.NewLine, lines);
            try { File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selftest-result.txt"), text); } catch { }
            if (Native.AttachConsole(-1)) Console.WriteLine(Environment.NewLine + text);
            return ok ? 0 : 1;
        }

        static void RunAll()
        {
            var lo = IPAddress.Loopback;

            // 1. connect + 500 ordered reliable messages + 300 KB blob, with 20% packet loss each way
            var a = new Transport(39101, new IPEndPoint(lo, 39102), "correct horse");
            var b = new Transport(39102, new IPEndPoint(lo, 39101), "correct horse");
            a.DropRate = 0.2; b.DropRate = 0.2;
            var got = new List<int>(); var blob = new MemoryStream(); var gate = new object();
            b.Message += (k, body) =>
            {
                lock (gate)
                {
                    if (k == Proto.Key) got.Add(BitConverter.ToInt32(body, 0));
                    else if (k == Proto.ClipChunk) blob.Write(body, 0, body.Length);
                }
            };
            a.Start(); b.Start();
            Check(WaitFor(() => a.Connected && b.Connected, 10000), "two peers connect over UDP with 20% loss");
            for (int i = 0; i < 500; i++) a.SendReliable(Proto.Key, BitConverter.GetBytes(i));
            var big = new byte[300 * 1024]; new Random(7).NextBytes(big);
            for (int off = 0; off < big.Length; off += 1000)
            {
                int n = Math.Min(1000, big.Length - off); var c = new byte[n];
                Buffer.BlockCopy(big, off, c, 0, n); a.SendReliable(Proto.ClipChunk, c);
            }
            WaitFor(() => { lock (gate) return got.Count >= 500 && blob.Length >= big.Length; }, 30000);
            lock (gate)
            {
                bool inOrder = got.Count == 500;
                for (int i = 0; inOrder && i < 500; i++) inOrder = got[i] == i;
                Check(inOrder, "500 reliable messages arrive once each, in order (got " + got.Count + ")");
                Check(blob.Length == big.Length && blob.ToArray().SequenceEqual(big), "300 KB clipboard-sized blob arrives intact");
            }

            // 2. one side restarts: new session, still works
            b.Dispose();
            var b2 = new Transport(39102, new IPEndPoint(lo, 39101), "correct horse");
            int got2 = 0;
            b2.Message += (k, body) => { if (k == Proto.Key) Interlocked.Increment(ref got2); };
            b2.Start();
            Check(WaitFor(() => b2.Connected && a.Connected, 10000), "reconnects after the other PC restarts");
            WaitFor(() => a.SendReliable(Proto.Key, BitConverter.GetBytes(1)), 2000);
            Check(WaitFor(() => got2 >= 1, 5000), "messages flow after restart");
            a.Dispose(); b2.Dispose();

            // 3. wrong password never connects
            var c1 = new Transport(39103, new IPEndPoint(lo, 39104), "password-one");
            var c2 = new Transport(39104, new IPEndPoint(lo, 39103), "password-two");
            c1.Start(); c2.Start();
            Thread.Sleep(3500);
            Check(!c1.Connected && !c2.Connected, "different passwords do not connect");
            c1.Dispose(); c2.Dispose();

            // 4. edge geometry: two side-by-side 1920x1080 screens
            Geo.Set(new[] { new Rectangle(0, 0, 1920, 1080), new Rectangle(1920, 0, 1920, 1080) });
            Check(Geo.AtEdge(new Point(3839, 500), Edge.Right), "right edge of the right screen triggers");
            Check(!Geo.AtEdge(new Point(1919, 500), Edge.Right), "border between the two screens does not trigger");
            Check(Geo.LeavesThrough(new Point(1, 500), -3, 0, Edge.Left), "moving left off the left edge leaves");
            Check(!Geo.LeavesThrough(new Point(1, 500), 0, -3, Edge.Left), "moving up near the left edge stays");
            var p = Geo.EdgePoint(Edge.Left, 0.5f, 1);
            Check(p.X == 1 && Math.Abs(p.Y - 539) <= 1, "entry point lands halfway down the left edge");
            Check(Geo.Clamp(new Point(5000, -20)) == new Point(3839, 0), "off-screen points clamp onto the desktop");
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--selftest") return SelfTest.Run();
            Native.SetDpiAware();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }
    }
}
