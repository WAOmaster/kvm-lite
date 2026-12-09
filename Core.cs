// Shared pieces: protocol constants, screen geometry, the PC layout, settings, and the clipboard/file package format.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace KvmLite
{
    enum Edge { Left = 0, Right = 1, Top = 2, Bottom = 3 }
    enum Mode { Local, Controlling, Controlled }

    static class Proto
    {
        public const byte Version = 2;
        public const byte ChControl = 0, ChBulk = 1;
        // unreliable
        public const byte Heartbeat = 1, Ack = 2, Move = 3, Activity = 4;
        // control channel (reliable, ordered)
        public const byte Enter = 10, Leave = 11, Button = 12, Wheel = 13, Key = 14, Release = 17, Takeback = 18,
                          SetLock = 19, LockAll = 20, Layout = 21;
        // bulk channel (reliable, ordered)
        public const byte PkgBegin = 30, PkgChunk = 31, PkgEnd = 32, PkgAbort = 33;
        public const byte CenterEdge = 255;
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

        public static void Set(Rectangle[] screens)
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

        public static void Delta(Edge e, out int dx, out int dy)
        {
            dx = e == Edge.Left ? -1 : e == Edge.Right ? 1 : 0;
            dy = e == Edge.Top ? -1 : e == Edge.Bottom ? 1 : 0;
        }

        public static bool AtEdge(Point p, Edge e)
        {
            int dx, dy; Delta(e, out dx, out dy);
            return !OnScreen(p.X + dx, p.Y + dy);
        }

        public static bool LeavesThrough(Point p, int mx, int my, Edge e)
        {
            switch (e)
            {
                case Edge.Left: return mx < 0 && !OnScreen(p.X + mx, p.Y);
                case Edge.Right: return mx > 0 && !OnScreen(p.X + mx, p.Y);
                case Edge.Top: return my < 0 && !OnScreen(p.X, p.Y + my);
                default: return my > 0 && !OnScreen(p.X, p.Y + my);
            }
        }

        // within px of a corner of the monitor the point is on
        public static bool InCorner(Point p, int px)
        {
            if (px <= 0) return false;
            foreach (var s in Screens)
            {
                if (!s.Contains(p)) continue;
                bool nearX = p.X - s.Left < px || s.Right - 1 - p.X < px;
                bool nearY = p.Y - s.Top < px || s.Bottom - 1 - p.Y < px;
                return nearX && nearY;
            }
            return false;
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

        public static Point Center()
        {
            var b = Screen.PrimaryScreen.Bounds;
            return new Point(b.Left + b.Width / 2, b.Top + b.Height / 2);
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

    // ---------------------------------------------------------------- layout of PCs on a grid
    class LayoutEntry
    {
        public string Name = "", Address = "";
        public int X, Y;
        public LayoutEntry Copy() { return new LayoutEntry { Name = Name, Address = Address, X = X, Y = Y }; }
    }

    class PcLayout
    {
        public long Version;
        public List<LayoutEntry> Entries = new List<LayoutEntry>();

        public static string Clean(string s) { return (s ?? "").Replace("\t", " ").Replace("\r", " ").Replace("\n", " ").Trim(); }

        public LayoutEntry Find(string name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            return Entries.FirstOrDefault(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));
        }

        public LayoutEntry At(int x, int y) { return Entries.FirstOrDefault(e => e.X == x && e.Y == y); }

        public LayoutEntry Neighbor(string name, Edge edge)
        {
            var me = Find(name);
            if (me == null) return null;
            int dx, dy; Geo.Delta(edge, out dx, out dy);
            return At(me.X + dx, me.Y + dy);
        }

        // order used for the Ctrl+Alt+F1..F8 hotkeys: top row first, left to right
        public List<LayoutEntry> Ordered() { return Entries.OrderBy(e => e.Y).ThenBy(e => e.X).ToList(); }

        public string Serialize()
        {
            var sb = new StringBuilder();
            sb.Append("v=").Append(Version).Append('\n');
            foreach (var e in Entries) sb.Append(Clean(e.Name)).Append('\t').Append(Clean(e.Address)).Append('\t').Append(e.X).Append('\t').Append(e.Y).Append('\n');
            return sb.ToString();
        }

        public static PcLayout Parse(string s)
        {
            var l = new PcLayout();
            if (string.IsNullOrEmpty(s)) return l;
            foreach (var line in s.Split('\n'))
            {
                if (line.StartsWith("v=")) { long.TryParse(line.Substring(2), out l.Version); continue; }
                var f = line.Split('\t');
                int x, y;
                if (f.Length != 4 || !int.TryParse(f[2], out x) || !int.TryParse(f[3], out y)) continue;
                if (Math.Abs(x) > 20 || Math.Abs(y) > 20 || l.Entries.Count >= 16) continue;
                if (l.At(x, y) != null) continue;
                l.Entries.Add(new LayoutEntry { Name = f[0].Trim(), Address = f[1].Trim(), X = x, Y = y });
            }
            return l;
        }

        public PcLayout Clone() { return new PcLayout { Version = Version, Entries = Entries.Select(e => e.Copy()).ToList() }; }
    }

    // ---------------------------------------------------------------- settings
    class Settings
    {
        public string Name = Environment.MachineName, Peers = "", Password = "", LayoutText = "";
        public int Port = 24850;
        public bool ShareClipboard = true, ShareFiles = true, AutoStart = false, StartHidden = false;
        public int MaxTransferMB = 100, EdgeDelayMs = 0, CornerPx = 0;
        public bool DoubleTap = false, NoSwitchWhileButton = true, DimInactive = false, HideCursor = true,
                    KeepAwake = true, SyncLocks = true;
        // Deskflow / Synergy / Barrier compatibility (Mac and Linux)
        public bool DfServe = false, DfTls = true;
        public string DfJoin = "", DfTrusted = "";
        public int DfPort = 24800;
        // legacy v1 two-PC setting, migrated into the layout
        public string LegacyEdge = "";

        // an admin-installed copy (Program Files) keeps settings in the user's AppData; a portable copy keeps them beside the exe
        public static bool Installed
        {
            get
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                return AppDomain.CurrentDomain.BaseDirectory.StartsWith(pf, StringComparison.OrdinalIgnoreCase);
            }
        }
        static string PortablePath { get { return Installed ? AppDataPath : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "KvmLite.ini"); } }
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
                    bool b = v == "1"; int n; int.TryParse(v, out n);
                    switch (k)
                    {
                        case "name": if (v.Length > 0) s.Name = v; break;
                        case "peer": s.Peers = v; break;                                       // v1
                        case "peers": s.Peers = Encoding.UTF8.GetString(Convert.FromBase64String(v)); break;
                        case "port": if (n > 0 && n < 65536) s.Port = n; break;
                        case "edge": s.LegacyEdge = v; break;                                  // v1
                        case "layout": s.LayoutText = Encoding.UTF8.GetString(Convert.FromBase64String(v)); break;
                        case "clipboard": s.ShareClipboard = b; break;
                        case "files": s.ShareFiles = b; break;
                        case "autostart": s.AutoStart = b; break;
                        case "starthidden": s.StartHidden = b; break;
                        case "maxmb": if (n >= 1 && n <= 4096) s.MaxTransferMB = n; break;
                        case "edgedelay": if (n >= 0 && n <= 2000) s.EdgeDelayMs = n; break;
                        case "corner": if (n >= 0 && n <= 200) s.CornerPx = n; break;
                        case "doubletap": s.DoubleTap = b; break;
                        case "nobuttonswitch": s.NoSwitchWhileButton = b; break;
                        case "dim": s.DimInactive = b; break;
                        case "hidecursor": s.HideCursor = b; break;
                        case "keepawake": s.KeepAwake = b; break;
                        case "synclocks": s.SyncLocks = b; break;
                        case "dfserve": s.DfServe = b; break;
                        case "dftls": s.DfTls = b; break;
                        case "dfjoin": s.DfJoin = Encoding.UTF8.GetString(Convert.FromBase64String(v)); break;
                        case "dftrusted": s.DfTrusted = v; break;
                        case "dfport": if (n > 0 && n < 65536) s.DfPort = n; break;
                        case "password":
                            try { s.Password = Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v), null, DataProtectionScope.CurrentUser)); } catch { }
                            break;
                    }
                }
            }
            catch { }
            return s;
        }

        public void Save()
        {
            Func<bool, string> B = x => x ? "1" : "0";
            Func<string, string> B64 = x => Convert.ToBase64String(Encoding.UTF8.GetBytes(x ?? ""));
            string pw = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(Password), null, DataProtectionScope.CurrentUser));
            var lines = new[]
            {
                "name=" + PcLayout.Clean(Name), "peers=" + B64(Peers), "port=" + Port, "layout=" + B64(LayoutText),
                "clipboard=" + B(ShareClipboard), "files=" + B(ShareFiles), "autostart=" + B(AutoStart), "starthidden=" + B(StartHidden),
                "maxmb=" + MaxTransferMB, "edgedelay=" + EdgeDelayMs, "corner=" + CornerPx, "doubletap=" + B(DoubleTap),
                "nobuttonswitch=" + B(NoSwitchWhileButton), "dim=" + B(DimInactive), "hidecursor=" + B(HideCursor),
                "keepawake=" + B(KeepAwake), "synclocks=" + B(SyncLocks), "password=" + pw,
                "dfserve=" + B(DfServe), "dftls=" + B(DfTls), "dfjoin=" + B64(DfJoin), "dftrusted=" + DfTrusted, "dfport=" + DfPort
            };
            try { File.WriteAllLines(PortablePath, lines); return; } catch { }
            Directory.CreateDirectory(Path.GetDirectoryName(AppDataPath));
            File.WriteAllLines(AppDataPath, lines);
        }
    }

    // ---------------------------------------------------------------- clipboard / file package
    // A package is a file: "KVP2", flags byte (1 = dropped files), then records, then 'E'.
    //   'T' text, 'R' rtf, 'H' html, 'I' png: [len int32][bytes]
    //   'D' folder: [pathLen int32][relative path utf8]
    //   'F' file:   [pathLen int32][relative path utf8][len int64][bytes]
    class PkgContent
    {
        public string Text, Rtf, Html;
        public byte[] Png;
        public List<string> TopLevel = new List<string>();   // received files/folders (absolute, on this PC)
        public bool Drop;
    }

    static class Pkg
    {
        public const int MaxFiles = 20000;

        static void WriteBlob(BinaryWriter w, char tag, byte[] b) { w.Write((byte)tag); w.Write(b.Length); w.Write(b); }

        public static string Build(string text, string rtf, string html, byte[] png, string[] files, bool drop, long maxBytes, out string error)
        {
            error = null;
            // gather files first so the size limit is checked before anything is written
            var items = new List<KeyValuePair<string, string>>();   // relative path -> full path ("" for folders handled by prefix)
            long total = (text ?? "").Length * 3L + (rtf ?? "").Length + (html ?? "").Length + (png == null ? 0 : png.Length);
            if (files != null)
            {
                foreach (var f in files)
                {
                    if (Directory.Exists(f))
                    {
                        string root = Path.GetFileName(f.TrimEnd('\\', '/'));
                        items.Add(new KeyValuePair<string, string>(root + "/", null));
                        foreach (var d in Directory.EnumerateDirectories(f, "*", SearchOption.AllDirectories))
                            items.Add(new KeyValuePair<string, string>(root + "/" + d.Substring(f.Length).TrimStart('\\', '/').Replace('\\', '/') + "/", null));
                        foreach (var file in Directory.EnumerateFiles(f, "*", SearchOption.AllDirectories))
                        {
                            items.Add(new KeyValuePair<string, string>(root + "/" + file.Substring(f.Length).TrimStart('\\', '/').Replace('\\', '/'), file));
                            total += new FileInfo(file).Length;
                            if (items.Count > MaxFiles) { error = "too many files (over " + MaxFiles + ")"; return null; }
                        }
                    }
                    else if (File.Exists(f))
                    {
                        items.Add(new KeyValuePair<string, string>(Path.GetFileName(f), f));
                        total += new FileInfo(f).Length;
                    }
                    if (total > maxBytes) { error = "too big (over " + (maxBytes >> 20) + " MB)"; return null; }
                }
            }
            if (total > maxBytes) { error = "too big (over " + (maxBytes >> 20) + " MB)"; return null; }

            string path = Path.Combine(TempDir(), "tx-" + Guid.NewGuid().ToString("N") + ".pkg");
            using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write))
            using (var w = new BinaryWriter(fs, Encoding.UTF8))
            {
                w.Write(Encoding.ASCII.GetBytes("KVP2"));
                w.Write((byte)(drop ? 1 : 0));
                if (!string.IsNullOrEmpty(text)) WriteBlob(w, 'T', Encoding.UTF8.GetBytes(text));
                if (!string.IsNullOrEmpty(rtf)) WriteBlob(w, 'R', Encoding.UTF8.GetBytes(rtf));
                if (!string.IsNullOrEmpty(html)) WriteBlob(w, 'H', Encoding.UTF8.GetBytes(html));
                if (png != null && png.Length > 0) WriteBlob(w, 'I', png);
                var buf = new byte[81920];
                foreach (var it in items)
                {
                    var rel = Encoding.UTF8.GetBytes(it.Key.TrimEnd('/'));
                    if (it.Value == null) { w.Write((byte)'D'); w.Write(rel.Length); w.Write(rel); continue; }
                    using (var src = new FileStream(it.Value, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        w.Write((byte)'F'); w.Write(rel.Length); w.Write(rel); w.Write(src.Length);
                        long left = src.Length; int n;
                        while (left > 0 && (n = src.Read(buf, 0, (int)Math.Min(buf.Length, left))) > 0) { w.Write(buf, 0, n); left -= n; }
                        if (left != 0) throw new IOException("file changed while copying: " + it.Value);
                    }
                }
                w.Write((byte)'E');
            }
            return path;
        }

        // Reads a received package. Files are written under outDir; any path that would escape it is refused.
        public static PkgContent Parse(string path, string outDir, bool writeFiles)
        {
            var c = new PkgContent();
            string root = Path.GetFullPath(outDir).TrimEnd('\\') + "\\";
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read))
            using (var r = new BinaryReader(fs, Encoding.UTF8))
            {
                if (Encoding.ASCII.GetString(r.ReadBytes(4)) != "KVP2") throw new InvalidDataException("not a KvmLite package");
                c.Drop = (r.ReadByte() & 1) != 0;
                var buf = new byte[81920];
                int count = 0;
                while (true)
                {
                    char tag = (char)r.ReadByte();
                    if (tag == 'E') break;
                    if (++count > MaxFiles + 10) throw new InvalidDataException("too many records");
                    int len = r.ReadInt32();
                    if (len < 0 || len > fs.Length - fs.Position) throw new InvalidDataException("bad length");
                    byte[] data = r.ReadBytes(len);
                    switch (tag)
                    {
                        case 'T': c.Text = Encoding.UTF8.GetString(data); break;
                        case 'R': c.Rtf = Encoding.UTF8.GetString(data); break;
                        case 'H': c.Html = Encoding.UTF8.GetString(data); break;
                        case 'I': c.Png = data; break;
                        case 'D':
                        case 'F':
                            string rel = Encoding.UTF8.GetString(data);
                            string full = SafePath(root, rel);
                            long flen = 0;
                            if (tag == 'F') { flen = r.ReadInt64(); if (flen < 0 || flen > fs.Length - fs.Position) throw new InvalidDataException("bad file length"); }
                            if (writeFiles)
                            {
                                string top = root + rel.Split('/')[0];
                                if (!c.TopLevel.Contains(top)) c.TopLevel.Add(top);
                                if (tag == 'D') Directory.CreateDirectory(full);
                                else
                                {
                                    Directory.CreateDirectory(Path.GetDirectoryName(full));
                                    using (var dst = new FileStream(full, FileMode.Create, FileAccess.Write))
                                    {
                                        long left = flen; int n;
                                        while (left > 0 && (n = r.Read(buf, 0, (int)Math.Min(buf.Length, left))) > 0) { dst.Write(buf, 0, n); left -= n; }
                                    }
                                }
                            }
                            else fs.Seek(flen, SeekOrigin.Current);
                            break;
                        default: throw new InvalidDataException("unknown record");
                    }
                }
            }
            return c;
        }

        static string SafePath(string root, string rel)
        {
            if (rel.Length == 0 || rel.Length > 400 || rel.Contains("..") || rel.Contains(":") || rel.StartsWith("/") || rel.StartsWith("\\"))
                throw new InvalidDataException("unsafe path in package: " + rel);
            foreach (var part in rel.Split('/'))
                if (part.Length == 0 || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) throw new InvalidDataException("unsafe path in package: " + rel);
            string full = Path.GetFullPath(Path.Combine(root, rel.Replace('/', '\\')));
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("unsafe path in package: " + rel);
            return full;
        }

        public static string TempDir()
        {
            string d = Path.Combine(Path.GetTempPath(), "KvmLite");
            Directory.CreateDirectory(d);
            return d;
        }

        // remove our own leftovers: received clipboard files older than a day, half-finished transfers
        public static void CleanTemp()
        {
            try
            {
                string d = TempDir();
                foreach (var f in Directory.GetFiles(d, "*.pkg"))
                    try { if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddHours(-1)) File.Delete(f); } catch { }
                string clip = Path.Combine(d, "clip");
                if (Directory.Exists(clip))
                    foreach (var sub in Directory.GetDirectories(clip))
                        try { if (Directory.GetCreationTimeUtc(sub) < DateTime.UtcNow.AddDays(-1)) Directory.Delete(sub, true); } catch { }
            }
            catch { }
        }
    }
}
