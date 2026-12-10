// Deskflow / Synergy / Barrier compatibility, so Mac and Linux PCs running Deskflow can share with KvmLite.
// Wire format (from Deskflow's source): every message = [4-byte big-endian length][payload]; payload = 4-char code + fields,
// integers big-endian, strings = 4-byte length + bytes. TCP port 24800, TLS 1.2+ with SHA-256 certificate pinning.
// KvmLite speaks protocol 1.6 in both roles (every current Deskflow accepts it).
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace KvmLite
{
    // ---------------------------------------------------------------- message building / reading
    class DfOut
    {
        readonly MemoryStream ms = new MemoryStream();
        public DfOut(string code) { if (code != null) Raw(Encoding.ASCII.GetBytes(code)); }
        public DfOut U8(int v) { ms.WriteByte((byte)v); return this; }
        public DfOut U16(int v) { ms.WriteByte((byte)(v >> 8)); ms.WriteByte((byte)v); return this; }
        public DfOut U32(long v) { U16((int)(v >> 16)); U16((int)v); return this; }
        public DfOut Raw(byte[] b) { ms.Write(b, 0, b.Length); return this; }
        public DfOut Str(byte[] b) { U32(b.Length); return Raw(b); }
        public DfOut Str(string s) { return Str(Encoding.UTF8.GetBytes(s)); }
        public byte[] Bytes { get { return ms.ToArray(); } }
    }

    class DfIn
    {
        readonly byte[] d; int p;
        public readonly string Code;
        public DfIn(byte[] data, bool hasCode) { d = data; if (hasCode) { if (d.Length < 4) throw new InvalidDataException("short message"); Code = Encoding.ASCII.GetString(d, 0, 4); p = 4; } }
        void Need(int n) { if (p + n > d.Length) throw new InvalidDataException("truncated " + Code); }
        public int U8() { Need(1); return d[p++]; }
        public int U16() { Need(2); int v = (d[p] << 8) | d[p + 1]; p += 2; return v; }
        public int I16() { return (short)U16(); }
        public uint U32() { Need(4); uint v = (uint)((d[p] << 24) | (d[p + 1] << 16) | (d[p + 2] << 8) | d[p + 3]); p += 4; return v; }
        public byte[] Raw(int n) { Need(n); var r = new byte[n]; Buffer.BlockCopy(d, p, r, 0, n); p += n; return r; }
        public byte[] Str() { uint n = U32(); if (n > 4 * 1024 * 1024) throw new InvalidDataException("string too long"); return Raw((int)n); }
        public int Left { get { return d.Length - p; } }
    }

    // one framed connection (plain TCP or TLS)
    class DfWire : IDisposable
    {
        public const int MaxMessage = 4 * 1024 * 1024;
        readonly TcpClient tcp;
        readonly Stream s;
        readonly object wlock = new object();
        public DfWire(TcpClient tcp, Stream s) { this.tcp = tcp; this.s = s; tcp.NoDelay = true; }

        public void Send(byte[] payload)
        {
            var frame = new byte[4 + payload.Length];
            frame[0] = (byte)(payload.Length >> 24); frame[1] = (byte)(payload.Length >> 16); frame[2] = (byte)(payload.Length >> 8); frame[3] = (byte)payload.Length;
            Buffer.BlockCopy(payload, 0, frame, 4, payload.Length);
            lock (wlock) { s.Write(frame, 0, frame.Length); s.Flush(); }
        }
        public void Send(DfOut m) { Send(m.Bytes); }

        public byte[] Read()
        {
            var h = ReadExact(4);
            int len = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
            if (len <= 0 || len > MaxMessage) throw new InvalidDataException("bad message length " + len);
            return ReadExact(len);
        }

        byte[] ReadExact(int n)
        {
            var b = new byte[n]; int got = 0;
            while (got < n) { int r = s.Read(b, got, n - got); if (r <= 0) throw new IOException("connection closed"); got += r; }
            return b;
        }

        public void Dispose() { try { s.Dispose(); } catch { } try { tcp.Close(); } catch { } }
    }

    // ---------------------------------------------------------------- TLS certificate + fingerprints
    static class DfTls
    {
        static string Dir { get { var d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "KvmLite"); Directory.CreateDirectory(d); return d; } }

        // our own self-signed RSA-2048 certificate, created once, kept in AppData (password protected for this Windows user)
        public static X509Certificate2 LoadOrCreate()
        {
            string pfx = Path.Combine(Dir, "deskflow-cert.pfx"), keyFile = Path.Combine(Dir, "deskflow-cert.key");
            var flags = X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet;
            if (File.Exists(pfx) && File.Exists(keyFile))
            {
                try
                {
                    string pw = Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(keyFile), null, DataProtectionScope.CurrentUser));
                    return new X509Certificate2(pfx, pw, flags);
                }
                catch { }
            }
            var raw = new byte[24]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(raw);
            string pass = Convert.ToBase64String(raw);
            byte[] export;
            using (RSA rsa = RSA.Create(2048))
            {
                var req = new CertificateRequest("CN=KvmLite", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using (var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10)))
                    export = c.Export(X509ContentType.Pfx, pass);
            }
            File.WriteAllBytes(pfx, export);
            File.WriteAllBytes(keyFile, ProtectedData.Protect(Encoding.UTF8.GetBytes(pass), null, DataProtectionScope.CurrentUser));
            return new X509Certificate2(pfx, pass, flags);
        }

        // Deskflow's format: SHA-256 of the DER certificate, uppercase hex, no separators
        public static string Fingerprint(X509Certificate c)
        {
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(c.GetRawCertData())).Replace("-", "");
        }

        public static string Pretty(string fp)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < fp.Length; i += 2) { if (i > 0) sb.Append(':'); sb.Append(fp, i, Math.Min(2, fp.Length - i)); }
            return sb.ToString();
        }
    }

    // ---------------------------------------------------------------- clipboard formats (Deskflow: Text=0 UTF-8/LF, HTML=1 fragment, Bitmap=2 DIB)
    class DfClip { public string Text, Html; public byte[] Dib; }

    static class DfClipboard
    {
        public const int ChunkSize = 512 * 1024;

        public static byte[] Marshal(DfClip c)
        {
            var parts = new List<KeyValuePair<int, byte[]>>();
            if (!string.IsNullOrEmpty(c.Text)) parts.Add(new KeyValuePair<int, byte[]>(0, Encoding.UTF8.GetBytes(c.Text.Replace("\r\n", "\n"))));
            if (!string.IsNullOrEmpty(c.Html)) parts.Add(new KeyValuePair<int, byte[]>(1, Encoding.UTF8.GetBytes(c.Html.Replace("\r\n", "\n"))));
            if (c.Dib != null && c.Dib.Length > 0) parts.Add(new KeyValuePair<int, byte[]>(2, c.Dib));
            var o = new DfOut(null).U32(parts.Count);
            foreach (var p in parts) o.U32(p.Key).U32(p.Value.Length).Raw(p.Value);
            return o.Bytes;
        }

        public static DfClip Unmarshal(byte[] data)
        {
            var c = new DfClip();
            var r = new DfIn(data, false);
            uint n = r.U32();
            for (uint i = 0; i < n && r.Left >= 8; i++)
            {
                uint id = r.U32(), size = r.U32();
                if (size > r.Left) break;
                var b = r.Raw((int)size);
                if (id == 0) c.Text = Encoding.UTF8.GetString(b).Replace("\r\n", "\n").Replace("\n", "\r\n");
                else if (id == 1) c.Html = Encoding.UTF8.GetString(b);
                else if (id == 2) c.Dib = b;
            }
            return c;
        }

        // DCLP id, seq, mark, data: mark 1 = total size as decimal text, 2 = a slice, 3 = end (empty)
        public static void Send(DfWire w, int id, uint seq, byte[] marshalled)
        {
            w.Send(new DfOut("DCLP").U8(id).U32(seq).U8(1).Str(Encoding.ASCII.GetBytes(marshalled.Length.ToString())));
            for (int off = 0; off < marshalled.Length || off == 0; off += ChunkSize)
            {
                int n = Math.Min(ChunkSize, marshalled.Length - off);
                var slice = new byte[n]; Buffer.BlockCopy(marshalled, off, slice, 0, n);
                w.Send(new DfOut("DCLP").U8(id).U32(seq).U8(2).Str(slice));
                if (marshalled.Length == 0) break;
            }
            w.Send(new DfOut("DCLP").U8(id).U32(seq).U8(3).Str(new byte[0]));
        }

        // Windows "HTML Format" <-> plain fragment
        public static string Fragment(string cfHtml)
        {
            if (string.IsNullOrEmpty(cfHtml)) return null;
            int a = cfHtml.IndexOf("<!--StartFragment-->", StringComparison.OrdinalIgnoreCase), b = cfHtml.IndexOf("<!--EndFragment-->", StringComparison.OrdinalIgnoreCase);
            if (a >= 0 && b > a) return cfHtml.Substring(a + 20, b - a - 20);
            int h = cfHtml.IndexOf("<html", StringComparison.OrdinalIgnoreCase);
            return h >= 0 ? cfHtml.Substring(h) : cfHtml;
        }

        public static string WrapCfHtml(string fragment)
        {
            const string pre = "<html><body>\r\n<!--StartFragment-->", post = "<!--EndFragment-->\r\n</body></html>";
            const string fmt = "Version:0.9\r\nStartHTML:{0:D10}\r\nEndHTML:{1:D10}\r\nStartFragment:{2:D10}\r\nEndFragment:{3:D10}\r\n";
            int headerLen = string.Format(fmt, 0, 0, 0, 0).Length;
            int startFrag = headerLen + Encoding.UTF8.GetByteCount(pre);
            int endFrag = startFrag + Encoding.UTF8.GetByteCount(fragment);
            int endHtml = endFrag + Encoding.UTF8.GetByteCount(post);
            return string.Format(fmt, headerLen, endHtml, startFrag, endFrag) + pre + fragment + post;
        }

        public static byte[] ImageToDib(Image img)
        {
            using (var bmp = new Bitmap(img.Width, img.Height, PixelFormat.Format24bppRgb))
            {
                using (var g = Graphics.FromImage(bmp)) { g.Clear(Color.White); g.DrawImage(img, 0, 0, img.Width, img.Height); }
                using (var ms = new MemoryStream())
                {
                    bmp.Save(ms, ImageFormat.Bmp);
                    var all = ms.ToArray();
                    var dib = new byte[all.Length - 14];
                    Buffer.BlockCopy(all, 14, dib, 0, dib.Length);
                    return dib;
                }
            }
        }

        public static Image DibToImage(byte[] dib)
        {
            if (dib.Length < 40) return null;
            int hdr = BitConverter.ToInt32(dib, 0), bpp = BitConverter.ToInt16(dib, 14), comp = BitConverter.ToInt32(dib, 16), used = BitConverter.ToInt32(dib, 32);
            int colors = used != 0 ? used : (bpp <= 8 ? 1 << bpp : 0);
            int offset = 14 + hdr + colors * 4 + (comp == 3 && hdr == 40 ? 12 : 0);
            var file = new byte[14 + dib.Length];
            file[0] = (byte)'B'; file[1] = (byte)'M';
            Buffer.BlockCopy(BitConverter.GetBytes(file.Length), 0, file, 2, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(offset), 0, file, 10, 4);
            Buffer.BlockCopy(dib, 0, file, 14, dib.Length);
            using (var ms = new MemoryStream(file)) using (var img = Image.FromStream(ms)) return new Bitmap(img);
        }
    }

    // reassembles DCLP chunks
    class DfClipAssembler
    {
        MemoryStream buf; long expected; readonly long max;
        public DfClipAssembler(long max) { this.max = max; }

        // returns the complete marshalled clipboard, or null while waiting / on error
        public byte[] Add(int mark, byte[] data)
        {
            switch (mark)
            {
                case 0: return data.Length <= max ? data : null;
                case 1:
                    long n;
                    if (!long.TryParse(Encoding.ASCII.GetString(data), out n) || n < 0 || n > max) { buf = null; return null; }
                    expected = n; buf = new MemoryStream((int)Math.Min(n, 1 << 20));
                    return null;
                case 2:
                    if (buf == null) return null;
                    if (buf.Length + data.Length > expected) { buf = null; return null; }
                    buf.Write(data, 0, data.Length);
                    return null;
                case 3:
                    if (buf == null || buf.Length != expected) { buf = null; return null; }
                    var r = buf.ToArray(); buf = null;
                    return r;
            }
            return null;
        }
    }

    // ---------------------------------------------------------------- key translation
    static class DfKeys
    {
        [DllImport("user32.dll")] static extern int ToUnicodeEx(uint vk, uint scan, byte[] state, [Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder buf, int cch, uint flags, IntPtr hkl);
        [DllImport("user32.dll")] static extern uint MapVirtualKeyEx(uint code, uint type, IntPtr hkl);
        [DllImport("user32.dll")] static extern short VkKeyScanEx(char ch, IntPtr hkl);
        [DllImport("user32.dll")] static extern IntPtr GetKeyboardLayout(uint thread);
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, IntPtr pid);

        static readonly Dictionary<uint, uint> VkToId = new Dictionary<uint, uint>
        {
            { 0x08, 0xEF08 }, { 0x09, 0xEF09 }, { 0x0D, 0xEF0D }, { 0x1B, 0xEF1B }, { 0x2E, 0xEFFF }, { 0x24, 0xEF50 }, { 0x25, 0xEF51 },
            { 0x26, 0xEF52 }, { 0x27, 0xEF53 }, { 0x28, 0xEF54 }, { 0x21, 0xEF55 }, { 0x22, 0xEF56 }, { 0x23, 0xEF57 }, { 0x2D, 0xEF63 },
            { 0x2C, 0xEF61 }, { 0x13, 0xEF13 }, { 0x91, 0xEF14 }, { 0x5D, 0xEF67 }, { 0x90, 0xEF7F }, { 0x14, 0xEFE5 }, { 0x0C, 0xEF0B },
            { 0xA0, 0xEFE1 }, { 0xA1, 0xEFE2 }, { 0xA2, 0xEFE3 }, { 0xA3, 0xEFE4 }, { 0xA4, 0xEFE9 }, { 0xA5, 0xEFEA }, { 0x5B, 0xEFEB }, { 0x5C, 0xEFEC },
            { 0x10, 0xEFE1 }, { 0x11, 0xEFE3 }, { 0x12, 0xEFE9 },
            { 0x6A, 0xEFAA }, { 0x6B, 0xEFAB }, { 0x6C, 0xEFAC }, { 0x6D, 0xEFAD }, { 0x6E, 0xEFAE }, { 0x6F, 0xEFAF }, { 0x5F, 0xE05F },
        };
        static readonly Dictionary<uint, uint> IdToVk = new Dictionary<uint, uint>();
        static readonly HashSet<uint> ExtendedVk = new HashSet<uint> { 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E, 0x5B, 0x5C, 0x5D, 0xA3, 0xA5, 0x6F, 0x90, 0x2C };

        static DfKeys()
        {
            foreach (var kv in VkToId) if (kv.Key >= 0x13 && !IdToVk.ContainsKey(kv.Value)) IdToVk[kv.Value] = kv.Key;
            foreach (var kv in VkToId) if (!IdToVk.ContainsKey(kv.Value)) IdToVk[kv.Value] = kv.Key;
            IdToVk[0xEF8D] = 0x0D;                                   // keypad Enter
            IdToVk[0xEFE7] = 0x5B; IdToVk[0xEFE8] = 0x5C;            // Meta (Mac Command on some setups) -> Windows key
            IdToVk[0xEF7E] = 0xA5;                                   // AltGr
            uint[] kpNav = { 0xEF95, 0x24, 0xEF96, 0x25, 0xEF97, 0x26, 0xEF98, 0x27, 0xEF99, 0x28, 0xEF9A, 0x21, 0xEF9B, 0x22, 0xEF9C, 0x23, 0xEF9E, 0x2D, 0xEF9F, 0x2E };
            for (int i = 0; i < kpNav.Length; i += 2) IdToVk[kpNav[i]] = kpNav[i + 1];
        }

        static IntPtr Hkl() { return GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero)); }

        public static bool IsExtended(uint vk) { return ExtendedVk.Contains(vk); }
        public static ushort ScanOf(uint vk) { return (ushort)MapVirtualKeyEx(vk, 0, Hkl()); }

        // Windows key -> Deskflow KeyID (the character the key types with Shift/Caps/AltGr, like Deskflow's own Windows server)
        public static uint ToKeyId(uint vk, uint scan, bool ext, bool shift, bool caps, bool altGr)
        {
            if (vk == 0x0D && ext) return 0xEF8D;
            uint id;
            if (VkToId.TryGetValue(vk, out id)) return id;
            if (vk >= 0x70 && vk <= 0x87) return 0xEFBE + (vk - 0x70);   // F1..F24
            if (vk >= 0x60 && vk <= 0x69) return 0xEFB0 + (vk - 0x60);   // keypad 0..9
            if (vk >= 0xA6 && vk <= 0xB7) return 0xE000 + vk;            // browser/media keys share Windows' numbers
            var hkl = Hkl();
            var ks = new byte[256];
            if (shift) { ks[0x10] = 0x80; ks[0xA0] = 0x80; }
            if (caps) ks[0x14] = 1;
            if (altGr) { ks[0x11] = 0x80; ks[0xA2] = 0x80; ks[0x12] = 0x80; ks[0xA5] = 0x80; }
            var sb = new StringBuilder(8);
            int n = ToUnicodeEx(vk, scan, ks, sb, 8, 4 /* don't touch dead-key state */, hkl);
            if (n >= 1 && sb[0] >= 0x20 && !char.IsSurrogate(sb[0])) return sb[0];
            uint c = MapVirtualKeyEx(vk, 2, hkl);
            if (n < 0 || (c & 0x80000000) != 0)
            {
                switch ((char)(c & 0xFFFF)) { case '`': return 0x0300; case '´': case '\'': return 0x0301; case '^': return 0x0302; case '~': return 0x0303; case '¨': case '"': return 0x0308; }
            }
            c &= 0xFFFF;
            return c >= 0x20 ? char.ToLowerInvariant((char)c) : 0u;
        }

        public class Target { public ushort Vk; public bool Shift, AltGr, Unicode, Char; public char Ch; }

        // Deskflow KeyID -> how to type it here
        public static Target FromKeyId(uint id)
        {
            uint vk;
            if (IdToVk.TryGetValue(id, out vk)) return new Target { Vk = (ushort)vk };
            if (id >= 0xEFBE && id <= 0xEFD5) return new Target { Vk = (ushort)(0x70 + id - 0xEFBE) };
            if (id >= 0xEFB0 && id <= 0xEFB9) return new Target { Vk = (ushort)(0x60 + id - 0xEFB0) };
            if (id >= 0xE0A6 && id <= 0xE0B7) return new Target { Vk = (ushort)(id - 0xE000) };
            switch (id) { case 0x0300: id = '`'; break; case 0x0301: id = '´'; break; case 0x0302: id = '^'; break; case 0x0303: id = '~'; break; case 0x0308: id = '¨'; break; }
            if (id < 0x20 || id >= 0xE000 && id <= 0xF8FF || id > 0xFFFF) return null;
            var hkl = Hkl();
            short r = VkKeyScanEx((char)id, hkl);
            int mods = (r >> 8) & 0x6;   // Ctrl / Alt; Windows offers Ctrl+letter for some symbols, which would type nothing
            if (r == -1 || (r & 0xFF) == 0xFF || mods == 2 || mods == 4) return new Target { Unicode = true, Ch = (char)id };
            var t = new Target { Vk = (ushort)(r & 0xFF), Shift = (r & 0x100) != 0, AltGr = (r & 0x600) == 0x600, Char = true, Ch = (char)id };
            // Windows answers "Shift+/" ('?') for characters it can't type: check the key really types this character
            var ks = new byte[256];
            if (t.Shift) { ks[0x10] = 0x80; ks[0xA0] = 0x80; }
            if (t.AltGr) { ks[0x11] = 0x80; ks[0xA2] = 0x80; ks[0x12] = 0x80; ks[0xA5] = 0x80; }
            var sb = new StringBuilder(8);
            int n = ToUnicodeEx(t.Vk, MapVirtualKeyEx(t.Vk, 0, hkl), ks, sb, 8, 4, hkl);
            if (n != 1 || sb[0] != (char)id) return new Target { Unicode = true, Ch = (char)id };
            return t;
        }
    }

    // ---------------------------------------------------------------- shared connection plumbing
    abstract class DfLink : IDisposable
    {
        protected volatile bool running = true;
        public event Action<string> Log;
        protected void Say(string s) { var h = Log; if (h != null) h(s); }

        public static Stream Secure(TcpClient tcp, bool server, string host, X509Certificate2 cert, Func<string, bool> trust)
        {
            var ns = tcp.GetStream();
            if (cert == null) return ns;
            string seen = null; bool ok = false;
            var ssl = new SslStream(ns, false, (s, c, chain, err) =>
            {
                if (c == null) return false;           // Deskflow always presents a certificate; pinning is the only check (as in Deskflow)
                seen = DfTls.Fingerprint(c);
                ok = trust(seen);
                return ok;
            }, (s, target, local, remote, issuers) => cert);
            const SslProtocols tls12 = (SslProtocols)3072;
            try
            {
                if (server) ssl.AuthenticateAsServer(cert, true, tls12, false);
                else ssl.AuthenticateAsClient(host, new X509CertificateCollection { cert }, tls12, false);
            }
            catch (AuthenticationException)
            {
                ssl.Dispose();
                throw new IOException(seen != null && !ok ? "certificate " + DfTls.Pretty(seen) + " is not trusted" : "TLS handshake failed (is TLS set the same on both sides?)");
            }
            return ssl;
        }

        public abstract void Dispose();
    }

    // ---------------------------------------------------------------- KvmLite as a Deskflow SERVER: Deskflow PCs connect in and become screens
    class DfScreen
    {
        public string Name;
        public volatile bool Ready;
        public Rectangle Rect;
        internal DfWire Wire;
        internal long LastHeard;
        internal uint Seq;
        internal long ClipVersionSent = -1;
        public bool Grabbed;   // this screen owns a newer clipboard

        void Send(DfOut m) { try { Wire.Send(m); } catch { } }
        public void Enter(int x, int y, int mask) { Seq++; Send(new DfOut("CINN").U16(x).U16(y).U32(Seq).U16(mask)); }
        public void Leave() { Send(new DfOut("COUT")); }
        public void MoveAbs(int x, int y) { Send(new DfOut("DMMV").U16(x).U16(y)); }
        public void MoveRel(int dx, int dy) { Send(new DfOut("DMRM").U16(dx).U16(dy)); }
        public void Button(int id, bool down) { Send(new DfOut(down ? "DMDN" : "DMUP").U8(id)); }
        public void Wheel(int dx, int dy) { Send(new DfOut("DMWM").U16(dx).U16(dy)); }
        public void KeyDown(uint id, int mask, int button) { Send(new DfOut("DKDN").U16((int)id).U16(mask).U16(button)); }
        public void KeyRepeat(uint id, int mask, int count, int button) { Send(new DfOut("DKRP").U16((int)id).U16(mask).U16(count).U16(button)); }
        public void KeyUp(uint id, int mask, int button) { Send(new DfOut("DKUP").U16((int)id).U16(mask).U16(button)); }
        public void Clipboard(byte[] marshalled)
        {
            try { Wire.Send(new DfOut("CCLP").U8(0).U32(0)); DfClipboard.Send(Wire, 0, 0, marshalled); } catch { }
        }
    }

    class DfServerHost : DfLink
    {
        readonly TcpListener listener;
        readonly X509Certificate2 cert;
        readonly Func<string, string, bool> trust;     // (who, fingerprint) -> trusted?
        readonly long maxClip;
        readonly List<DfScreen> screens = new List<DfScreen>();
        public event Action<DfScreen, bool> ScreenState;
        public event Action<DfScreen, byte[]> ClipboardFromScreen;

        public DfServerHost(int port, X509Certificate2 cert, Func<string, string, bool> trust, long maxClip)
        {
            this.cert = cert; this.trust = trust; this.maxClip = maxClip;
            listener = new TcpListener(IPAddress.Any, port);
            listener.Start();
            new Thread(AcceptLoop) { IsBackground = true, Name = "df-accept" }.Start();
            new Thread(KeepAliveLoop) { IsBackground = true, Name = "df-keepalive" }.Start();
        }

        public DfScreen[] Screens { get { lock (screens) return screens.Where(s => s.Ready).ToArray(); } }

        public DfScreen Find(string name)
        {
            lock (screens) return screens.FirstOrDefault(s => s.Ready && string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
        }

        static long Now { get { return Environment.TickCount & 0x7FFFFFFF; } }

        void AcceptLoop()
        {
            while (running)
            {
                TcpClient c;
                try { c = listener.AcceptTcpClient(); }
                catch { if (!running) return; Thread.Sleep(200); continue; }
                new Thread(() => Serve(c)) { IsBackground = true, Name = "df-client" }.Start();
            }
        }

        void Serve(TcpClient tcp)
        {
            DfScreen scr = null;
            string from = ((IPEndPoint)tcp.Client.RemoteEndPoint).Address.ToString();
            try
            {
                tcp.ReceiveTimeout = 30000;
                var wire = new DfWire(tcp, Secure(tcp, true, null, cert, fp => trust("Deskflow PC at " + from, fp)));
                wire.Send(new DfOut("Barrier").U16(1).U16(6));
                var hb = new DfIn(wire.Read(), false);
                hb.Raw(7);
                int major = hb.U16(), minor = hb.U16();
                string name = PcLayout.Clean(Encoding.UTF8.GetString(hb.Str()));
                if (major != 1 || minor < 6) { wire.Send(new DfOut("EICV").U16(1).U16(6)); throw new IOException("protocol " + major + "." + minor + " is too old"); }
                lock (screens)
                {
                    if (screens.Any(s => s.Ready && string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase))) { wire.Send(new DfOut("EBSY")); throw new IOException("a screen called " + name + " is already connected"); }
                    scr = new DfScreen { Name = name, Wire = wire, LastHeard = Now };
                    screens.Add(scr);
                }
                wire.Send(new DfOut("QINF"));
                tcp.ReceiveTimeout = 0;
                var asm = new DfClipAssembler(maxClip);
                while (running)
                {
                    var m = new DfIn(wire.Read(), true);
                    scr.LastHeard = Now;
                    switch (m.Code)
                    {
                        case "DINF":
                            int x = m.I16(), y = m.I16(), w = m.U16(), h = m.U16();
                            scr.Rect = new Rectangle(x, y, Math.Max(1, w), Math.Max(1, h));
                            wire.Send(new DfOut("CIAK"));
                            if (!scr.Ready)
                            {
                                wire.Send(new DfOut("CROP"));
                                wire.Send(new DfOut("DSOP").U32(0));
                                scr.Ready = true;
                                Say("Deskflow PC \"" + name + "\" joined (" + w + "x" + h + ").");
                                var h1 = ScreenState; if (h1 != null) h1(scr, true);
                            }
                            break;
                        case "CCLP": scr.Grabbed = true; break;
                        case "DCLP":
                            int id = m.U8(); m.U32(); int mark = m.U8(); var data = m.Str();
                            if (id != 0) break;
                            var full = asm.Add(mark, data);
                            if (full != null) { scr.Grabbed = false; var h2 = ClipboardFromScreen; if (h2 != null) h2(scr, full); }
                            break;
                        case "CBYE": throw new IOException("said goodbye");
                    }
                }
            }
            catch (Exception ex) { if (running) Say("Deskflow PC " + (scr != null ? "\"" + scr.Name + "\"" : from) + " disconnected: " + ex.Message); }
            finally
            {
                bool wasReady = false;
                if (scr != null) { lock (screens) screens.Remove(scr); wasReady = scr.Ready; scr.Ready = false; scr.Wire.Dispose(); }
                else try { tcp.Close(); } catch { }
                if (wasReady) { var h = ScreenState; if (h != null) h(scr, false); }
            }
        }

        void KeepAliveLoop()
        {
            while (running)
            {
                Thread.Sleep(3000);
                DfScreen[] all; lock (screens) all = screens.ToArray();
                foreach (var s in all)
                {
                    if (Now - s.LastHeard > 9500) { Say("Deskflow PC \"" + s.Name + "\" stopped answering."); s.Wire.Dispose(); continue; }
                    try { s.Wire.Send(new DfOut("CALV")); } catch { }
                }
            }
        }

        public override void Dispose()
        {
            running = false;
            try { listener.Stop(); } catch { }
            DfScreen[] all; lock (screens) all = screens.ToArray();
            foreach (var s in all) { try { s.Wire.Send(new DfOut("CBYE")); } catch { } s.Wire.Dispose(); }
        }
    }

    // ---------------------------------------------------------------- KvmLite as a Deskflow CLIENT: this PC becomes a screen of a Deskflow PC
    class DfClientLink : DfLink
    {
        readonly string host, name; readonly int port;
        readonly X509Certificate2 cert;
        readonly Func<string, string, bool> trust;
        readonly Func<Rectangle> screenRect;
        readonly Func<Point> cursor;
        long maxClip;
        DfWire wire;
        uint seq;
        byte[] pendingClip;      // our clipboard, sent when the pointer leaves this PC
        bool clipAllowed = true;
        public volatile bool Connected;

        public event Action<int, int, int> Enter;               // x, y, modifier mask
        public event Action Leave;
        public event Action<int, int> MoveAbs, MoveRel;
        public event Action<int, bool> Button;                   // Deskflow button id (1 left, 2 middle, 3 right, 4/5 extra)
        public event Action<int, int> Wheel;                     // dx, dy (120 per notch)
        public event Action<string, uint, int, int, int> Key;    // "down"/"up"/"repeat", KeyID, mask, button, count
        public event Action<byte[]> Clipboard;
        public event Action<bool> StateChanged;

        public DfClientLink(string host, int port, string name, X509Certificate2 cert, Func<string, string, bool> trust, Func<Rectangle> screenRect, Func<Point> cursor, long maxClip)
        {
            this.host = host; this.port = port; this.name = name; this.cert = cert; this.trust = trust; this.screenRect = screenRect; this.cursor = cursor; this.maxClip = maxClip;
            new Thread(Loop) { IsBackground = true, Name = "df-client" }.Start();
        }

        public void SetClipboard(byte[] marshalled)
        {
            pendingClip = marshalled;
            var w = wire;
            if (w != null && Connected && clipAllowed) try { w.Send(new DfOut("CCLP").U8(0).U32(seq)); } catch { }
        }

        public void SendInfo()
        {
            var w = wire;
            if (w == null) return;
            var r = screenRect(); var c = cursor();
            try { w.Send(new DfOut("DINF").U16(r.X).U16(r.Y).U16(r.Width).U16(r.Height).U16(0).U16(c.X).U16(c.Y)); } catch { }
        }

        void Loop()
        {
            bool loggedWait = false;
            while (running)
            {
                TcpClient tcp = null;
                try
                {
                    tcp = new TcpClient();
                    var ar = tcp.BeginConnect(host, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(5000) || !tcp.Connected) throw new IOException("no answer from " + host + ":" + port);
                    tcp.EndConnect(ar);
                    loggedWait = false;
                    Session(tcp);
                }
                catch (Exception ex)
                {
                    if (running && (!loggedWait || Connected)) Say("Deskflow link to " + host + ": " + ex.Message + " (retrying)");
                    loggedWait = true;
                }
                finally
                {
                    var w = wire; wire = null;
                    if (w != null) w.Dispose(); else if (tcp != null) try { tcp.Close(); } catch { }
                    if (Connected) { Connected = false; var h = StateChanged; if (h != null) h(false); var l = Leave; if (l != null) l(); }
                }
                for (int i = 0; i < 30 && running; i++) Thread.Sleep(100);
            }
        }

        void Session(TcpClient tcp)
        {
            tcp.ReceiveTimeout = 10000;
            var w = new DfWire(tcp, Secure(tcp, false, host, cert, fp => trust("Deskflow PC " + host, fp)));
            wire = w;
            var hello = new DfIn(w.Read(), false);
            var proto = hello.Raw(7);
            string pname = Encoding.ASCII.GetString(proto);
            int major = hello.U16(), minor = hello.U16();
            if (!pname.Equals("Barrier", StringComparison.OrdinalIgnoreCase) && !pname.Equals("Synergy", StringComparison.OrdinalIgnoreCase))
                throw new IOException("that is not a Deskflow/Synergy/Barrier server");
            if (major != 1 || minor < 6) throw new IOException("server protocol " + major + "." + minor + " is too old (need 1.6 or newer)");
            w.Send(new DfOut(null).Raw(proto).U16(1).U16(6).Str(name));

            int keepAliveMs = 3000;
            var asm = new DfClipAssembler(maxClip);
            while (running)
            {
                tcp.ReceiveTimeout = keepAliveMs * 3 + 500;
                DfIn m;
                try { m = new DfIn(w.Read(), true); }
                catch (IOException) { throw new IOException("connection lost"); }
                switch (m.Code)
                {
                    case "QINF": SendInfo(); break;
                    case "CIAK": break;
                    case "CROP": keepAliveMs = 3000; clipAllowed = true; break;
                    case "DSOP":
                        uint n = m.U32();
                        for (uint i = 0; i + 1 < n; i += 2)
                        {
                            uint opt = m.U32(), val = m.U32();
                            if (opt == 0x48415254 && val > 0 && val < 60000) keepAliveMs = (int)val;            // HART
                            else if (opt == 0x434C5053) clipAllowed = val != 0;                                    // CLPS
                            else if (opt == 0x434C535A) { clipAllowed = val != 0; maxClip = Math.Min(maxClip, (long)val * 1024); asm = new DfClipAssembler(maxClip); }   // CLSZ
                        }
                        if (!Connected) { Connected = true; Say("Joined Deskflow PC " + host + " as \"" + name + "\"."); var h = StateChanged; if (h != null) h(true); }
                        break;
                    case "CALV": w.Send(new DfOut("CALV")); break;
                    case "CNOP": break;
                    case "CINN":
                        { int x = m.I16(), y = m.I16(); seq = m.U32(); int mask = m.U16(); var h = Enter; if (h != null) h(x, y, mask); }
                        break;
                    case "COUT":
                        { var h = Leave; if (h != null) h(); }
                        var clip = pendingClip;
                        if (clip != null && clipAllowed) { pendingClip = null; DfClipboard.Send(w, 0, seq, clip); }
                        break;
                    case "DMMV": { int x = m.I16(), y = m.I16(); var h = MoveAbs; if (h != null) h(x, y); } break;
                    case "DMRM": { int x = m.I16(), y = m.I16(); var h = MoveRel; if (h != null) h(x, y); } break;
                    case "DMDN": case "DMUP": { int b = m.U8(); var h = Button; if (h != null) h(b, m.Code == "DMDN"); } break;
                    case "DMWM":
                        { int x = m.I16(), y = m.Left >= 2 ? m.I16() : 0; var h = Wheel; if (h != null) h(x, y); }
                        break;
                    case "DKDN": case "DKUP":
                        { uint id = (uint)m.U16(); int mask = m.U16(), btn = m.Left >= 2 ? m.U16() : 0; var h = Key; if (h != null) h(m.Code == "DKDN" ? "down" : "up", id, mask, btn, 1); }
                        break;
                    case "DKRP":
                        { uint id = (uint)m.U16(); int mask = m.U16(), count = m.U16(), btn = m.Left >= 2 ? m.U16() : 0; var h = Key; if (h != null) h("repeat", id, mask, btn, count); }
                        break;
                    case "DCLP":
                        {
                            int id = m.U8(); m.U32(); int mark = m.U8(); var data = m.Str();
                            if (id != 0 || !clipAllowed) break;
                            var full = asm.Add(mark, data);
                            if (full != null) { var h = Clipboard; if (h != null) h(full); }
                        }
                        break;
                    case "CCLP": case "CSEC": case "LSYN": case "SECN": break;
                    case "CBYE": throw new IOException("the Deskflow PC closed the connection");
                    case "EICV": throw new IOException("the Deskflow PC uses an incompatible protocol version");
                    case "EBSY": throw new IOException("a screen called \"" + name + "\" is already connected there");
                    case "EUNK": throw new IOException("the Deskflow PC has no screen called \"" + name + "\" - add one with exactly that name in Deskflow's screen layout");
                    case "EBAD": throw new IOException("the Deskflow PC reported a protocol error");
                }
            }
        }

        public override void Dispose()
        {
            running = false;
            var w = wire;
            if (w != null) w.Dispose();   // only a server sends CBYE; Deskflow logs it as an error from a client
        }
    }
}
