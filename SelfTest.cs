// KvmLite.exe --selftest : checks the network, layout, package and geometry code without touching the real mouse.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Drawing.Imaging;
using System.Net;
using System.Text;
using System.Threading;

namespace KvmLite
{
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
            foreach (var t in new Action[] { NetTests, LayoutTests, PackageTests, GeoTests, DeskflowWireTests, DeskflowLinkTests })
            {
                try { t(); }
                catch (Exception ex) { Check(false, t.Method.Name + " crashed: " + ex); }
            }
            lines.Add(ok ? "ALL PASSED" : "SOME FAILED");
            string text = string.Join(Environment.NewLine, lines);
            try { File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "selftest-result.txt"), text); } catch { }
            if (Native.AttachConsole(-1)) Console.WriteLine(Environment.NewLine + text);
            return ok ? 0 : 1;
        }

        static IPEndPoint Lo(int port) { return new IPEndPoint(IPAddress.Loopback, port); }

        static Peer PeerOn(Net n, int port) { return n.Peers.FirstOrDefault(p => p.EP.Port == port); }

        static void NetTests()
        {
            const string code = "ABCD-EFGH-JKLM";
            var a = new Net(39201, code, "PC-A");
            var b = new Net(39202, code, "PC-B");
            var c = new Net(39203, code, "PC-C");
            a.DropRate = b.DropRate = c.DropRate = 0.15;
            a.AddStatic(Lo(39202)); a.AddStatic(Lo(39203));
            b.AddStatic(Lo(39201));
            c.AddStatic(Lo(39201));

            var ctrl = new List<int>(); var bulk = new MemoryStream(); var gate = new object();
            b.Message += (p, k, body) =>
            {
                lock (gate)
                {
                    if (k == Proto.Key) ctrl.Add(BitConverter.ToInt32(body, 0));
                    else if (k == Proto.PkgChunk) bulk.Write(body, 0, body.Length);
                }
            };
            int cGot = 0;
            c.Message += (p, k, body) => { if (k == Proto.Key) Interlocked.Increment(ref cGot); };
            a.Start(); b.Start(); c.Start();

            Check(WaitFor(() => a.Connected.Length == 2 && b.Connected.Length == 1 && c.Connected.Length == 1, 10000), "three PCs connect (15% packet loss)");
            var pb = PeerOn(a, 39202); var pc = PeerOn(a, 39203);
            Check(pb != null && pb.Name == "PC-B" && pc != null && pc.Name == "PC-C", "PCs learn each other's names");

            // 24 MB of bulk data; while it is moving, input messages must still arrive quickly
            var big = new byte[24 << 20]; new Random(5).NextBytes(big);
            var sender = new Thread(() =>
            {
                for (int off = 0; off < big.Length; off += 1200)
                {
                    int n = Math.Min(1200, big.Length - off); var chunk = new byte[n];
                    Buffer.BlockCopy(big, off, chunk, 0, n);
                    if (!a.SendReliableBlocking(pb, Proto.ChBulk, Proto.PkgChunk, chunk, null)) break;
                }
            });
            sender.Start();
            WaitFor(() => { lock (gate) return bulk.Length > (1 << 20); }, 20000);
            var sw = Stopwatch.StartNew();
            for (int i = 0; i < 300; i++) a.SendReliable(pb, Proto.ChControl, Proto.Key, BitConverter.GetBytes(i));
            bool ctrlDone = WaitFor(() => { lock (gate) return ctrl.Count >= 300; }, 20000);
            long ctrlMs = sw.ElapsedMilliseconds;
            long bulkAtCtrlDone; lock (gate) bulkAtCtrlDone = bulk.Length;
            for (int i = 0; i < 50; i++) a.SendReliable(pc, Proto.ChControl, Proto.Key, BitConverter.GetBytes(i));
            WaitFor(() => { lock (gate) return bulk.Length >= big.Length; }, 120000);
            sender.Join(5000);
            lock (gate)
            {
                bool inOrder = ctrl.Count == 300;
                for (int i = 0; inOrder && i < 300; i++) inOrder = ctrl[i] == i;
                Check(ctrlDone && inOrder, "300 input messages arrive in order during a big transfer");
                Check(ctrlDone && bulkAtCtrlDone < big.Length && ctrlMs < 1500,
                      "input is not stuck behind the transfer (took " + ctrlMs + " ms; transfer was " + (bulkAtCtrlDone * 100 / big.Length) + "% done)");
                Check(bulk.Length == big.Length && bulk.ToArray().SequenceEqual(big), "24 MB transfer arrives intact with flow control");
            }
            Check(WaitFor(() => cGot >= 50, 5000), "a third PC receives its own messages");

            // a PC that only knows A's address is accepted by A
            var d = new Net(39204, code, "PC-D");
            d.AddStatic(Lo(39201));
            d.Start();
            Check(WaitFor(() => d.Connected.Length == 1 && a.Connected.Any(p => p.Name == "PC-D"), 10000), "a new PC that knows one address is accepted");
            d.Dispose();

            // restart
            b.Dispose();
            var b2 = new Net(39202, code, "PC-B");
            b2.AddStatic(Lo(39201));
            int got2 = 0;
            b2.Message += (p, k, body) => { if (k == Proto.Key) Interlocked.Increment(ref got2); };
            b2.Start();
            Check(WaitFor(() => b2.Connected.Length == 1 && a.IsConnected(PeerOn(a, 39202)), 10000), "reconnects after a PC restarts");
            WaitFor(() => a.SendReliable(PeerOn(a, 39202), Proto.ChControl, Proto.Key, BitConverter.GetBytes(1)), 2000);
            Check(WaitFor(() => got2 >= 1, 5000), "messages flow after the restart");
            a.Dispose(); b2.Dispose(); c.Dispose();

            // wrong code
            var x = new Net(39205, "code-one-111", "X");
            var y = new Net(39206, "code-two-222", "Y");
            x.AddStatic(Lo(39206)); y.AddStatic(Lo(39205));
            x.Start(); y.Start();
            Thread.Sleep(3500);
            Check(x.Connected.Length == 0 && y.Connected.Length == 0, "different pairing codes never connect");
            x.Dispose(); y.Dispose();
        }

        static void LayoutTests()
        {
            var l = new PcLayout { Version = 42 };
            l.Entries.Add(new LayoutEntry { Name = "Desk", X = 0, Y = 0 });
            l.Entries.Add(new LayoutEntry { Name = "Laptop", Address = "192.168.1.9", X = 1, Y = 0 });
            l.Entries.Add(new LayoutEntry { Name = "TV", Address = "192.168.1.7", X = 0, Y = -1 });
            var r = PcLayout.Parse(l.Serialize());
            Check(r.Version == 42 && r.Entries.Count == 3 && r.Find("laptop").Address == "192.168.1.9", "layout survives being sent and read back");
            Check(r.Neighbor("Desk", Edge.Right).Name == "Laptop" && r.Neighbor("Desk", Edge.Top).Name == "TV" && r.Neighbor("Desk", Edge.Left) == null, "neighbours are found in each direction");
            Check(r.Neighbor("Laptop", Edge.Left).Name == "Desk", "and back again");
            var o = r.Ordered();
            Check(o[0].Name == "TV" && o[1].Name == "Desk" && o[2].Name == "Laptop", "hotkey numbers run top row first, left to right");
            Check(PcLayout.Parse("v=1\nA\t\t0\t0\nB\t\t0\t0\nbad line\n").Entries.Count == 1, "bad or overlapping layout lines are ignored");
        }

        static void PackageTests()
        {
            string root = Path.Combine(Path.GetTempPath(), "kvmlite-selftest-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string src = Path.Combine(root, "src"), dst = Path.Combine(root, "dst");
            Directory.CreateDirectory(Path.Combine(src, "Folder", "Sub"));
            File.WriteAllText(Path.Combine(src, "note.txt"), "hello");
            var bin = new byte[200000]; new Random(3).NextBytes(bin);
            File.WriteAllBytes(Path.Combine(src, "Folder", "Sub", "data.bin"), bin);
            File.WriteAllText(Path.Combine(src, "Folder", "readme.md"), "# hi");
            try
            {
                string err;
                var pkg = Pkg.Build("Hello ünïcode ✓", "{\\rtf1 hi}", "<b>hi</b>", new byte[] { 1, 2, 3 },
                                    new[] { Path.Combine(src, "note.txt"), Path.Combine(src, "Folder") }, true, 10 << 20, out err);
                Check(pkg != null, "package builds (" + err + ")");
                var c = Pkg.Parse(pkg, dst, true);
                Check(c.Text == "Hello ünïcode ✓" && c.Rtf == "{\\rtf1 hi}" && c.Html == "<b>hi</b>" && c.Png.SequenceEqual(new byte[] { 1, 2, 3 }) && c.Drop,
                      "text, formatted text, HTML and picture come through");
                Check(File.ReadAllText(Path.Combine(dst, "note.txt")) == "hello" &&
                      File.ReadAllBytes(Path.Combine(dst, "Folder", "Sub", "data.bin")).SequenceEqual(bin) &&
                      File.Exists(Path.Combine(dst, "Folder", "readme.md")), "files and folders come through intact");
                Check(c.TopLevel.Count == 2, "pasting gives the two copied items");
                File.Delete(pkg);

                string err2;
                Check(Pkg.Build(null, null, null, null, new[] { Path.Combine(src, "Folder") }, false, 1000, out err2) == null && err2.Contains("too big"), "size limit is enforced");

                // a hostile package trying to write outside the folder
                string evil = Path.Combine(root, "evil.pkg");
                using (var w = new BinaryWriter(File.Create(evil), Encoding.UTF8))
                {
                    w.Write(Encoding.ASCII.GetBytes("KVP2")); w.Write((byte)1);
                    var rel = Encoding.UTF8.GetBytes("../escaped.txt");
                    w.Write((byte)'F'); w.Write(rel.Length); w.Write(rel); w.Write(2L); w.Write(new byte[] { 65, 66 }); w.Write((byte)'E');
                }
                bool refused = false;
                try { Pkg.Parse(evil, Path.Combine(root, "dst2"), true); } catch (InvalidDataException) { refused = true; }
                Check(refused && !File.Exists(Path.Combine(root, "escaped.txt")), "a package that tries to write outside its folder is refused");
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        static void GeoTests()
        {
            Geo.Set(new[] { new Rectangle(0, 0, 1920, 1080), new Rectangle(1920, 0, 1920, 1080) });
            Check(Geo.AtEdge(new Point(3839, 500), Edge.Right), "right edge of the right screen triggers");
            Check(!Geo.AtEdge(new Point(1919, 500), Edge.Right), "the border between two screens does not trigger");
            Check(Geo.LeavesThrough(new Point(1, 500), -3, 0, Edge.Left), "moving left off the left edge leaves");
            Check(!Geo.LeavesThrough(new Point(1, 500), 0, -3, Edge.Left), "moving up near the left edge stays");
            var p = Geo.EdgePoint(Edge.Left, 0.5f, 1);
            Check(p.X == 1 && Math.Abs(p.Y - 539) <= 1, "entry point lands halfway down the left edge");
            Check(Geo.Clamp(new Point(5000, -20)) == new Point(3839, 0), "off-screen points clamp onto the desktop");
            Check(Geo.InCorner(new Point(3835, 5), 20) && !Geo.InCorner(new Point(3835, 500), 20), "corner dead zones are detected");
        }

        // ---------------------------------------------------------------- Deskflow compatibility
        static string Hex(byte[] b) { return BitConverter.ToString(b); }

        static void DeskflowWireTests()
        {
            // byte layouts copied from Deskflow's protocol reference
            Check(Hex(new DfOut("CINN").U16(400).U16(300).U32(1).U16(0).Bytes) == Hex(Encoding.ASCII.GetBytes("CINN").Concat(new byte[] { 1, 0x90, 1, 0x2C, 0, 0, 0, 1, 0, 0 }).ToArray()), "Deskflow: CINN bytes match the reference");
            Check(Hex(new DfOut("DMRM").U16(10).U16(-10).Bytes) == Hex(Encoding.ASCII.GetBytes("DMRM").Concat(new byte[] { 0, 0x0A, 0xFF, 0xF6 }).ToArray()), "Deskflow: negative moves encode as the reference shows");
            Check(Hex(new DfOut("Barrier").U16(1).U16(6).Bytes) == Hex(Encoding.ASCII.GetBytes("Barrier").Concat(new byte[] { 0, 1, 0, 6 }).ToArray()), "Deskflow: hello is 'Barrier' + version");
            var dclp = new DfOut("DCLP").U8(0).U32(1).U8(0).Str(Encoding.ASCII.GetBytes("Hello World")).Bytes;
            Check(Hex(dclp) == Hex(Encoding.ASCII.GetBytes("DCLP").Concat(new byte[] { 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x0B }).Concat(Encoding.ASCII.GetBytes("Hello World")).ToArray()), "Deskflow: DCLP bytes match the reference");

            byte[] dib;
            using (var bmp = new Bitmap(3, 2)) { bmp.SetPixel(1, 1, Color.Red); dib = DfClipboard.ImageToDib(bmp); }
            var m = DfClipboard.Marshal(new DfClip { Text = "line1\r\nline2 ünï", Html = "<b>x</b>", Dib = dib });
            var r = new DfIn(m, false);
            Check(r.U32() == 3 && r.U32() == 0 && r.U32() == Encoding.UTF8.GetByteCount("line1\nline2 ünï"), "Deskflow: clipboard uses format ids and LF line ends");
            var back = DfClipboard.Unmarshal(m);
            Check(back.Text == "line1\r\nline2 ünï" && back.Html == "<b>x</b>" && back.Dib.SequenceEqual(dib), "Deskflow: clipboard text, HTML and picture survive a round trip");
            using (var img = DfClipboard.DibToImage(dib)) Check(img.Width == 3 && ((Bitmap)img).GetPixel(1, 1).ToArgb() == Color.Red.ToArgb(), "Deskflow: a picture comes back with the right pixels");
            string cf = DfClipboard.WrapCfHtml("<i>hé</i>");
            Check(DfClipboard.Fragment(cf) == "<i>hé</i>", "Deskflow: Windows HTML clipboard format converts both ways");

            Check(DfKeys.ToKeyId(0x0D, 0x1C, false, false, false, false) == 0xEF0D && DfKeys.ToKeyId(0x0D, 0x1C, true, false, false, false) == 0xEF8D, "Deskflow: Enter and keypad Enter map to their key ids");
            Check(DfKeys.ToKeyId(0x74, 0x3F, false, false, false, false) == 0xEFC2 && DfKeys.ToKeyId(0xA0, 0x2A, false, false, false, false) == 0xEFE1, "Deskflow: F5 and left Shift map to their key ids");
            uint a = DfKeys.ToKeyId(0x41, 0x1E, false, false, false, false), A = DfKeys.ToKeyId(0x41, 0x1E, false, true, false, false);
            Check(a == 'a' && A == 'A', "Deskflow: letters are sent as characters, Shift gives capitals (got " + a + "/" + A + ")");
            var t1 = DfKeys.FromKeyId(0xEF51); var t2 = DfKeys.FromKeyId('a'); var t3 = DfKeys.FromKeyId(0x263A);
            Check(t1 != null && t1.Vk == 0x25 && t2 != null && t2.Vk == 0x41 && t2.Char && !t2.Shift && t3 != null && t3.Unicode, "Deskflow: incoming key ids map to Windows keys, or typed as a character when no key exists ("
                + (t1 == null ? "null" : t1.Vk.ToString()) + "/" + (t2 == null ? "null" : t2.Vk + " " + t2.Char + " " + t2.Shift) + "/" + (t3 == null ? "null" : t3.Unicode.ToString()) + ")");
        }

        static void DeskflowLinkTests()
        {
            var cert = DfTls.LoadOrCreate();
            string mine = DfTls.Fingerprint(cert);
            Func<string, string, bool> trustMine = (who, fp) => fp == mine;
            const int port = 39300;
            DfServerHost host = null; DfClientLink cl = null, bad = null, dup = null, plainC = null; DfServerHost plainH = null;
            try
            {
                host = new DfServerHost(port, cert, trustMine, 64 << 20);
                DfScreen scr = null; bool down = false; byte[] fromScreen = null;
                host.ScreenState += (s, up) => { if (up) scr = s; else down = true; };
                host.ClipboardFromScreen += (s, d) => fromScreen = d;

                var got = new List<string>(); byte[] toClient = null;
                cl = new DfClientLink("127.0.0.1", port, "MacBook", cert, trustMine, () => new Rectangle(0, 0, 1920, 1080), () => new Point(5, 5), 64 << 20);
                cl.Enter += (x, y, mk) => { lock (got) got.Add("enter " + x + " " + y + " " + mk); };
                cl.Leave += () => { lock (got) got.Add("leave"); };
                cl.MoveAbs += (x, y) => { lock (got) got.Add("move " + x + " " + y); };
                cl.MoveRel += (x, y) => { lock (got) got.Add("rel " + x + " " + y); };
                cl.Button += (b, d) => { lock (got) got.Add("button " + b + " " + d); };
                cl.Wheel += (x, y) => { lock (got) got.Add("wheel " + x + " " + y); };
                cl.Key += (k, id, mk, b, n) => { lock (got) got.Add(k + " " + id + " " + mk + " " + b + " " + n); };
                cl.Clipboard += d => toClient = d;

                Check(WaitFor(() => cl.Connected && scr != null, 8000), "Deskflow: a client joins over TLS (handshake, screen info, options)");
                if (scr == null) return;
                Check(scr.Name == "MacBook" && scr.Rect == new Rectangle(0, 0, 1920, 1080), "Deskflow: the server learns the screen's name and size");

                scr.Enter(100, 200, 0x1000); scr.MoveAbs(-5, 7); scr.MoveRel(3, -4); scr.Button(3, true); scr.Button(3, false); scr.Wheel(0, -120);
                scr.KeyDown(0x61, 1, 30); scr.KeyRepeat(0x61, 1, 2, 30); scr.KeyUp(0x61, 1, 30);
                string[] want = { "enter 100 200 4096", "move -5 7", "rel 3 -4", "button 3 True", "button 3 False", "wheel 0 -120", "down 97 1 30 1", "repeat 97 1 30 2", "up 97 1 30 1" };
                Check(WaitFor(() => { lock (got) return got.Count >= want.Length; }, 4000) && got.Take(want.Length).SequenceEqual(want), "Deskflow: enter, moves, buttons, wheel and keys arrive intact (" + string.Join(", ", got) + ")");

                var bigText = new string('x', 1200 * 1024) + "end";   // forces three 512 KB chunks
                cl.SetClipboard(DfClipboard.Marshal(new DfClip { Text = bigText }));
                Thread.Sleep(200);
                scr.Leave();
                Check(WaitFor(() => fromScreen != null, 8000) && DfClipboard.Unmarshal(fromScreen).Text == bigText, "Deskflow: a 1.2 MB clipboard goes from the screen to the server when the pointer leaves");
                scr.Clipboard(DfClipboard.Marshal(new DfClip { Text = "from server" }));
                Check(WaitFor(() => toClient != null, 4000) && DfClipboard.Unmarshal(toClient).Text == "from server", "Deskflow: the server's clipboard reaches the screen");

                bad = new DfClientLink("127.0.0.1", port, "Untrusting", cert, (w, fp) => false, () => new Rectangle(0, 0, 800, 600), () => Point.Empty, 1 << 20);
                dup = new DfClientLink("127.0.0.1", port, "macbook", cert, trustMine, () => new Rectangle(0, 0, 800, 600), () => Point.Empty, 1 << 20);
                Thread.Sleep(2500);
                Check(!bad.Connected && host.Screens.Length == 1, "Deskflow: a client that does not trust the server's fingerprint does not connect");
                Check(!dup.Connected, "Deskflow: a second screen with the same name is refused");
                bad.Dispose(); bad = null; dup.Dispose(); dup = null;

                Thread.Sleep(10000);
                Check(cl.Connected && host.Screens.Length == 1, "Deskflow: the link stays up for 10 s on keep-alives");

                plainH = new DfServerHost(port + 1, null, trustMine, 1 << 20);
                plainC = new DfClientLink("127.0.0.1", port + 1, "Linux", null, trustMine, () => new Rectangle(0, 0, 1280, 720), () => Point.Empty, 1 << 20);
                Check(WaitFor(() => plainC.Connected && plainH.Screens.Length == 1, 5000), "Deskflow: works with TLS turned off too");

                cl.Dispose(); cl = null;
                Check(WaitFor(() => down && host.Screens.Length == 0, 5000), "Deskflow: the server notices when a screen disconnects");
            }
            finally
            {
                foreach (var l in new DfLink[] { cl, bad, dup, plainC, host, plainH }) if (l != null) l.Dispose();
            }
        }
    }
}
