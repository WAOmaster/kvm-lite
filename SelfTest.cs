// KvmLite.exe --selftest : checks the network, layout, package and geometry code without touching the real mouse.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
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
            foreach (var t in new Action[] { NetTests, LayoutTests, PackageTests, GeoTests })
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
    }
}
