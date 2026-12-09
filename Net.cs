// Network layer: one UDP socket, one encrypted session per other PC, two reliable channels per session.
// Channel 0 carries input (small, latency-sensitive); channel 1 carries clipboard and files (bulk),
// so a big file never delays a key press.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace KvmLite
{
    class Pend { public byte[] Plain; public long LastSent = -1; }

    class Chan
    {
        public readonly int Window;
        public uint SendSeq = 1, Next = 1;
        public readonly SortedDictionary<uint, Pend> Unacked = new SortedDictionary<uint, Pend>();
        public readonly Dictionary<uint, byte[]> Rx = new Dictionary<uint, byte[]>();
        public Chan(int window) { Window = window; }
        public void Reset() { SendSeq = 1; Next = 1; Unacked.Clear(); Rx.Clear(); }
    }

    class Peer
    {
        public readonly IPEndPoint EP;
        public readonly string Key;
        public string Name = "";
        public bool Static;                     // configured address: keep calling it
        internal byte[] PeerNonce, EncKey;
        internal HMACSHA256 Mac;
        internal bool Established, Reported;
        internal long LastHeard = -1000000, LastHello = -1000000, LastHeartbeat, Created;
        internal ulong SendCounter, LastUnrel;
        internal readonly Chan[] Ch = { new Chan(64), new Chan(512) };
        public Peer(IPEndPoint ep) { EP = ep; Key = ep.ToString(); }
        public string Label { get { return Name.Length > 0 ? Name : EP.Address.ToString(); } }
    }

    class Net : IDisposable
    {
        const int RtoMs = 200, TimeoutMs = 3000, HelloMs = 1000, HeartbeatMs = 500, DynamicExpireMs = 30000;
        const int SIO_UDP_CONNRESET = -1744830452;

        readonly UdpClient udp;
        readonly int port;
        readonly byte[] master, helloKey;
        public readonly string MyName;
        readonly object gate = new object();
        readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();
        readonly Stopwatch clock = Stopwatch.StartNew();
        readonly byte[] myNonce = new byte[16];
        readonly AesCryptoServiceProvider aes = new AesCryptoServiceProvider { Mode = CipherMode.CBC, Padding = PaddingMode.PKCS7 };
        readonly Dictionary<string, Peer> peers = new Dictionary<string, Peer>();
        Thread rxThread, timerThread;
        volatile bool running;
        long lastBadLog = -100000;

        public double DropRate;                 // self-test: simulated packet loss on receive
        readonly Random dropRng = new Random();

        public event Action<Peer, byte, byte[]> Message;   // receive thread, in order per channel
        public event Action<Peer, bool> PeerState;
        public event Action<string> Log;

        public Net(int port, string password, string name)
        {
            this.port = port;
            name = (name ?? "").Trim();
            MyName = Encoding.UTF8.GetByteCount(name) > 60 ? name.Substring(0, 20) : name;
            master = new Rfc2898DeriveBytes(password, Encoding.UTF8.GetBytes("KvmLite.v1.salt"), 60000).GetBytes(32);
            helloKey = Hmac(master, Encoding.ASCII.GetBytes("hello"));
            rng.GetBytes(myNonce);
            udp = new UdpClient(AddressFamily.InterNetwork);
            try { udp.Client.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null); } catch { }
            try { udp.Client.ReceiveBufferSize = 4 << 20; udp.Client.SendBufferSize = 1 << 20; } catch { }
            udp.EnableBroadcast = true;
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, port));
        }

        public int Port { get { return port; } }
        long Now { get { return clock.ElapsedMilliseconds; } }

        public void Start()
        {
            running = true;
            rxThread = new Thread(RxLoop) { IsBackground = true, Name = "rx" };
            timerThread = new Thread(TimerLoop) { IsBackground = true, Name = "net-timer" };
            rxThread.Start(); timerThread.Start();
        }

        public void Dispose()
        {
            running = false;
            lock (gate) Monitor.PulseAll(gate);
            try { udp.Close(); } catch { }
            if (timerThread != null) timerThread.Join(500);
            if (rxThread != null) rxThread.Join(500);
        }

        public Peer AddStatic(IPEndPoint ep)
        {
            lock (gate)
            {
                Peer p;
                if (!peers.TryGetValue(ep.ToString(), out p)) { p = new Peer(ep) { Created = Now }; peers[p.Key] = p; }
                p.Static = true;
                return p;
            }
        }

        public Peer[] Peers { get { lock (gate) return peers.Values.ToArray(); } }
        public Peer[] Connected { get { lock (gate) return peers.Values.Where(Conn).ToArray(); } }
        public bool IsConnected(Peer p) { lock (gate) return Conn(p); }
        bool Conn(Peer p) { return p.Established && Now - p.LastHeard < TimeoutMs; }

        public int Pending(Peer p, int ch) { lock (gate) return p.Ch[ch].Unacked.Count; }

        // ---------------------------------------------------------------- helpers
        static byte[] Hmac(byte[] key, byte[] data) { using (var h = new HMACSHA256(key)) return h.ComputeHash(data); }
        static byte[] Hmac(byte[] key, byte[] data, int off, int n) { using (var h = new HMACSHA256(key)) return h.ComputeHash(data, off, n); }

        static bool FixedEq(byte[] a, int ao, byte[] b, int bo, int n)
        {
            int d = 0;
            for (int i = 0; i < n; i++) d |= a[ao + i] ^ b[bo + i];
            return d == 0;
        }

        static byte[] Sub(byte[] a, int off, int n) { var r = new byte[n]; Buffer.BlockCopy(a, off, r, 0, n); return r; }

        void RaiseLog(string s) { var h = Log; if (h != null) h(s); }

        void Send(byte[] p, IPEndPoint ep) { try { udp.Send(p, p.Length, ep); } catch { } }

        bool BadMac()
        {
            if (Now - lastBadLog > 5000) { lastBadLog = Now; RaiseLog("A PC answered but its pairing code does not match."); }
            return false;
        }

        // ---------------------------------------------------------------- handshake
        // HELLO    = [1][ver][myNonce16][echoNonce16][nameLen][name][mac16]
        // DISCOVER = [3][ver][myNonce16][nameLen][name][mac16]   (broadcast, best effort)
        byte[] NameBytes { get { return Encoding.UTF8.GetBytes(MyName); } }

        void SendHello(Peer peer)
        {
            var nb = NameBytes;
            var p = new byte[35 + nb.Length + 16];
            p[0] = 1; p[1] = Proto.Version;
            lock (gate)
            {
                Buffer.BlockCopy(myNonce, 0, p, 2, 16);
                if (peer.PeerNonce != null) Buffer.BlockCopy(peer.PeerNonce, 0, p, 18, 16);
                peer.LastHello = Now;
            }
            p[34] = (byte)nb.Length;
            Buffer.BlockCopy(nb, 0, p, 35, nb.Length);
            var m = Hmac(helloKey, p, 0, 35 + nb.Length);
            Buffer.BlockCopy(m, 0, p, 35 + nb.Length, 16);
            Send(p, peer.EP);
        }

        void HandleHello(byte[] p, IPEndPoint from)
        {
            if (p.Length < 51 || p[1] != Proto.Version) return;
            int nl = p[34];
            if (p.Length != 35 + nl + 16) return;
            var m = Hmac(helloKey, p, 0, 35 + nl);
            if (!FixedEq(m, 0, p, 35 + nl, 16)) { BadMac(); return; }
            if (FixedEq(myNonce, 0, p, 2, 16)) return;   // my own packet
            Peer peer; bool reply = false;
            lock (gate)
            {
                string key = from.ToString();
                if (!peers.TryGetValue(key, out peer)) { peer = new Peer(from) { Created = Now }; peers[key] = peer; }
                peer.Name = Encoding.UTF8.GetString(p, 35, nl);
                peer.LastHeard = Now;
                if (peer.PeerNonce == null || !FixedEq(peer.PeerNonce, 0, p, 2, 16))
                {
                    peer.PeerNonce = Sub(p, 2, 16);
                    NewSession(peer);
                    reply = true;
                }
                if (FixedEq(myNonce, 0, p, 18, 16) && !peer.Established) { peer.Established = true; reply = true; }
            }
            if (reply) SendHello(peer);
            Update(peer);
        }

        public void Discover()
        {
            var nb = NameBytes;
            var p = new byte[19 + nb.Length + 16];
            p[0] = 3; p[1] = Proto.Version;
            Buffer.BlockCopy(myNonce, 0, p, 2, 16);
            p[18] = (byte)nb.Length;
            Buffer.BlockCopy(nb, 0, p, 19, nb.Length);
            var m = Hmac(helloKey, p, 0, 19 + nb.Length);
            Buffer.BlockCopy(m, 0, p, 19 + nb.Length, 16);
            foreach (var addr in BroadcastAddresses()) Send(p, new IPEndPoint(addr, port));
        }

        static List<IPAddress> BroadcastAddresses()
        {
            var list = new List<IPAddress> { IPAddress.Broadcast };
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                        var a = ua.Address.GetAddressBytes(); var mk = ua.IPv4Mask.GetAddressBytes();
                        var b = new byte[4];
                        for (int i = 0; i < 4; i++) b[i] = (byte)(a[i] | ~mk[i]);
                        var bc = new IPAddress(b);
                        if (!list.Contains(bc)) list.Add(bc);
                    }
                }
            }
            catch { }
            return list;
        }

        void HandleDiscover(byte[] p, IPEndPoint from)
        {
            if (p.Length < 35 || p[1] != Proto.Version) return;
            int nl = p[18];
            if (p.Length != 19 + nl + 16) return;
            var m = Hmac(helloKey, p, 0, 19 + nl);
            if (!FixedEq(m, 0, p, 19 + nl, 16)) { BadMac(); return; }
            if (FixedEq(myNonce, 0, p, 2, 16)) return;   // my own broadcast
            Peer peer;
            lock (gate)
            {
                if (!peers.TryGetValue(from.ToString(), out peer)) { peer = new Peer(from) { Created = Now }; peers[peer.Key] = peer; }
                if (peer.Name.Length == 0) peer.Name = Encoding.UTF8.GetString(p, 19, nl);
            }
            SendHello(peer);
        }

        void NewSession(Peer peer)
        {
            // caller holds gate. Keys depend on both nonces, so old recorded packets never verify.
            bool mineFirst = false;
            for (int i = 0; i < 16; i++) { if (myNonce[i] != peer.PeerNonce[i]) { mineFirst = myNonce[i] < peer.PeerNonce[i]; break; } }
            var both = new byte[32];
            Buffer.BlockCopy(mineFirst ? myNonce : peer.PeerNonce, 0, both, 0, 16);
            Buffer.BlockCopy(mineFirst ? peer.PeerNonce : myNonce, 0, both, 16, 16);
            var k = Hmac(master, both);
            peer.EncKey = Sub(Hmac(k, new byte[] { (byte)'e' }), 0, 16);
            if (peer.Mac != null) peer.Mac.Dispose();
            peer.Mac = new HMACSHA256(Hmac(k, new byte[] { (byte)'m' }));
            peer.Established = false;
            peer.SendCounter = 0; peer.LastUnrel = 0;
            foreach (var c in peer.Ch) c.Reset();
            Monitor.PulseAll(gate);
        }

        // ---------------------------------------------------------------- data
        // packet = [2][counter8][iv16][ciphertext][mac16]; plain = [kind][channel][seq4][body]
        byte[] Seal(Peer peer, byte[] plain)
        {
            ulong ctr = ++peer.SendCounter;
            var iv = new byte[16]; rng.GetBytes(iv);
            byte[] ct;
            using (var e = aes.CreateEncryptor(peer.EncKey, iv)) ct = e.TransformFinalBlock(plain, 0, plain.Length);
            var p = new byte[25 + ct.Length + 16];
            p[0] = 2;
            Buffer.BlockCopy(BitConverter.GetBytes(ctr), 0, p, 1, 8);
            Buffer.BlockCopy(iv, 0, p, 9, 16);
            Buffer.BlockCopy(ct, 0, p, 25, ct.Length);
            var m = peer.Mac.ComputeHash(p, 0, 25 + ct.Length);
            Buffer.BlockCopy(m, 0, p, 25 + ct.Length, 16);
            return p;
        }

        static byte[] Build(byte kind, byte ch, uint seq, byte[] body)
        {
            var p = new byte[6 + (body == null ? 0 : body.Length)];
            p[0] = kind; p[1] = ch;
            Buffer.BlockCopy(BitConverter.GetBytes(seq), 0, p, 2, 4);
            if (body != null) Buffer.BlockCopy(body, 0, p, 6, body.Length);
            return p;
        }

        public bool SendUnreliable(Peer peer, byte kind, byte[] body)
        {
            byte[] pkt;
            lock (gate) { if (!peer.Established) return false; pkt = Seal(peer, Build(kind, 0, 0, body)); }
            Send(pkt, peer.EP);
            return true;
        }

        public bool SendReliable(Peer peer, byte ch, byte kind, byte[] body)
        {
            lock (gate)
            {
                if (!peer.Established) return false;
                var c = peer.Ch[ch];
                uint seq = c.SendSeq++;
                c.Unacked[seq] = new Pend { Plain = Build(kind, ch, seq, body) };
            }
            Pump(peer, false);
            return true;
        }

        // waits while the channel's queue is full (flow control for big transfers)
        public bool SendReliableBlocking(Peer peer, byte ch, byte kind, byte[] body, Func<bool> cancel)
        {
            while (true)
            {
                lock (gate)
                {
                    if (!running || !Conn(peer)) return false;
                    if (peer.Ch[ch].Unacked.Count < peer.Ch[ch].Window * 2) break;
                    Monitor.Wait(gate, 50);
                }
                if (cancel != null && cancel()) return false;
            }
            if (cancel != null && cancel()) return false;
            return SendReliable(peer, ch, kind, body);
        }

        void Pump(Peer peer, bool retransmit)
        {
            var outp = new List<byte[]>();
            lock (gate)
            {
                if (!peer.Established) return;
                long now = Now;
                foreach (var c in peer.Ch)
                {
                    int i = 0;
                    foreach (var kv in c.Unacked)
                    {
                        if (i++ >= c.Window) break;
                        var pd = kv.Value;
                        if (pd.LastSent < 0 || (retransmit && now - pd.LastSent >= RtoMs)) { outp.Add(Seal(peer, pd.Plain)); pd.LastSent = now; }
                    }
                }
            }
            foreach (var p in outp) Send(p, peer.EP);
        }

        void HandleData(byte[] p, IPEndPoint from)
        {
            if (p.Length < 25 + 16 + 16) return;
            var deliver = new List<byte[]>();
            byte[] ack = null; bool pump = false;
            Peer peer;
            lock (gate)
            {
                if (!peers.TryGetValue(from.ToString(), out peer) || peer.Mac == null) return;
                int macOff = p.Length - 16;
                var m = peer.Mac.ComputeHash(p, 0, macOff);
                if (!FixedEq(m, 0, p, macOff, 16)) return;
                ulong ctr = BitConverter.ToUInt64(p, 1);
                byte[] plain;
                using (var d = aes.CreateDecryptor(peer.EncKey, Sub(p, 9, 16))) plain = d.TransformFinalBlock(p, 25, macOff - 25);
                if (plain.Length < 6) return;
                peer.LastHeard = Now;
                peer.Established = true;   // a valid packet proves the peer holds this session's keys
                byte kind = plain[0], ch = plain[1];
                uint seq = BitConverter.ToUInt32(plain, 2);
                if (seq == 0)
                {
                    if (ctr <= peer.LastUnrel) return;   // replay or stale reorder
                    peer.LastUnrel = ctr;
                    if (kind == Proto.Ack && plain.Length >= 6 + 37 && plain[6] < 2)
                    {
                        var c = peer.Ch[plain[6]];
                        uint next = BitConverter.ToUInt32(plain, 7);
                        while (c.Unacked.Count > 0) { uint first = c.Unacked.Keys.First(); if (first >= next) break; c.Unacked.Remove(first); }
                        for (int i = 0; i < 256; i++)
                            if ((plain[11 + i / 8] & (1 << (i % 8))) != 0) c.Unacked.Remove(next + 1 + (uint)i);
                        pump = true;
                        Monitor.PulseAll(gate);
                    }
                    else if (kind != Proto.Heartbeat) deliver.Add(plain);
                }
                else
                {
                    if (ch > 1) return;
                    var c = peer.Ch[ch];
                    if (seq >= c.Next && seq - c.Next < 8192 && !c.Rx.ContainsKey(seq)) c.Rx[seq] = plain;
                    byte[] b;
                    while (c.Rx.TryGetValue(c.Next, out b)) { c.Rx.Remove(c.Next); deliver.Add(b); c.Next++; }
                    ack = new byte[37];
                    ack[0] = ch;
                    Buffer.BlockCopy(BitConverter.GetBytes(c.Next), 0, ack, 1, 4);
                    foreach (var s in c.Rx.Keys)
                    {
                        uint off = s - c.Next - 1;
                        if (off < 256) ack[5 + off / 8] |= (byte)(1 << (int)(off % 8));
                    }
                }
            }
            if (ack != null) SendUnreliable(peer, Proto.Ack, ack);
            if (pump) Pump(peer, false);
            Update(peer);
            var h = Message;
            if (h != null) foreach (var d in deliver) h(peer, d[0], Sub(d, 6, d.Length - 6));
        }

        void Update(Peer peer)
        {
            bool now, changed;
            lock (gate) { now = Conn(peer); changed = now != peer.Reported; peer.Reported = now; }
            if (changed) { var h = PeerState; if (h != null) h(peer, now); }
        }

        // ---------------------------------------------------------------- loops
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
                    if (p[0] == 1) HandleHello(p, any);
                    else if (p[0] == 2) HandleData(p, any);
                    else if (p[0] == 3) HandleDiscover(p, any);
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
                    foreach (var peer in Peers)
                    {
                        bool hello = false, heartbeat = false, remove = false;
                        lock (gate)
                        {
                            long now = Now;
                            if (peer.Established && now - peer.LastHeard > TimeoutMs) peer.Established = false;
                            if (!peer.Static && !Conn(peer) && now - peer.LastHeard > DynamicExpireMs && now - peer.Created > DynamicExpireMs)
                            {
                                peers.Remove(peer.Key); remove = true;
                            }
                            else
                            {
                                hello = !peer.Established && now - peer.LastHello >= HelloMs && (peer.Static || peer.PeerNonce != null);
                                heartbeat = peer.Established && now - peer.LastHeartbeat >= HeartbeatMs;
                                if (heartbeat) peer.LastHeartbeat = now;
                            }
                        }
                        if (remove) { Update(peer); continue; }
                        if (hello) SendHello(peer);
                        if (heartbeat) SendUnreliable(peer, Proto.Heartbeat, null);
                        Pump(peer, true);
                        Update(peer);
                    }
                }
                catch (Exception ex) { RaiseLog("Network timer error: " + ex.Message); }
            }
        }
    }
}
