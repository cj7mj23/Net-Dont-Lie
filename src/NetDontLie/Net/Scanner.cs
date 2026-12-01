using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetDontLie.Net
{
    /// <summary>Fabricante a partir de la MAC (registro OUI del IEEE, incrustado en el .exe).</summary>
    public static class OuiDb
    {
        private static Dictionary<string, string> _db;
        private static readonly object Lock = new object();

        private static Dictionary<string, string> Db
        {
            get
            {
                lock (Lock)
                {
                    if (_db != null) return _db;
                    var d = new Dictionary<string, string>(60000);
                    try
                    {
                        using (var s = typeof(OuiDb).Assembly.GetManifestResourceStream("oui.txt.gz"))
                        using (var gz = new GZipStream(s, CompressionMode.Decompress))
                        using (var r = new StreamReader(gz, Encoding.UTF8))
                        {
                            string line;
                            while ((line = r.ReadLine()) != null)
                            {
                                var a = line.IndexOf('\t');
                                var b = a < 0 ? -1 : line.IndexOf('\t', a + 1);
                                if (b > 0) d[line.Substring(0, a)] = line.Substring(b + 1);
                            }
                        }
                    }
                    catch { }
                    _db = d;
                    return d;
                }
            }
        }

        /// <summary>Precarga la base en segundo plano (tarda unos 200 ms la primera vez).</summary>
        public static void Warm() => Task.Run(() => { var _ = Db; });

        /// <summary>Fabricante de una MAC (acepta 00:11:22:33:44:55, 00-11-…, 001122334455).</summary>
        public static string Lookup(string mac)
        {
            if (string.IsNullOrEmpty(mac)) return "";
            var hex = new string(mac.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
            if (hex.Length < 6) return "";
            var first = Convert.ToInt32(hex.Substring(0, 2), 16);
            if (hex.Length >= 9 && Db.TryGetValue(hex.Substring(0, 9), out var v36)) return v36;
            if (hex.Length >= 7 && Db.TryGetValue(hex.Substring(0, 7), out var v28)) return v28;
            if (Db.TryGetValue(hex.Substring(0, 6), out var v24)) return v24;
            if ((first & 0x02) != 0) return "(MAC aleatoria / administrada localmente)";
            return "";
        }
    }

    /// <summary>Un equipo encontrado.</summary>
    public sealed class ScanHost
    {
        public IPAddress Ip;
        public uint IpNum;
        public bool PingOk;
        public double PingMs = double.NaN;
        public int Ttl;
        public string Mac = "";
        public string Vendor = "";
        public string DnsName = "";
        public string NetBiosName = "";
        public string Workgroup = "";
        public readonly List<int> OpenPorts = new List<int>();
        // Nota: el TTL solo orienta sobre el sistema (64 Linux/equipos de red, 128 Windows, 255 routers).
        public bool IsSelf;

        public string Name => DnsName.Length > 0 ? DnsName : NetBiosName;
        public string PortsText => string.Join(", ", OpenPorts.OrderBy(p => p).Select(p => Scanner.ServiceName(p) is string s ? $"{p} ({s})" : p.ToString()));

        /// <summary>Sistema probable según el TTL de la respuesta al ping.</summary>
        public string OsGuess => !PingOk || Ttl == 0 ? "" : Ttl <= 64 ? "Linux/Unix/equipo de red" : Ttl <= 128 ? "Windows" : "Equipo de red (Cisco…)";
    }

    public sealed class ScanOptions
    {
        public List<IPAddress> Targets = new List<IPAddress>();
        public List<int> Ports = new List<int>();
        public int PingTimeout = 700;
        public int PortTimeout = 600;
        public int Parallel = 64;
        public bool ResolveNames = true;
        public bool NetBios = true;
        public bool ScanUnresponsive; // escanear puertos aunque el equipo no responda a ping ni ARP (como nmap -Pn)
    }

    /// <summary>Escáner de red: ping + ARP (red local) para descubrir, DNS inverso y NetBIOS para el nombre, TCP connect para puertos.</summary>
    public static class Scanner
    {
        public static readonly int[] BasicPorts =
            { 21, 22, 23, 25, 53, 80, 81, 110, 135, 139, 143, 443, 445, 465, 515, 554, 587, 631, 993, 995, 1433, 1723, 3306, 3389, 5000, 5060, 5900, 8000, 8080, 8291, 8443, 9100 };

        private static readonly Dictionary<int, string> Services = new Dictionary<int, string>
        {
            [20] = "FTP-datos", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP", [53] = "DNS", [80] = "HTTP", [81] = "HTTP",
            [88] = "Kerberos", [110] = "POP3", [111] = "RPC", [135] = "RPC Windows", [139] = "NetBIOS", [143] = "IMAP", [161] = "SNMP",
            [389] = "LDAP", [443] = "HTTPS", [445] = "SMB", [465] = "SMTPS", [500] = "IKE", [515] = "LPD", [548] = "AFP", [554] = "RTSP",
            [587] = "SMTP", [631] = "IPP", [636] = "LDAPS", [830] = "NETCONF", [873] = "rsync", [902] = "VMware", [993] = "IMAPS", [995] = "POP3S",
            [1080] = "SOCKS", [1194] = "OpenVPN", [1433] = "SQL Server", [1521] = "Oracle", [1723] = "PPTP", [1883] = "MQTT", [2049] = "NFS",
            [2222] = "SSH alt", [3000] = "HTTP alt", [3128] = "Proxy", [3268] = "LDAP GC", [3306] = "MySQL", [3389] = "RDP", [4343] = "Aruba HTTPS",
            [4433] = "HTTPS alt", [4443] = "HTTPS alt", [5000] = "UPnP/Synology", [5001] = "Synology HTTPS", [5060] = "SIP", [5061] = "SIPS",
            [5432] = "PostgreSQL", [5555] = "ADB", [5900] = "VNC", [5985] = "WinRM", [5986] = "WinRM HTTPS", [6379] = "Redis", [7547] = "TR-069",
            [8000] = "HTTP alt", [8008] = "HTTP alt", [8080] = "HTTP proxy", [8081] = "HTTP alt", [8088] = "HTTP alt", [8291] = "Winbox",
            [8443] = "HTTPS alt", [8728] = "MikroTik API", [8729] = "MikroTik API-SSL", [8888] = "HTTP alt", [9000] = "HTTP alt",
            [9090] = "HTTP alt", [9100] = "Impresora RAW", [9200] = "Elasticsearch", [10000] = "Webmin", [27017] = "MongoDB",
            [34567] = "DVR", [37777] = "Dahua", [49152] = "UPnP"
        };

        public static string ServiceName(int port) => Services.TryGetValue(port, out var s) ? s : null;

        // ------------------------------------------------------------------ rangos

        /// <summary>
        /// Interpreta rangos: 192.168.1.0/24 · 192.168.1.1-254 · 192.168.1.10-192.168.1.50 · 10.0.0.5 · nombre.
        /// Se pueden separar con comas, punto y coma o espacios. En redes /24 o más grandes se omiten red y difusión.
        /// </summary>
        public static List<IPAddress> ParseTargets(string text, int max = 65536)
        {
            var result = new List<uint>();
            foreach (var raw in (text ?? "").Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var t = raw.Trim();
                if (t.Contains("/"))
                {
                    var parts = t.Split('/');
                    if (!TryIp(parts[0], out var baseIp) || !int.TryParse(parts[1], out var prefix) || prefix < 8 || prefix > 32)
                        throw new FormatException("Rango no válido: " + t + " (usa p. ej. 192.168.1.0/24; prefijo entre 8 y 32)");
                    uint mask = prefix == 32 ? uint.MaxValue : ~(uint.MaxValue >> prefix);
                    uint net = baseIp & mask, bcast = net | ~mask;
                    uint first = prefix <= 30 ? net + 1 : net, last = prefix <= 30 ? bcast - 1 : bcast;
                    Add(result, first, last, max, t);
                }
                else if (t.Contains("-"))
                {
                    var parts = t.Split('-');
                    if (!TryIp(parts[0], out var a)) throw new FormatException("Rango no válido: " + t);
                    uint b;
                    if (TryIp(parts[1], out var full)) b = full;
                    else if (int.TryParse(parts[1], out var lastOctet) && lastOctet >= 0 && lastOctet <= 255) b = (a & 0xFFFFFF00) | (uint)lastOctet;
                    else throw new FormatException("Rango no válido: " + t + " (usa p. ej. 192.168.1.1-254)");
                    if (b < a) throw new FormatException("Rango al revés: " + t);
                    Add(result, a, b, max, t);
                }
                else if (TryIp(t, out var single)) Add(result, single, single, max, t);
                else
                {
                    IPAddress ip;
                    try { ip = Dns.GetHostAddresses(t).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork); }
                    catch { ip = null; }
                    if (ip == null) throw new FormatException("No se reconoce «" + t + "» como IP, rango o nombre resoluble.");
                    Add(result, ToNum(ip), ToNum(ip), max, t);
                }
            }
            return result.Distinct().OrderBy(x => x).Select(FromNum).ToList();
        }

        private static void Add(List<uint> list, uint a, uint b, int max, string token)
        {
            if ((long)b - a + 1 + list.Count > max) throw new FormatException("El rango es demasiado grande (máximo " + max.ToString("N0") + " direcciones): " + token);
            for (uint x = a; ; x++) { list.Add(x); if (x == b) break; }
        }

        private static bool TryIp(string s, out uint n)
        {
            n = 0;
            if (!IPAddress.TryParse(s.Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || s.Count(c => c == '.') != 3) return false;
            n = ToNum(ip);
            return true;
        }

        public static uint ToNum(IPAddress ip) { var b = ip.GetAddressBytes(); return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]); }
        public static IPAddress FromNum(uint n) => new IPAddress(new[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n });

        /// <summary>Red del adaptador principal (p. ej. 192.168.1.0/24) para rellenar el rango.</summary>
        public static string LocalRange()
        {
            var ni = NetInfo.GetPrimaryInterface();
            var u = ni == null ? null : NetInfo.GetIPv4(ni).FirstOrDefault();
            if (u == null) return "";
            var prefix = Math.Max(16, u.PrefixLength); // como mucho una /16 para no lanzar escaneos enormes por error
            var mask = prefix == 32 ? uint.MaxValue : ~(uint.MaxValue >> prefix);
            return FromNum(ToNum(u.Address) & mask) + "/" + prefix;
        }

        /// <summary>Redes IPv4 conectadas directamente (donde funciona ARP).</summary>
        private static List<(uint net, uint mask, uint self)> LocalNets()
        {
            var l = new List<(uint, uint, uint)>();
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var u in NetInfo.GetIPv4(ni))
                {
                    if (u.PrefixLength <= 0 || u.PrefixLength > 32) continue;
                    var mask = u.PrefixLength == 32 ? uint.MaxValue : ~(uint.MaxValue >> u.PrefixLength);
                    var self = ToNum(u.Address);
                    l.Add((self & mask, mask, self));
                }
            }
            return l;
        }

        // ------------------------------------------------------------------ escaneo

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int physicalAddrLen);

        private static string Arp(IPAddress ip)
        {
            try
            {
                var mac = new byte[6];
                var len = mac.Length;
                var dest = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
                if (SendARP(dest, 0, mac, ref len) != 0 || len < 6) return null;
                if (mac.All(b => b == 0)) return null;
                return string.Join(":", mac.Take(6).Select(b => b.ToString("X2")));
            }
            catch { return null; }
        }

        /// <summary>
        /// Escanea los destinos. onHost se llama (desde hilos de fondo) por cada equipo activo con todos sus datos;
        /// onProgress con (hechos, total).
        /// </summary>
        public static async Task RunAsync(ScanOptions o, Action<ScanHost> onHost, Action<int, int> onProgress, CancellationToken ct)
        {
            var nets = LocalNets();
            var hostGate = new SemaphoreSlim(Math.Max(1, o.Parallel));
            var portGate = new SemaphoreSlim(Math.Max(16, Math.Min(400, o.Parallel * 6)));
            int done = 0, total = o.Targets.Count;
            var tasks = new List<Task>();
            foreach (var ip in o.Targets)
            {
                if (ct.IsCancellationRequested) break;
                await hostGate.WaitAsync(ct).ConfigureAwait(false);
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var h = await ProbeHost(ip, o, nets, portGate, ct).ConfigureAwait(false);
                        if (h != null && !ct.IsCancellationRequested) onHost(h);
                    }
                    catch (OperationCanceledException) { }
                    catch { }
                    finally
                    {
                        hostGate.Release();
                        onProgress(Interlocked.Increment(ref done), total);
                    }
                }));
            }
            try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
        }

        private static async Task<ScanHost> ProbeHost(IPAddress ip, ScanOptions o, List<(uint net, uint mask, uint self)> nets, SemaphoreSlim portGate, CancellationToken ct)
        {
            var n = ToNum(ip);
            var h = new ScanHost { Ip = ip, IpNum = n };
            var local = nets.Any(x => (n & x.mask) == x.net);
            h.IsSelf = nets.Any(x => x.self == n);

            // Descubrimiento: ping (2 intentos) y, en la red local, ARP en paralelo
            var arpTask = local ? Task.Run(() => Arp(ip)) : Task.FromResult<string>(null);
            for (int attempt = 0; attempt < 2 && !h.PingOk && !ct.IsCancellationRequested; attempt++)
            {
                try
                {
                    using (var p = new Ping())
                    {
                        var r = await p.SendPingAsync(ip, o.PingTimeout).ConfigureAwait(false);
                        if (r.Status == IPStatus.Success) { h.PingOk = true; h.PingMs = r.RoundtripTime; h.Ttl = r.Options?.Ttl ?? 0; }
                    }
                }
                catch { }
            }
            var mac = await arpTask.ConfigureAwait(false);
            if (mac != null) { h.Mac = mac; h.Vendor = OuiDb.Lookup(mac); }
            ct.ThrowIfCancellationRequested();

            // Puertos (si responde o si se pidió escanear igualmente)
            var alive = h.PingOk || mac != null || h.IsSelf;
            if (!alive && !o.ScanUnresponsive) return null;

            var nameTasks = new List<Task>();
            if (o.ResolveNames) nameTasks.Add(Task.Run(async () => { h.DnsName = await NetInfo.ReverseAsync(ip).ConfigureAwait(false) ?? ""; }));
            if (o.NetBios) nameTasks.Add(Task.Run(async () =>
            {
                var nb = await NetBiosQuery(ip, 800).ConfigureAwait(false);
                if (nb != null)
                {
                    h.NetBiosName = nb.Value.name;
                    h.Workgroup = nb.Value.group;
                    if (h.Mac.Length == 0 && nb.Value.mac != null) { h.Mac = nb.Value.mac; h.Vendor = OuiDb.Lookup(nb.Value.mac); }
                }
            }));
            var portTasks = o.Ports.Select(async port =>
            {
                await portGate.WaitAsync(ct).ConfigureAwait(false);
                try { if (await TcpOpen(ip, port, o.PortTimeout).ConfigureAwait(false)) lock (h.OpenPorts) h.OpenPorts.Add(port); }
                finally { portGate.Release(); }
            }).ToList();
            await Task.WhenAll(nameTasks.Concat(portTasks)).ConfigureAwait(false);
            if (!alive && h.OpenPorts.Count == 0 && h.NetBiosName.Length == 0) return null;
            return h;
        }

        public static async Task<bool> TcpOpen(IPAddress ip, int port, int timeoutMs)
        {
            using (var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                try
                {
                    var connect = Task.Factory.FromAsync(s.BeginConnect, s.EndConnect, new IPEndPoint(ip, port), null);
                    if (await Task.WhenAny(connect, Task.Delay(timeoutMs)).ConfigureAwait(false) != connect)
                    {
                        _ = connect.ContinueWith(t => { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return false;
                    }
                    await connect.ConfigureAwait(false);
                    return true;
                }
                catch { return false; }
            }
        }

        /// <summary>Consulta de estado NetBIOS (UDP 137): nombre del equipo, grupo de trabajo/dominio y MAC.</summary>
        public static async Task<(string name, string group, string mac)?> NetBiosQuery(IPAddress ip, int timeoutMs)
        {
            var q = new List<byte> { 0x4E, 0x44, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20 };
            var name = new byte[16];
            name[0] = (byte)'*';
            foreach (var b in name) { q.Add((byte)('A' + (b >> 4))); q.Add((byte)('A' + (b & 0x0F))); }
            q.AddRange(new byte[] { 0x00, 0x00, 0x21, 0x00, 0x01 });
            try
            {
                using (var udp = new UdpClient())
                {
                    var pkt = q.ToArray();
                    await udp.SendAsync(pkt, pkt.Length, new IPEndPoint(ip, 137)).ConfigureAwait(false);
                    var recv = udp.ReceiveAsync();
                    if (await Task.WhenAny(recv, Task.Delay(timeoutMs)).ConfigureAwait(false) != recv)
                    {
                        _ = recv.ContinueWith(t => { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return null;
                    }
                    return ParseNbstat(recv.Result.Buffer);
                }
            }
            catch { return null; }
        }

        public static (string name, string group, string mac)? ParseNbstat(byte[] r)
        {
            try
            {
                if (r.Length < 57) return null;
                int p = 12;
                if (r[p] == 0x20) p += 34; else if ((r[p] & 0xC0) == 0xC0) p += 2; else return null;
                p += 2 + 2 + 4 + 2; // tipo, clase, TTL, longitud
                int count = r[p++];
                string host = null, group = null;
                for (int i = 0; i < count && p + 18 <= r.Length; i++, p += 18)
                {
                    var nm = Encoding.ASCII.GetString(r, p, 15).TrimEnd(' ', '\0');
                    var suffix = r[p + 15];
                    var isGroup = (r[p + 16] & 0x80) != 0;
                    if (suffix == 0x00 && !isGroup && host == null) host = nm;
                    else if (suffix == 0x00 && isGroup && group == null) group = nm;
                }
                string mac = null;
                if (p + 6 <= r.Length)
                {
                    var m = r.Skip(p).Take(6).ToArray();
                    if (!m.All(b => b == 0)) mac = string.Join(":", m.Select(b => b.ToString("X2")));
                }
                if (host == null) return null;
                return (host, group ?? "", mac);
            }
            catch { return null; }
        }

        /// <summary>Interpreta una lista de puertos: 22, 80, 443, 8000-8100.</summary>
        public static List<int> ParsePorts(string text)
        {
            var set = new SortedSet<int>();
            foreach (var raw in (text ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var t = raw.Trim();
                var dash = t.IndexOf('-');
                if (dash > 0)
                {
                    if (!int.TryParse(t.Substring(0, dash), out var a) || !int.TryParse(t.Substring(dash + 1), out var b) || a < 1 || b > 65535 || b < a)
                        throw new FormatException("Rango de puertos no válido: " + t);
                    for (int x = a; x <= b; x++) set.Add(x);
                }
                else if (int.TryParse(t, out var p) && p >= 1 && p <= 65535) set.Add(p);
                else throw new FormatException("Puerto no válido: " + t);
            }
            return set.ToList();
        }
    }
}
