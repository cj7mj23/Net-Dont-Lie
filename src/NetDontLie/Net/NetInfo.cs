using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetDontLie.Net
{
    public static class NetInfo
    {
        [DllImport("iphlpapi.dll")]
        private static extern int GetBestInterface(uint destAddr, out uint bestIfIndex);

        /// <summary>Interfaz que Windows usaría para salir a Internet (ruta por defecto con mejor métrica).</summary>
        public static NetworkInterface GetPrimaryInterface()
        {
            try
            {
                var dest = BitConverter.ToUInt32(IPAddress.Parse("8.8.8.8").GetAddressBytes(), 0);
                if (GetBestInterface(dest, out var idx) == 0)
                {
                    foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                    {
                        try
                        {
                            var p4 = ni.GetIPProperties().GetIPv4Properties();
                            if (p4 != null && p4.Index == idx) return ni;
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(ni =>
                ni.OperationalStatus == OperationalStatus.Up && GetGateway(ni) != null);
        }

        public static IEnumerable<NetworkInterface> GetUsableInterfaces()
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .OrderByDescending(n => n.OperationalStatus == OperationalStatus.Up)
                .ThenBy(n => n.Name);
        }

        public static IPAddress GetGateway(NetworkInterface ni)
        {
            try
            {
                return ni.GetIPProperties().GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
                    ?? ni.GetIPProperties().GatewayAddresses.Select(g => g.Address)
                        .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.Equals(IPAddress.IPv6Any));
            }
            catch { return null; }
        }

        public static List<IPAddress> GetDns(NetworkInterface ni)
        {
            try { return ni.GetIPProperties().DnsAddresses.Where(a => !a.IsIPv6SiteLocal).ToList(); }
            catch { return new List<IPAddress>(); }
        }

        public static List<UnicastIPAddressInformation> GetIPv4(NetworkInterface ni)
        {
            try
            {
                return ni.GetIPProperties().UnicastAddresses
                    .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork).ToList();
            }
            catch { return new List<UnicastIPAddressInformation>(); }
        }

        public static List<UnicastIPAddressInformation> GetIPv6(NetworkInterface ni)
        {
            try
            {
                return ni.GetIPProperties().UnicastAddresses
                    .Where(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6).ToList();
            }
            catch { return new List<UnicastIPAddressInformation>(); }
        }

        public static bool IsDhcp(NetworkInterface ni)
        {
            try { return ni.GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled ?? false; }
            catch { return false; }
        }

        /// <summary>True si los DNS IPv4 están puestos a mano (registro NameServer no vacío).</summary>
        public static bool HasStaticDns(NetworkInterface ni)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + ni.Id))
                    return !string.IsNullOrWhiteSpace(k?.GetValue("NameServer") as string);
            }
            catch { return false; }
        }

        public static string FormatMac(NetworkInterface ni)
        {
            try
            {
                var b = ni.GetPhysicalAddress().GetAddressBytes();
                return b.Length == 0 ? "" : string.Join("-", b.Select(x => x.ToString("X2")));
            }
            catch { return ""; }
        }

        public static string PrefixToMask(int prefix)
        {
            uint m = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
            return $"{m >> 24}.{(m >> 16) & 255}.{(m >> 8) & 255}.{m & 255}";
        }

        public static int MaskToPrefix(IPAddress mask)
        {
            int n = 0;
            foreach (var b in mask.GetAddressBytes())
                for (int i = 7; i >= 0; i--) if ((b & (1 << i)) != 0) n++;
            return n;
        }

        /// <summary>Acepta "255.255.255.0", "/24" o "24". Devuelve la máscara en notación decimal o null.</summary>
        public static string ParseMask(string text)
        {
            text = (text ?? "").Trim().TrimStart('/');
            if (int.TryParse(text, out var p) && p >= 0 && p <= 32) return PrefixToMask(p);
            if (IPAddress.TryParse(text, out var a) && a.AddressFamily == AddressFamily.InterNetwork)
            {
                var bits = string.Concat(a.GetAddressBytes().Select(b => Convert.ToString(b, 2).PadLeft(8, '0')));
                return bits.Contains("01") ? null : a.ToString();
            }
            return null;
        }

        public static bool IsIPv4(string text) =>
            IPAddress.TryParse((text ?? "").Trim(), out var a) && a.AddressFamily == AddressFamily.InterNetwork
            && text.Trim().Count(c => c == '.') == 3;

        public static string FormatSpeed(long bps)
        {
            if (bps <= 0) return "";
            if (bps >= 1_000_000_000) return (bps / 1e9).ToString("0.#") + " Gbps";
            if (bps >= 1_000_000) return (bps / 1e6).ToString("0.#") + " Mbps";
            return (bps / 1e3).ToString("0") + " Kbps";
        }

        public static string FormatBits(double bitsPerSec)
        {
            if (bitsPerSec >= 1e9) return (bitsPerSec / 1e9).ToString("0.00") + " Gbps";
            if (bitsPerSec >= 1e6) return (bitsPerSec / 1e6).ToString("0.00") + " Mbps";
            if (bitsPerSec >= 1e3) return (bitsPerSec / 1e3).ToString("0.0") + " Kbps";
            return bitsPerSec.ToString("0") + " bps";
        }

        public static string FormatBytes(double bytes)
        {
            string[] u = { "B", "KB", "MB", "GB", "TB" };
            int i = 0;
            while (bytes >= 1024 && i < u.Length - 1) { bytes /= 1024; i++; }
            return bytes.ToString(i == 0 ? "0" : "0.0") + " " + u[i];
        }

        /// <summary>Resuelve un nombre o IP. Prefiere IPv4 salvo que se pida IPv6 o solo haya IPv6.</summary>
        public static async Task<IPAddress> ResolveAsync(string host, bool preferV6 = false)
        {
            host = (host ?? "").Trim();
            if (IPAddress.TryParse(host, out var ip)) return ip;
            var all = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
            var fam = preferV6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            return all.FirstOrDefault(a => a.AddressFamily == fam) ?? all.FirstOrDefault()
                ?? throw new Exception("No se pudo resolver " + host);
        }

        private static readonly Dictionary<string, string> RdnsCache = new Dictionary<string, string>();

        /// <summary>Resolución inversa con caché (null si no hay nombre).</summary>
        public static async Task<string> ReverseAsync(IPAddress ip)
        {
            var key = ip.ToString();
            lock (RdnsCache) if (RdnsCache.TryGetValue(key, out var c)) return c;
            string name = null;
            try
            {
                var t = Dns.GetHostEntryAsync(ip);
                if (await Task.WhenAny(t, Task.Delay(4000)).ConfigureAwait(false) == t)
                {
                    var h = t.Result.HostName;
                    if (!string.IsNullOrEmpty(h) && h != key) name = h;
                }
            }
            catch { }
            lock (RdnsCache) RdnsCache[key] = name;
            return name;
        }
    }

    /// <summary>Estadísticas de latencia acumuladas (mín/med/máx, pérdida, desviación, jitter).</summary>
    public sealed class LatencyStats
    {
        public int Sent, Received;
        public double Last = double.NaN, Min = double.NaN, Max = double.NaN;
        private double _sum, _sumSq, _jitterSum, _prev = double.NaN;
        private int _jitterN;

        public double Avg => Received > 0 ? _sum / Received : double.NaN;
        public double StdDev => Received > 1 ? Math.Sqrt(Math.Max(0, _sumSq / Received - Avg * Avg)) : double.NaN;
        public double Jitter => _jitterN > 0 ? _jitterSum / _jitterN : double.NaN;
        public double LossPct => Sent > 0 ? 100.0 * (Sent - Received) / Sent : 0;

        public void AddLoss() { Sent++; Last = double.NaN; }

        public void Add(double ms)
        {
            Sent++; Received++;
            Last = ms;
            _sum += ms; _sumSq += ms * ms;
            if (double.IsNaN(Min) || ms < Min) Min = ms;
            if (double.IsNaN(Max) || ms > Max) Max = ms;
            if (!double.IsNaN(_prev)) { _jitterSum += Math.Abs(ms - _prev); _jitterN++; }
            _prev = ms;
        }

        public LatencyStats Clone() => (LatencyStats)MemberwiseClone();

        public static string Ms(double v) => double.IsNaN(v) ? "-" : v < 10 ? v.ToString("0.0") : v.ToString("0");
    }
}
