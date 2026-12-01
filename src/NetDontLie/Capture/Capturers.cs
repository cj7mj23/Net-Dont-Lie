using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace NetDontLie.Capture
{
    /// <summary>Una interfaz de captura disponible.</summary>
    public sealed class CaptureDevice
    {
        public string Id;          // nombre Npcap (\Device\NPF_{GUID}) o IP local para raw sockets
        public string Name;        // texto amigable
        public bool IsNpcap;
        public override string ToString() => Name;
    }

    public interface ICapturer : IDisposable
    {
        int LinkType { get; }
        /// <summary>Bucle de captura (hilo propio). Llama a onPacket por cada paquete hasta que se pida parar.</summary>
        void Run(Action<Packet> onPacket, Func<bool> stop);
        string Stats { get; }
    }

    // =====================================================================
    // Npcap (wpcap.dll): captura completa a nivel Ethernet, si está instalado.
    // =====================================================================
    public static class Npcap
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetDllDirectory(string path);

        [StructLayout(LayoutKind.Sequential)]
        private struct pcap_if
        {
            public IntPtr next, name, description, addresses;
            public uint flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct pcap_pkthdr
        {
            public int tv_sec, tv_usec;  // struct timeval de Windows (long = 32 bits)
            public uint caplen, len;
        }

        private const string Dll = "wpcap.dll";
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern IntPtr pcap_lib_version();
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)] private static extern int pcap_findalldevs(out IntPtr alldevs, StringBuilder errbuf);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_freealldevs(IntPtr alldevs);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)] private static extern IntPtr pcap_open_live(string device, int snaplen, int promisc, int to_ms, StringBuilder errbuf);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_next_ex(IntPtr p, out IntPtr header, out IntPtr data);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_close(IntPtr p);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_datalink(IntPtr p);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)] private static extern int pcap_compile(IntPtr p, IntPtr fp, string str, int optimize, uint netmask);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_setfilter(IntPtr p, IntPtr fp);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern void pcap_freecode(IntPtr fp);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern IntPtr pcap_geterr(IntPtr p);
        [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)] private static extern int pcap_stats(IntPtr p, IntPtr ps);

        private static bool? _available;
        public static string Version { get; private set; }

        /// <summary>True si Npcap (o WinPcap) está instalado. Busca primero en System32\Npcap.</summary>
        public static bool Available
        {
            get
            {
                if (_available.HasValue) return _available.Value;
                try
                {
                    var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap");
                    if (Directory.Exists(dir)) SetDllDirectory(dir);
                    Version = Marshal.PtrToStringAnsi(pcap_lib_version());
                    _available = true;
                }
                catch (Exception) { _available = false; }
                return _available.Value;
            }
        }

        public static List<CaptureDevice> Devices()
        {
            var list = new List<CaptureDevice>();
            if (!Available) return list;
            var err = new StringBuilder(512);
            if (pcap_findalldevs(out var all, err) != 0) throw new Exception(err.ToString());
            var nics = NetworkInterface.GetAllNetworkInterfaces();
            try
            {
                for (var p = all; p != IntPtr.Zero;)
                {
                    var d = (pcap_if)Marshal.PtrToStructure(p, typeof(pcap_if));
                    var name = Marshal.PtrToStringAnsi(d.name) ?? "";
                    var desc = Marshal.PtrToStringAnsi(d.description) ?? "";
                    var nic = nics.FirstOrDefault(n => name.IndexOf(n.Id, StringComparison.OrdinalIgnoreCase) >= 0);
                    string friendly;
                    if (nic != null)
                    {
                        var ip = nic.GetIPProperties().UnicastAddresses.FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
                        friendly = nic.Name + (ip != null ? "  (" + ip + ")" : "") + (nic.OperationalStatus == OperationalStatus.Up ? "" : "  [desconectado]");
                    }
                    else if (name.IndexOf("loopback", StringComparison.OrdinalIgnoreCase) >= 0) friendly = "Loopback (tráfico local 127.0.0.1)";
                    else friendly = desc.Length > 0 ? desc : name;
                    list.Add(new CaptureDevice { Id = name, Name = friendly, IsNpcap = true });
                    p = d.next;
                }
            }
            finally { pcap_freealldevs(all); }
            // Conectados primero
            return list.OrderBy(d => d.Name.Contains("[desconectado]")).ThenBy(d => d.Name.StartsWith("Loopback")).ToList();
        }

        public sealed class Capturer : ICapturer
        {
            private IntPtr _p;
            private readonly IntPtr _stats = Marshal.AllocHGlobal(32);
            public int LinkType { get; }
            public string Stats { get; private set; } = "";

            public Capturer(string device, bool promisc, string bpf)
            {
                var err = new StringBuilder(512);
                _p = pcap_open_live(device, 65535, promisc ? 1 : 0, 100, err);
                if (_p == IntPtr.Zero)
                    throw new Exception("No se pudo abrir la interfaz: " + err +
                                        "\n\nSi Npcap se instaló con «Restringir a administradores», reinicia NDL como administrador.");
                LinkType = pcap_datalink(_p);
                if (!string.IsNullOrWhiteSpace(bpf))
                {
                    var prog = Marshal.AllocHGlobal(16);
                    try
                    {
                        if (pcap_compile(_p, prog, bpf.Trim(), 1, 0xFFFFFFFF) != 0)
                            throw new Exception("Filtro de captura no válido: " + Marshal.PtrToStringAnsi(pcap_geterr(_p)));
                        var ok = pcap_setfilter(_p, prog);
                        pcap_freecode(prog);
                        if (ok != 0) throw new Exception("No se pudo aplicar el filtro: " + Marshal.PtrToStringAnsi(pcap_geterr(_p)));
                    }
                    catch { pcap_close(_p); _p = IntPtr.Zero; throw; }
                    finally { Marshal.FreeHGlobal(prog); }
                }
            }

            public void Run(Action<Packet> onPacket, Func<bool> stop)
            {
                var epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                int n = 0;
                while (!stop())
                {
                    var r = pcap_next_ex(_p, out var hdrPtr, out var dataPtr);
                    if (r == 0) continue;
                    if (r < 0) break;
                    var h = (pcap_pkthdr)Marshal.PtrToStructure(hdrPtr, typeof(pcap_pkthdr));
                    var data = new byte[h.caplen];
                    Marshal.Copy(dataPtr, data, 0, (int)h.caplen);
                    onPacket(new Packet
                    {
                        Time = epoch.AddSeconds(h.tv_sec).AddTicks(h.tv_usec * 10L),
                        Data = data,
                        Link = LinkType,
                        OrigLen = (int)h.len
                    });
                    if ((++n & 255) == 0) UpdateStats();
                }
                UpdateStats();
            }

            private void UpdateStats()
            {
                try
                {
                    if (pcap_stats(_p, _stats) == 0)
                    {
                        var recv = (uint)Marshal.ReadInt32(_stats, 0);
                        var drop = (uint)Marshal.ReadInt32(_stats, 4);
                        Stats = drop > 0 ? $"descartados por el controlador: {drop} de {recv}" : "";
                    }
                }
                catch { }
            }

            public void Dispose()
            {
                if (_p != IntPtr.Zero) pcap_close(_p);
                _p = IntPtr.Zero;
                Marshal.FreeHGlobal(_stats);
            }
        }
    }

    // =====================================================================
    // Raw sockets de Windows (SIO_RCVALL): modo básico sin Npcap.
    // Requiere administrador, solo IPv4 y sin cabecera Ethernet.
    // =====================================================================
    public sealed class RawCapturer : ICapturer
    {
        private readonly Socket _s;
        public int LinkType => Capture.LinkType.Raw;
        public string Stats => "";

        public static List<CaptureDevice> Devices()
        {
            var list = new List<CaptureDevice>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var u in nic.GetIPProperties().UnicastAddresses)
                    if (u.Address.AddressFamily == AddressFamily.InterNetwork)
                        list.Add(new CaptureDevice { Id = u.Address.ToString(), Name = nic.Name + "  (" + u.Address + ")" });
            }
            return list;
        }

        public RawCapturer(string localIp)
        {
            _s = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            try
            {
                _s.Bind(new IPEndPoint(IPAddress.Parse(localIp), 0));
                _s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                _s.ReceiveBufferSize = 8 * 1024 * 1024;
                _s.ReceiveTimeout = 300;
                _s.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
            {
                _s.Dispose();
                throw new Exception("El modo básico (sin Npcap) necesita permisos de administrador. Usa «Reiniciar como administrador» o instala Npcap.");
            }
            catch { _s.Dispose(); throw; }
        }

        public void Run(Action<Packet> onPacket, Func<bool> stop)
        {
            var buf = new byte[65535];
            while (!stop())
            {
                int n;
                try { n = _s.Receive(buf); }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut) { continue; }
                catch (ObjectDisposedException) { break; }
                if (n <= 0) continue;
                var data = new byte[n];
                Buffer.BlockCopy(buf, 0, data, 0, n);
                onPacket(new Packet { Time = DateTime.UtcNow, Data = data, Link = LinkType, OrigLen = n });
            }
        }

        public void Dispose()
        {
            try { _s.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(0), new byte[4]); } catch { }
            _s.Dispose();
        }
    }

    // =====================================================================
    // Ficheros .pcap clásicos (compatibles con Wireshark/tcpdump).
    // =====================================================================
    public static class PcapFile
    {
        public static void Save(string path, IList<Packet> packets)
        {
            var link = packets.Count > 0 ? packets[0].Link : LinkType.Ethernet;
            var epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            using (var w = new BinaryWriter(File.Create(path)))
            {
                w.Write(0xa1b2c3d4u); w.Write((ushort)2); w.Write((ushort)4);
                w.Write(0); w.Write(0u); w.Write(65535u); w.Write((uint)link);
                foreach (var p in packets)
                {
                    if (p.Link != link) continue;
                    var ticks = (p.Time - epoch).Ticks;
                    w.Write((uint)(ticks / TimeSpan.TicksPerSecond));
                    w.Write((uint)(ticks % TimeSpan.TicksPerSecond / 10));
                    w.Write((uint)p.Data.Length);
                    w.Write((uint)Math.Max(p.OrigLen, p.Data.Length));
                    w.Write(p.Data);
                }
            }
        }

        public static List<Packet> Load(string path)
        {
            var list = new List<Packet>();
            var epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            using (var r = new BinaryReader(File.OpenRead(path)))
            {
                var magic = r.ReadUInt32();
                if (magic == 0x0A0D0D0A)
                    throw new Exception("El fichero es .pcapng. Esta versión lee .pcap: en Wireshark usa Archivo → Guardar como → «Wireshark/tcpdump - pcap».");
                bool swap, nano;
                switch (magic)
                {
                    case 0xa1b2c3d4: swap = false; nano = false; break;
                    case 0xd4c3b2a1: swap = true; nano = false; break;
                    case 0xa1b23c4d: swap = false; nano = true; break;
                    case 0x4d3cb2a1: swap = true; nano = true; break;
                    default: throw new Exception("No es un fichero pcap válido.");
                }
                uint U(uint v) => swap ? (v >> 24) | ((v >> 8) & 0xFF00) | ((v << 8) & 0xFF0000) | (v << 24) : v;
                r.ReadBytes(16);
                var link = (int)U(r.ReadUInt32());
                int no = 0;
                while (r.BaseStream.Position + 16 <= r.BaseStream.Length)
                {
                    var sec = U(r.ReadUInt32()); var frac = U(r.ReadUInt32());
                    var incl = U(r.ReadUInt32()); var orig = U(r.ReadUInt32());
                    if (incl > 262144) throw new Exception("Fichero dañado (paquete " + (no + 1) + ").");
                    var data = r.ReadBytes((int)incl);
                    if (data.Length < incl) break;
                    list.Add(new Packet
                    {
                        No = ++no,
                        Time = epoch.AddSeconds(sec).AddTicks(nano ? frac / 100 : frac * 10L),
                        Data = data,
                        Link = link,
                        OrigLen = (int)orig
                    });
                }
            }
            return list;
        }
    }
}
