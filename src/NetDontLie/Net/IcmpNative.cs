using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace NetDontLie.Net
{
    /// <summary>
    /// Eco ICMP con la API nativa de Windows (iphlpapi IcmpSendEcho), igual que tracert/WinMTR.
    /// Da el tiempo de ida y vuelta también en las respuestas "TTL expirado" (System.Net.Ping lo pone a 0).
    /// Un objeto por hilo; no es seguro compartirlo.
    /// </summary>
    public sealed class IcmpNative : IDisposable
    {
        public const uint IP_SUCCESS = 0;
        public const uint IP_DEST_NET_UNREACHABLE = 11002;
        public const uint IP_DEST_HOST_UNREACHABLE = 11003;
        public const uint IP_DEST_PROT_UNREACHABLE = 11004;
        public const uint IP_DEST_PORT_UNREACHABLE = 11005;
        public const uint IP_REQ_TIMED_OUT = 11010;
        public const uint IP_TTL_EXPIRED_TRANSIT = 11013;

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_OPTION_INFORMATION
        {
            public byte Ttl, Tos, Flags, OptionsSize;
            public IntPtr OptionsData;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ICMP_ECHO_REPLY
        {
            public uint Address;
            public uint Status;
            public uint RoundTripTime;
            public ushort DataSize, Reserved;
            public IntPtr Data;
            public IP_OPTION_INFORMATION Options;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern IntPtr IcmpCreateFile();

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern bool IcmpCloseHandle(IntPtr handle);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint IcmpSendEcho(IntPtr handle, uint dest, IntPtr requestData, ushort requestSize,
            ref IP_OPTION_INFORMATION options, IntPtr replyBuffer, uint replySize, uint timeout);

        private const int ReplySize = 8192;
        private readonly IntPtr _handle;
        private readonly IntPtr _reply;
        private IntPtr _data;
        private int _dataSize = -1;

        public IcmpNative()
        {
            _handle = IcmpCreateFile();
            if (_handle == IntPtr.Zero || _handle == new IntPtr(-1))
                throw new InvalidOperationException("No se pudo abrir el canal ICMP (" + Marshal.GetLastWin32Error() + ")");
            _reply = Marshal.AllocHGlobal(ReplySize);
        }

        public struct Result
        {
            public uint Status;
            public IPAddress From;
            public double Rtt;       // ms (medido por Windows)
            public bool Replied;     // hubo respuesta de algún equipo (éxito, TTL expirado o inalcanzable)
            public bool ReachedTarget;
        }

        public Result Send(IPAddress dest, byte ttl, int timeoutMs, int size = 32, bool dontFragment = false)
        {
            if (dest.AddressFamily != AddressFamily.InterNetwork)
                throw new NotSupportedException("Solo IPv4");
            if (size != _dataSize)
            {
                if (_data != IntPtr.Zero) Marshal.FreeHGlobal(_data);
                _data = Marshal.AllocHGlobal(Math.Max(size, 1));
                for (int i = 0; i < size; i++) Marshal.WriteByte(_data, i, (byte)('a' + i % 23));
                _dataSize = size;
            }
            var opt = new IP_OPTION_INFORMATION { Ttl = ttl, Flags = (byte)(dontFragment ? 2 : 0) };
            var addr = BitConverter.ToUInt32(dest.GetAddressBytes(), 0);
            for (int i = 0; i < 64; i += 8) Marshal.WriteInt64(_reply, i, 0);
            var n = IcmpSendEcho(_handle, addr, _data, (ushort)size, ref opt, _reply, ReplySize, (uint)timeoutMs);
            var r = new Result { Status = IP_REQ_TIMED_OUT };
            var err = n == 0 ? (uint)Marshal.GetLastWin32Error() : 0;
            var rep = (ICMP_ECHO_REPLY)Marshal.PtrToStructure(_reply, typeof(ICMP_ECHO_REPLY));
            if (n == 0 && rep.Address == 0)
            {
                if (err >= 11000 && err < 11100) r.Status = err;
                return r;
            }
            r.Status = rep.Status;
            r.Rtt = rep.RoundTripTime;
            r.From = new IPAddress(rep.Address);
            r.Replied = rep.Status == IP_SUCCESS || rep.Status == IP_TTL_EXPIRED_TRANSIT
                        || (rep.Status >= IP_DEST_NET_UNREACHABLE && rep.Status <= IP_DEST_PORT_UNREACHABLE);
            r.ReachedTarget = rep.Status == IP_SUCCESS || (r.Replied && r.From.Equals(dest));
            return r;
        }

        public static string StatusText(uint s)
        {
            switch (s)
            {
                case IP_SUCCESS: return "Correcto";
                case IP_DEST_NET_UNREACHABLE: return "Red inalcanzable";
                case IP_DEST_HOST_UNREACHABLE: return "Host inalcanzable";
                case IP_DEST_PROT_UNREACHABLE: return "Protocolo inalcanzable";
                case IP_DEST_PORT_UNREACHABLE: return "Puerto inalcanzable";
                case IP_REQ_TIMED_OUT: return "Tiempo agotado";
                case IP_TTL_EXPIRED_TRANSIT: return "TTL expirado";
                case 11009: return "Paquete demasiado grande";
                default: return "Error " + s;
            }
        }

        public void Dispose()
        {
            IcmpCloseHandle(_handle);
            Marshal.FreeHGlobal(_reply);
            if (_data != IntPtr.Zero) Marshal.FreeHGlobal(_data);
        }
    }
}
