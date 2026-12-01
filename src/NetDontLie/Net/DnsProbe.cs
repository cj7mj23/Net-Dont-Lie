using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace NetDontLie.Net
{
    /// <summary>
    /// Mide el tiempo de respuesta de un servidor DNS con una consulta real (UDP 53, registro A).
    /// Muchos DNS de operador no responden a ping, pero sí a consultas: esto mide lo que importa.
    /// </summary>
    public static class DnsProbe
    {
        private static readonly Random Rnd = new Random();

        public static async Task<double> QueryAsync(IPAddress server, string name = "www.google.com", int timeoutMs = 1000)
        {
            ushort id;
            lock (Rnd) id = (ushort)Rnd.Next(1, 65535);
            var packet = BuildQuery(id, name);
            using (var udp = new UdpClient(server.AddressFamily))
            {
                var sw = Stopwatch.StartNew();
                await udp.SendAsync(packet, packet.Length, new IPEndPoint(server, 53)).ConfigureAwait(false);
                while (true)
                {
                    var remaining = timeoutMs - (int)sw.ElapsedMilliseconds;
                    if (remaining <= 0) return double.NaN;
                    var recv = udp.ReceiveAsync();
                    if (await Task.WhenAny(recv, Task.Delay(remaining)).ConfigureAwait(false) != recv)
                    {
                        _ = recv.ContinueWith(t => { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return double.NaN;
                    }
                    var r = recv.Result.Buffer;
                    // Cabecera válida con el mismo id y bit de respuesta; cualquier código (incluido NXDOMAIN) cuenta como respuesta.
                    if (r.Length >= 12 && r[0] == (id >> 8) && r[1] == (id & 0xFF) && (r[2] & 0x80) != 0)
                        return sw.Elapsed.TotalMilliseconds;
                }
            }
        }

        private static byte[] BuildQuery(ushort id, string name)
        {
            var buf = new System.Collections.Generic.List<byte>
            {
                (byte)(id >> 8), (byte)id, 0x01, 0x00, // recursión deseada
                0, 1, 0, 0, 0, 0, 0, 0                 // 1 pregunta
            };
            foreach (var label in name.Split('.'))
            {
                buf.Add((byte)label.Length);
                foreach (var c in label) buf.Add((byte)c);
            }
            buf.AddRange(new byte[] { 0, 0, 1, 0, 1 }); // fin del nombre, tipo A, clase IN
            return buf.ToArray();
        }
    }
}
