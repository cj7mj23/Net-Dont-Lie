using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace NetDontLie.Net
{
    public sealed class DnsRecord
    {
        public string Section;   // Respuesta, Autoridad, Adicional
        public string Name;
        public string Type;
        public uint Ttl;
        public string Value;
    }

    public sealed class DnsResult
    {
        public IPAddress Server;
        public double Ms;
        public int RCode;
        public bool Authoritative, Truncated, RecursionAvailable;
        public bool ViaTcp;
        public bool ExpandedAny;  // ANY resuelto consultando cada tipo por separado
        public List<DnsRecord> Records = new List<DnsRecord>();
        public string RCodeText => DnsClient.RCodeName(RCode);
    }

    /// <summary>Cliente DNS mínimo (como nslookup): cualquier tipo de registro, servidor a elegir, UDP con paso a TCP si se trunca.</summary>
    public static class DnsClient
    {
        public static readonly string[] Types = { "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "ANY" };

        private static readonly Dictionary<string, int> TypeCodes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["A"] = 1, ["NS"] = 2, ["CNAME"] = 5, ["SOA"] = 6, ["PTR"] = 12, ["MX"] = 15, ["TXT"] = 16,
            ["AAAA"] = 28, ["SRV"] = 33, ["HTTPS"] = 65, ["CAA"] = 257, ["ANY"] = 255
        };

        private static readonly Random Rnd = new Random();

        /// <summary>Nombre inverso para PTR (in-addr.arpa / ip6.arpa).</summary>
        public static string ReverseName(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
                return $"{b[3]}.{b[2]}.{b[1]}.{b[0]}.in-addr.arpa";
            var sb = new StringBuilder();
            for (int i = b.Length - 1; i >= 0; i--)
                sb.Append((b[i] & 0xF).ToString("x")).Append('.').Append((b[i] >> 4).ToString("x")).Append('.');
            return sb + "ip6.arpa";
        }

        /// <summary>Tipos que se consultan por separado cuando se pide ANY.</summary>
        public static readonly string[] AnyExpansion = { "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV" };

        /// <summary>
        /// Consulta un tipo. ANY se resuelve consultando cada tipo habitual por separado y juntando las respuestas,
        /// porque la mayoría de servidores actuales responden a ANY vacío o casi vacío (RFC 8482).
        /// </summary>
        public static async Task<DnsResult> QueryAsync(IPAddress server, string name, string type, int timeoutMs = 3000, bool forceTcp = false)
        {
            if (!type.Equals("ANY", StringComparison.OrdinalIgnoreCase))
                return await QuerySingleAsync(server, name, type, timeoutMs, forceTcp).ConfigureAwait(false);
            var tasks = AnyExpansion.Concat(new[] { "ANY" }).Select(async t =>
            {
                try { return await QuerySingleAsync(server, name, t, timeoutMs, forceTcp).ConfigureAwait(false); }
                catch { return null; }
            }).ToList();
            var all = (await Task.WhenAll(tasks).ConfigureAwait(false)).Where(r => r != null).ToList();
            if (all.Count == 0) throw new TimeoutException("Sin respuesta de " + server + " (tiempo agotado)");
            var merged = new DnsResult
            {
                Server = server,
                Ms = all.Max(r => r.Ms),
                RCode = all.Any(r => r.RCode == 0) ? 0 : all[0].RCode,
                Authoritative = all.Any(r => r.Authoritative),
                RecursionAvailable = all.Any(r => r.RecursionAvailable),
                ViaTcp = all.Any(r => r.ViaTcp),
                ExpandedAny = true
            };
            var seen = new HashSet<string>();
            foreach (var rec in all.SelectMany(r => r.Records).Where(x => x.Section == "Respuesta" && x.Type != "TYPE13"))
                if (seen.Add(rec.Name + "|" + rec.Type + "|" + rec.Value)) merged.Records.Add(rec);
            // Orden legible: por tipo según la lista y luego por valor
            merged.Records = merged.Records
                .OrderBy(x => { var i = Array.IndexOf(AnyExpansion, x.Type); return i < 0 ? 99 : i; })
                .ThenBy(x => x.Value).ToList();
            if (merged.Records.Count == 0)
                foreach (var rec in all.SelectMany(r => r.Records).Where(x => x.Section == "Autoridad"))
                    if (seen.Add(rec.Name + "|" + rec.Type + "|" + rec.Value)) merged.Records.Add(rec);
            return merged;
        }

        private static async Task<DnsResult> QuerySingleAsync(IPAddress server, string name, string type, int timeoutMs, bool forceTcp)
        {
            name = name.Trim().TrimEnd('.');
            if (!TypeCodes.TryGetValue(type, out var code)) throw new ArgumentException("Tipo no soportado: " + type);
            ushort id;
            lock (Rnd) id = (ushort)Rnd.Next(1, 65535);
            var query = Build(id, name, code);
            var sw = Stopwatch.StartNew();
            byte[] resp = null;
            bool tcp = forceTcp;
            if (!tcp)
            {
                using (var udp = new UdpClient(server.AddressFamily))
                {
                    await udp.SendAsync(query, query.Length, new IPEndPoint(server, 53)).ConfigureAwait(false);
                    while (resp == null)
                    {
                        var left = timeoutMs - (int)sw.ElapsedMilliseconds;
                        if (left <= 0) throw new TimeoutException("Sin respuesta de " + server + " (tiempo agotado)");
                        var t = udp.ReceiveAsync();
                        if (await Task.WhenAny(t, Task.Delay(left)).ConfigureAwait(false) != t)
                        {
                            _ = t.ContinueWith(x => { var _ = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                            throw new TimeoutException("Sin respuesta de " + server + " (tiempo agotado)");
                        }
                        var r = t.Result.Buffer;
                        if (r.Length >= 12 && r[0] == (id >> 8) && r[1] == (id & 0xFF)) resp = r;
                    }
                }
                if ((resp[2] & 0x02) != 0) { tcp = true; resp = null; } // truncada: repetir por TCP
            }
            if (tcp)
            {
                using (var c = new TcpClient(server.AddressFamily))
                {
                    var conn = c.ConnectAsync(server, 53);
                    if (await Task.WhenAny(conn, Task.Delay(timeoutMs)).ConfigureAwait(false) != conn)
                        throw new TimeoutException("Sin respuesta TCP de " + server);
                    await conn.ConfigureAwait(false);
                    var s = c.GetStream();
                    var framed = new byte[query.Length + 2];
                    framed[0] = (byte)(query.Length >> 8); framed[1] = (byte)query.Length;
                    Buffer.BlockCopy(query, 0, framed, 2, query.Length);
                    await s.WriteAsync(framed, 0, framed.Length).ConfigureAwait(false);
                    var lenBuf = await ReadExact(s, 2, timeoutMs).ConfigureAwait(false);
                    resp = await ReadExact(s, lenBuf[0] << 8 | lenBuf[1], timeoutMs).ConfigureAwait(false);
                }
            }
            var res = Parse(resp);
            res.Server = server;
            res.Ms = sw.Elapsed.TotalMilliseconds;
            res.ViaTcp = tcp;
            return res;
        }

        private static async Task<byte[]> ReadExact(NetworkStream s, int n, int timeoutMs)
        {
            var buf = new byte[n];
            int got = 0;
            var sw = Stopwatch.StartNew();
            while (got < n)
            {
                var t = s.ReadAsync(buf, got, n - got);
                if (await Task.WhenAny(t, Task.Delay(Math.Max(1, timeoutMs - (int)sw.ElapsedMilliseconds))).ConfigureAwait(false) != t)
                    throw new TimeoutException("Respuesta TCP incompleta");
                var r = await t.ConfigureAwait(false);
                if (r == 0) throw new Exception("Conexión cerrada por el servidor");
                got += r;
            }
            return buf;
        }

        private static byte[] Build(ushort id, string name, int type)
        {
            var b = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
            if (name.Length > 0)
                foreach (var label in name.Split('.'))
                {
                    var bytes = Encoding.ASCII.GetBytes(label);
                    if (bytes.Length == 0 || bytes.Length > 63) throw new ArgumentException("Nombre no válido: " + name);
                    b.Add((byte)bytes.Length);
                    b.AddRange(bytes);
                }
            b.Add(0);
            b.Add((byte)(type >> 8)); b.Add((byte)type);
            b.Add(0); b.Add(1);
            return b.ToArray();
        }

        private static DnsResult Parse(byte[] m)
        {
            var r = new DnsResult
            {
                Authoritative = (m[2] & 0x04) != 0,
                Truncated = (m[2] & 0x02) != 0,
                RecursionAvailable = (m[3] & 0x80) != 0,
                RCode = m[3] & 0x0F
            };
            int qd = m[4] << 8 | m[5], an = m[6] << 8 | m[7], ns = m[8] << 8 | m[9], ar = m[10] << 8 | m[11];
            int p = 12;
            for (int i = 0; i < qd; i++) { ReadName(m, ref p); p += 4; }
            void Section(int count, string label)
            {
                for (int i = 0; i < count && p < m.Length; i++)
                {
                    var name = ReadName(m, ref p);
                    int type = m[p] << 8 | m[p + 1];
                    uint ttl = (uint)(m[p + 4] << 24 | m[p + 5] << 16 | m[p + 6] << 8 | m[p + 7]);
                    int len = m[p + 8] << 8 | m[p + 9];
                    p += 10;
                    if (type != 41) // OPT (EDNS) no se muestra
                        r.Records.Add(new DnsRecord { Section = label, Name = name, Type = TypeName(type), Ttl = ttl, Value = RData(m, p, len, type) });
                    p += len;
                }
            }
            Section(an, "Respuesta");
            Section(ns, "Autoridad");
            Section(ar, "Adicional");
            return r;
        }

        private static string RData(byte[] m, int p, int len, int type)
        {
            try
            {
                int q = p;
                switch (type)
                {
                    case 1: return new IPAddress(new[] { m[p], m[p + 1], m[p + 2], m[p + 3] }).ToString();
                    case 28: { var a = new byte[16]; Array.Copy(m, p, a, 0, 16); return new IPAddress(a).ToString(); }
                    case 2: case 5: case 12: return ReadName(m, ref q);
                    case 15: { var pref = m[p] << 8 | m[p + 1]; q = p + 2; return $"preferencia {pref}, {ReadName(m, ref q)}"; }
                    case 16:
                    {
                        var parts = new List<string>();
                        while (q < p + len) { int l = m[q]; parts.Add("\"" + Encoding.UTF8.GetString(m, q + 1, l) + "\""); q += 1 + l; }
                        return string.Join(" ", parts);
                    }
                    case 6:
                    {
                        var mname = ReadName(m, ref q); var rname = ReadName(m, ref q);
                        uint U(int o) => (uint)(m[o] << 24 | m[o + 1] << 16 | m[o + 2] << 8 | m[o + 3]);
                        return $"{mname} {rname} serie={U(q)} refresco={U(q + 4)} reintento={U(q + 8)} expira={U(q + 12)} mínimo={U(q + 16)}";
                    }
                    case 33:
                    {
                        int pri = m[p] << 8 | m[p + 1], w = m[p + 2] << 8 | m[p + 3], port = m[p + 4] << 8 | m[p + 5];
                        q = p + 6;
                        return $"prioridad {pri}, peso {w}, puerto {port}, {ReadName(m, ref q)}";
                    }
                    case 257:
                    {
                        int tl = m[p + 1];
                        var tag = Encoding.ASCII.GetString(m, p + 2, tl);
                        var val = Encoding.ASCII.GetString(m, p + 2 + tl, len - 2 - tl);
                        return $"{m[p]} {tag} \"{val}\"";
                    }
                    default:
                        return len + " bytes: " + BitConverter.ToString(m, p, Math.Min(len, 48)).Replace("-", " ") + (len > 48 ? "…" : "");
                }
            }
            catch { return "(datos no válidos)"; }
        }

        private static string ReadName(byte[] m, ref int p)
        {
            var parts = new List<string>();
            int q = p, jumps = 0;
            bool jumped = false;
            while (true)
            {
                int l = m[q];
                if (l == 0) { q++; break; }
                if ((l & 0xC0) == 0xC0)
                {
                    if (!jumped) p = q + 2;
                    jumped = true;
                    q = (l & 0x3F) << 8 | m[q + 1];
                    if (++jumps > 30) break;
                    continue;
                }
                parts.Add(Encoding.ASCII.GetString(m, q + 1, l));
                q += 1 + l;
            }
            if (!jumped) p = q;
            return parts.Count == 0 ? "." : string.Join(".", parts);
        }

        public static string TypeName(int t)
        {
            var k = TypeCodes.FirstOrDefault(x => x.Value == t).Key;
            return k ?? "TYPE" + t;
        }

        public static string RCodeName(int r)
        {
            switch (r)
            {
                case 0: return "Correcto (NOERROR)";
                case 1: return "Error de formato (FORMERR)";
                case 2: return "Fallo del servidor (SERVFAIL)";
                case 3: return "No existe el dominio (NXDOMAIN)";
                case 4: return "No implementado (NOTIMP)";
                case 5: return "Rechazado (REFUSED)";
                default: return "Código " + r;
            }
        }
    }
}
