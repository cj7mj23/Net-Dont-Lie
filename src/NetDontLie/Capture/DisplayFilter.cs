using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace NetDontLie.Capture
{
    /// <summary>
    /// Filtro de visualización con sintaxis tipo Wireshark (subconjunto):
    ///   tcp, udp, dns, arp, icmp, tls, http, dhcp…           (protocolo presente)
    ///   ip.addr == 192.168.1.10   ip.src != 10.0.0.0/8      (admite CIDR)
    ///   tcp.port == 443   udp.dstport &gt;= 1024   frame.len &gt; 1000
    ///   dns.qry.name contains google   tls.sni contains microsoft
    ///   host 1.2.3.4   port 53                              (atajos estilo tcpdump)
    ///   and / or / not / &amp;&amp; / || / ! y paréntesis
    /// Una palabra suelta que no sea protocolo ni campo busca ese texto en origen, destino, protocolo e info.
    /// </summary>
    public sealed class DisplayFilter
    {
        private readonly Func<Decoded, Packet, bool> _eval;
        public string Text { get; }

        private DisplayFilter(string text, Func<Decoded, Packet, bool> eval) { Text = text; _eval = eval; }

        public bool Match(Decoded d, Packet p) => _eval(d, p);

        /// <summary>Compila el filtro. Lanza FormatException con un mensaje claro si no es válido.</summary>
        public static DisplayFilter Parse(string text)
        {
            var p = new Parser(Tokenize(text ?? ""));
            var f = p.Or();
            if (!p.End) throw new FormatException("Sobra «" + p.Peek + "» en el filtro");
            return new DisplayFilter(text, f);
        }

        private static List<string> Tokenize(string s)
        {
            var t = new List<string>();
            int i = 0;
            while (i < s.Length)
            {
                var c = s[i];
                if (char.IsWhiteSpace(c)) { i++; continue; }
                if (c == '(' || c == ')') { t.Add(c.ToString()); i++; continue; }
                if (c == '"')
                {
                    var j = s.IndexOf('"', i + 1);
                    if (j < 0) throw new FormatException("Falta cerrar comillas");
                    t.Add("\"" + s.Substring(i + 1, j - i - 1));
                    i = j + 1;
                    continue;
                }
                var two = i + 1 < s.Length ? s.Substring(i, 2) : "";
                if (two == "==" || two == "!=" || two == ">=" || two == "<=" || two == "&&" || two == "||") { t.Add(two); i += 2; continue; }
                if (c == '>' || c == '<' || c == '!' || c == '~') { t.Add(c.ToString()); i++; continue; }
                var start = i;
                while (i < s.Length && !char.IsWhiteSpace(s[i]) && "()\"=!<>&|~".IndexOf(s[i]) < 0) i++;
                if (i == start) throw new FormatException("Carácter no válido: " + c);
                t.Add(s.Substring(start, i - start));
            }
            return t;
        }

        private static readonly HashSet<string> KnownProtos = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "frame","eth","vlan","arp","ip","ipv6","icmp","icmpv6","igmp","tcp","udp","dns","mdns","llmnr","nbns","dhcp","bootp",
            "ntp","http","tls","ssl","quic","ssdp","sip","ssh","smb","rdp","ftp","smtp","pop","imap","telnet","snmp","syslog",
            "tftp","stun","isakmp","wireguard","lldp","pppoe","eapol","llc","gre","esp","ospf","vrrp","tds","mysql","redis","malformed",
            "ip.fragment","ipv6.fragment"
        };

        private sealed class Parser
        {
            private readonly List<string> _t;
            private int _i;
            public Parser(List<string> t) { _t = t; }
            public bool End => _i >= _t.Count;
            public string Peek => End ? null : _t[_i];
            private string Next() => End ? throw new FormatException("El filtro está incompleto") : _t[_i++];
            private bool Accept(params string[] words)
            {
                if (!End && words.Any(w => string.Equals(w, _t[_i], StringComparison.OrdinalIgnoreCase))) { _i++; return true; }
                return false;
            }

            public Func<Decoded, Packet, bool> Or()
            {
                var l = And();
                while (Accept("or", "||")) { var a = l; var b = And(); l = (d, p) => a(d, p) || b(d, p); }
                return l;
            }

            private Func<Decoded, Packet, bool> And()
            {
                var l = Not();
                while (Accept("and", "&&")) { var a = l; var b = Not(); l = (d, p) => a(d, p) && b(d, p); }
                return l;
            }

            private Func<Decoded, Packet, bool> Not()
            {
                if (Accept("not", "!")) { var a = Not(); return (d, p) => !a(d, p); }
                return Primary();
            }

            private Func<Decoded, Packet, bool> Primary()
            {
                if (Accept("("))
                {
                    var e = Or();
                    if (!Accept(")")) throw new FormatException("Falta cerrar un paréntesis");
                    return e;
                }
                var id = Next();
                if (id.StartsWith("\"")) { var txt = id.Substring(1); return (d, p) => TextMatch(p, txt); }
                var lid = id.ToLowerInvariant();
                if (lid == "ssl") lid = "tls";
                if (lid == "host") { var v = Next().TrimStart('"'); return (d, p) => Cmp(d, "ip.addr", "==", v) || Cmp(d, "eth.addr", "==", v); }
                if (lid == "port") { var v = Next().TrimStart('"'); return (d, p) => Cmp(d, "tcp.port", "==", v) || Cmp(d, "udp.port", "==", v); }
                if (lid == "src" || lid == "dst")
                {
                    Accept("host");
                    var v = Next().TrimStart('"');
                    var f = "ip." + lid;
                    return (d, p) => Cmp(d, f, "==", v);
                }

                string op = null;
                if (Accept("==", "eq")) op = "==";
                else if (Accept("!=", "ne")) op = "!=";
                else if (Accept(">=", "ge")) op = ">=";
                else if (Accept("<=", "le")) op = "<=";
                else if (Accept(">", "gt")) op = ">";
                else if (Accept("<", "lt")) op = "<";
                else if (Accept("contains", "~", "matches")) op = "contains";

                if (op == null)
                {
                    if (KnownProtos.Contains(lid)) return (d, p) => d.Protos.Contains(lid);
                    if (lid.Contains(".")) return (d, p) => d.Fields.ContainsKey(lid) || d.Protos.Contains(lid);
                    return (d, p) => TextMatch(p, id);
                }
                var value = Next();
                if (value.StartsWith("\"")) value = value.Substring(1);
                var field = lid == "tls.sni" ? "tls.sni" : lid;
                return (d, p) => Cmp(d, field, op, value);
            }
        }

        private static bool TextMatch(Packet p, string txt) =>
            p.Info.IndexOf(txt, StringComparison.OrdinalIgnoreCase) >= 0 ||
            p.Src.IndexOf(txt, StringComparison.OrdinalIgnoreCase) >= 0 ||
            p.Dst.IndexOf(txt, StringComparison.OrdinalIgnoreCase) >= 0 ||
            p.Proto.Equals(txt, StringComparison.OrdinalIgnoreCase);

        private static bool Cmp(Decoded d, string field, string op, string value)
        {
            if (!d.Fields.TryGetValue(field, out var vals) || vals.Count == 0) return false;
            // "!=" en Wireshark: verdadero si ningún valor es igual
            if (op == "!=") return vals.All(v => !Equal(v, value));
            return vals.Any(v => Test(v, op, value));
        }

        private static bool Test(string v, string op, string value)
        {
            switch (op)
            {
                case "==": return Equal(v, value);
                case "contains": return v.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0;
                default:
                    if (!double.TryParse(v, NumberStyles.Any, CultureInfo.InvariantCulture, out var a) ||
                        !double.TryParse(value, NumberStyles.Any, CultureInfo.InvariantCulture, out var b)) return false;
                    switch (op)
                    {
                        case ">": return a > b;
                        case "<": return a < b;
                        case ">=": return a >= b;
                        case "<=": return a <= b;
                    }
                    return false;
            }
        }

        private static bool Equal(string v, string value)
        {
            if (string.Equals(v, value, StringComparison.OrdinalIgnoreCase)) return true;
            var slash = value.IndexOf('/');
            if (slash > 0 && IPAddress.TryParse(v, out var ip) && IPAddress.TryParse(value.Substring(0, slash), out var net)
                && int.TryParse(value.Substring(slash + 1), out var bits) && ip.AddressFamily == net.AddressFamily)
            {
                var a = ip.GetAddressBytes(); var b = net.GetAddressBytes();
                for (int i = 0; i < a.Length && bits > 0; i++, bits -= 8)
                {
                    var mask = bits >= 8 ? 0xFF : (0xFF << (8 - bits)) & 0xFF;
                    if ((a[i] & mask) != (b[i] & mask)) return false;
                }
                return true;
            }
            // MAC con guiones o dos puntos
            if (v.Length == 17 && value.Length == 17 && v.Replace(':', '-').Equals(value.Replace(':', '-'), StringComparison.OrdinalIgnoreCase)) return true;
            // Números con formato distinto (0x1a == 26)
            if (TryNum(v, out var x) && TryNum(value, out var y)) return x == y;
            return false;
        }

        private static bool TryNum(string s, out long n)
        {
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return long.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out n);
            return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out n);
        }
    }
}
