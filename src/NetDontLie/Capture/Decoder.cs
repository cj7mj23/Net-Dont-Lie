using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Text;

namespace NetDontLie.Capture
{
    /// <summary>
    /// Decodificador de protocolos: Ethernet/VLAN, ARP, IPv4/IPv6, ICMP/ICMPv6, TCP, UDP, DNS/mDNS/LLMNR,
    /// DHCP, NTP, HTTP, TLS (con SNI), SSDP, QUIC y protocolos de texto. Genera el resumen de la lista,
    /// los campos del filtro y, si se pide, el árbol de detalle con rangos de bytes.
    /// </summary>
    public static class Decoder
    {
        // Colores al estilo de Wireshark
        private static readonly Color CTcp = Color.FromArgb(231, 230, 255);
        private static readonly Color CUdp = Color.FromArgb(218, 238, 255);
        private static readonly Color CArp = Color.FromArgb(250, 240, 215);
        private static readonly Color CIcmp = Color.FromArgb(252, 224, 255);
        private static readonly Color CSynFin = Color.FromArgb(205, 205, 205);
        private static readonly Color CRst = Color.FromArgb(255, 180, 180);
        private static readonly Color CHttp = Color.FromArgb(228, 255, 199);
        private static readonly Color CDns = Color.FromArgb(200, 228, 255);
        private static readonly Color CBad = Color.FromArgb(255, 160, 160);
        private static readonly Color CBcast = Color.FromArgb(255, 255, 220);

        public static Decoded Decode(Packet p, bool tree)
        {
            var c = new Ctx(p.Data, tree);
            var r = c.R;
            if (tree)
            {
                r.Root = new Node("root", 0, p.Data.Length);
                r.Root.Add($"Trama {p.No}: {p.OrigLen} bytes en el cable, {p.Data.Length} bytes capturados", 0, p.Data.Length)
                    .Add("Hora de llegada: " + p.Time.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss.ffffff"), 0, 0);
            }
            r.Set("frame.len", p.OrigLen);
            r.Protos.Add("frame");
            r.Proto = "Datos";
            try
            {
                switch (p.Link)
                {
                    case LinkType.Ethernet: c.Ethernet(0); break;
                    case LinkType.Raw:
                    case LinkType.IPv4:
                    case LinkType.IPv6:
                        c.IpAuto(0); break;
                    case LinkType.Null:
                        if (p.Data.Length >= 4)
                        {
                            var fam = BitConverter.ToUInt32(p.Data, 0);
                            c.Add("Loopback (familia " + fam + ")", 0, 4);
                            c.IpAuto(4);
                        }
                        break;
                    default:
                        r.Info = "Tipo de enlace " + p.Link + " no soportado";
                        break;
                }
            }
            catch (Exception)
            {
                r.Info = (r.Info.Length > 0 ? r.Info + " " : "") + "[Paquete malformado o cortado]";
                r.Back = CBad;
                r.Protos.Add("malformed");
            }
            return r;
        }

        private sealed class Ctx
        {
            public readonly byte[] B;
            public readonly bool Tree;
            public readonly Decoded R = new Decoded();
            private Node _layer;

            public Ctx(byte[] b, bool tree) { B = b; Tree = tree; }

            // ---------- utilidades ----------
            byte U8(int o) => B[o];
            ushort U16(int o) => (ushort)(B[o] << 8 | B[o + 1]);
            uint U32(int o) => (uint)(B[o] << 24 | B[o + 1] << 16 | B[o + 2] << 8 | B[o + 3]);
            string Mac(int o) => string.Join(":", Enumerable.Range(0, 6).Select(i => B[o + i].ToString("x2")));
            string Ip4(int o) => $"{B[o]}.{B[o + 1]}.{B[o + 2]}.{B[o + 3]}";
            string Ip6(int o) { var a = new byte[16]; Array.Copy(B, o, a, 0, 16); return new IPAddress(a).ToString(); }
            void Need(int o, int n) { if (o + n > B.Length) throw new IndexOutOfRangeException(); }

            public Node Layer(string text, int start, int length)
            {
                if (!Tree) return null;
                _layer = R.Root.Add(text, start, Math.Max(0, Math.Min(length, B.Length - start)));
                return _layer;
            }

            public Node Add(string text, int start, int length, Node parent = null)
            {
                if (!Tree) return null;
                var p = parent ?? _layer ?? R.Root;
                return p.Add(text, start, Math.Max(0, Math.Min(length, B.Length - start)));
            }

            void Proto(string name, Color back)
            {
                R.Proto = name;
                R.Back = back;
                R.Protos.Add(name.ToLowerInvariant());
            }

            // ---------- capa 2 ----------
            public void Ethernet(int o)
            {
                Need(o, 14);
                var dst = Mac(o); var src = Mac(o + 6);
                var type = U16(o + 12);
                Layer($"Ethernet II, Origen: {src}, Destino: {dst}", o, 14);
                Add("Destino: " + dst + (dst == "ff:ff:ff:ff:ff:ff" ? " (difusión)" : ""), o, 6);
                Add("Origen: " + src, o + 6, 6);
                R.Protos.Add("eth");
                R.Set("eth.src", src); R.Set("eth.dst", dst); R.Set("eth.addr", src); R.Set("eth.addr", dst);
                R.Src = src; R.Dst = dst;
                if (dst == "ff:ff:ff:ff:ff:ff") R.Dst = "Difusión";
                o += 12;
                while (type == 0x8100 || type == 0x88A8)
                {
                    Need(o, 4);
                    var tci = U16(o + 2);
                    Add($"802.1Q VLAN: ID {tci & 0xFFF}, prioridad {tci >> 13}", o, 4);
                    R.Protos.Add("vlan");
                    R.Set("vlan.id", tci & 0xFFF);
                    type = U16(o + 4);
                    o += 4;
                }
                Add($"Tipo: {EtherTypeName(type)} (0x{type:x4})", o, 2);
                o += 2;
                if (type <= 1500) { Proto("LLC", CBcast); R.Info = "IEEE 802.3 LLC, longitud " + type; return; }
                switch (type)
                {
                    case 0x0800: Ipv4(o); break;
                    case 0x86DD: Ipv6(o); break;
                    case 0x0806: Arp(o); break;
                    case 0x88CC: Proto("LLDP", CBcast); R.Info = "Descubrimiento de vecinos LLDP"; break;
                    case 0x8863: case 0x8864: Proto("PPPoE", CBcast); R.Info = type == 0x8863 ? "PPPoE descubrimiento" : "PPPoE sesión"; break;
                    case 0x888E: Proto("EAPOL", CBcast); R.Info = "Autenticación 802.1X (EAPOL)"; break;
                    default: Proto("0x" + type.ToString("x4"), CBcast); R.Info = "EtherType 0x" + type.ToString("x4"); break;
                }
            }

            static string EtherTypeName(ushort t)
            {
                switch (t)
                {
                    case 0x0800: return "IPv4";
                    case 0x86DD: return "IPv6";
                    case 0x0806: return "ARP";
                    case 0x88CC: return "LLDP";
                    case 0x8100: return "802.1Q";
                    case 0x888E: return "802.1X";
                    default: return t <= 1500 ? "Longitud" : "Desconocido";
                }
            }

            void Arp(int o)
            {
                Need(o, 28);
                var op = U16(o + 6);
                string sha = Mac(o + 8), spa = Ip4(o + 14), tha = Mac(o + 18), tpa = Ip4(o + 24);
                Layer("Protocolo de resolución de direcciones (" + (op == 1 ? "solicitud" : op == 2 ? "respuesta" : "op " + op) + ")", o, 28);
                Add("Operación: " + (op == 1 ? "solicitud (1)" : op == 2 ? "respuesta (2)" : op.ToString()), o + 6, 2);
                Add("MAC del emisor: " + sha, o + 8, 6);
                Add("IP del emisor: " + spa, o + 14, 4);
                Add("MAC de destino: " + tha, o + 18, 6);
                Add("IP de destino: " + tpa, o + 24, 4);
                Proto("ARP", CArp);
                R.Set("arp.src.proto_ipv4", spa); R.Set("arp.dst.proto_ipv4", tpa);
                R.Set("ip.addr", spa); R.Set("ip.addr", tpa);
                R.Set("arp.opcode", op);
                if (op == 1)
                    R.Info = spa == tpa ? $"ARP gratuito para {spa}" : spa == "0.0.0.0" ? $"Sondeo ARP: ¿quién tiene {tpa}?" : $"¿Quién tiene {tpa}? Avisa a {spa}";
                else if (op == 2)
                    R.Info = $"{spa} está en {sha}";
                else R.Info = "ARP op " + op;
            }

            // ---------- capa 3 ----------
            public void IpAuto(int o)
            {
                Need(o, 1);
                var v = B[o] >> 4;
                if (v == 4) Ipv4(o);
                else if (v == 6) Ipv6(o);
                else R.Info = "Versión IP desconocida " + v;
            }

            void Ipv4(int o)
            {
                Need(o, 20);
                var ihl = (B[o] & 0x0F) * 4;
                var total = U16(o + 2);
                var id = U16(o + 4);
                var ff = U16(o + 6);
                var ttl = B[o + 8];
                var proto = B[o + 9];
                var src = Ip4(o + 12); var dst = Ip4(o + 16);
                if (total < ihl || total == 0) total = (ushort)(B.Length - o); // TSO/descarga: longitud 0
                var end = Math.Min(B.Length, o + total);
                Layer($"Protocolo de Internet versión 4, Origen: {src}, Destino: {dst}", o, ihl);
                Add($"Longitud de cabecera: {ihl} bytes", o, 1);
                Add($"DSCP: {B[o + 1] >> 2}  ECN: {B[o + 1] & 3}", o + 1, 1);
                Add($"Longitud total: {total}", o + 2, 2);
                Add($"Identificación: 0x{id:x4} ({id})", o + 4, 2);
                bool df = (ff & 0x4000) != 0, mf = (ff & 0x2000) != 0;
                var frag = (ff & 0x1FFF) * 8;
                Add($"Indicadores: {(df ? "No fragmentar " : "")}{(mf ? "Más fragmentos " : "")}{(!df && !mf ? "ninguno" : "")}  Desplazamiento: {frag}", o + 6, 2);
                Add($"TTL: {ttl}", o + 8, 1);
                Add($"Protocolo: {IpProtoName(proto)} ({proto})", o + 9, 1);
                Add($"Suma de verificación: 0x{U16(o + 10):x4}", o + 10, 2);
                Add($"Origen: {src}", o + 12, 4);
                Add($"Destino: {dst}", o + 16, 4);
                R.Protos.Add("ip");
                R.Set("ip.src", src); R.Set("ip.dst", dst); R.Set("ip.addr", src); R.Set("ip.addr", dst);
                R.Set("ip.ttl", ttl); R.Set("ip.proto", proto); R.Set("ip.id", id);
                R.Src = src; R.Dst = dst;
                Proto("IPv4", CUdp);
                R.Info = $"{IpProtoName(proto)}";
                if (frag > 0 || mf) R.Protos.Add("ip.fragment");
                if (frag > 0) { R.Info = $"Fragmento IP (desplazamiento {frag}, id 0x{id:x4})"; return; }
                Transport(proto, o + ihl, end);
            }

            void Ipv6(int o)
            {
                Need(o, 40);
                var plen = U16(o + 4);
                var next = B[o + 6];
                var hop = B[o + 7];
                var src = Ip6(o + 8); var dst = Ip6(o + 24);
                var end = plen == 0 ? B.Length : Math.Min(B.Length, o + 40 + plen);
                Layer($"Protocolo de Internet versión 6, Origen: {src}, Destino: {dst}", o, 40);
                Add($"Clase de tráfico: 0x{((U16(o) >> 4) & 0xFF):x2}  Etiqueta de flujo: 0x{(U32(o) & 0xFFFFF):x5}", o, 4);
                Add($"Longitud de carga: {plen}", o + 4, 2);
                Add($"Siguiente cabecera: {IpProtoName(next)} ({next})", o + 6, 1);
                Add($"Límite de saltos: {hop}", o + 7, 1);
                Add($"Origen: {src}", o + 8, 16);
                Add($"Destino: {dst}", o + 24, 16);
                R.Protos.Add("ipv6");
                R.Set("ipv6.src", src); R.Set("ipv6.dst", dst); R.Set("ipv6.addr", src); R.Set("ipv6.addr", dst);
                R.Set("ip.src", src); R.Set("ip.dst", dst); R.Set("ip.addr", src); R.Set("ip.addr", dst);
                R.Set("ipv6.hlim", hop);
                R.Src = src; R.Dst = dst;
                Proto("IPv6", CUdp);
                o += 40;
                // Cabeceras de extensión
                for (int guard = 0; guard < 8; guard++)
                {
                    if (next == 0 || next == 43 || next == 60)
                    {
                        Need(o, 2);
                        var len = (B[o + 1] + 1) * 8;
                        Add($"Cabecera de extensión {IpProtoName(next)} ({len} bytes)", o, len, R.Root?.Children.LastOrDefault());
                        next = B[o]; o += len;
                    }
                    else if (next == 44)
                    {
                        Need(o, 8);
                        var off = U16(o + 2) >> 3;
                        Add("Cabecera de fragmento", o, 8, R.Root?.Children.LastOrDefault());
                        R.Protos.Add("ipv6.fragment");
                        if (off != 0) { R.Info = "Fragmento IPv6"; return; }
                        next = B[o]; o += 8;
                    }
                    else break;
                }
                R.Info = IpProtoName(next);
                Transport(next, o, end);
            }

            static string IpProtoName(int p)
            {
                switch (p)
                {
                    case 0: return "Hop-by-Hop";
                    case 1: return "ICMP";
                    case 2: return "IGMP";
                    case 6: return "TCP";
                    case 17: return "UDP";
                    case 41: return "IPv6 encapsulado";
                    case 43: return "Encaminamiento";
                    case 44: return "Fragmento";
                    case 47: return "GRE";
                    case 50: return "ESP";
                    case 51: return "AH";
                    case 58: return "ICMPv6";
                    case 60: return "Opciones de destino";
                    case 89: return "OSPF";
                    case 103: return "PIM";
                    case 112: return "VRRP";
                    case 132: return "SCTP";
                    default: return "Protocolo " + p;
                }
            }

            void Transport(int proto, int o, int end)
            {
                switch (proto)
                {
                    case 1: Icmp(o, end); break;
                    case 58: Icmp6(o, end); break;
                    case 6: Tcp(o, end); break;
                    case 17: Udp(o, end); break;
                    case 2: Proto("IGMP", CIcmp); R.Info = Igmp(o); break;
                    case 47: Proto("GRE", CUdp); R.Info = "Túnel GRE"; break;
                    case 50: Proto("ESP", CUdp); R.Info = "IPsec ESP"; break;
                    case 89: Proto("OSPF", CUdp); R.Info = "OSPF"; break;
                    case 112: Proto("VRRP", CUdp); R.Info = "VRRP"; break;
                    case 41: IpAuto(o); break;
                }
            }

            string Igmp(int o)
            {
                Need(o, 8);
                var t = B[o];
                Layer("Protocolo de gestión de grupos de Internet", o, 8);
                var group = Ip4(o + 4);
                switch (t)
                {
                    case 0x11: return "Consulta de pertenencia" + (group != "0.0.0.0" ? " " + group : " general");
                    case 0x16: return "Informe de pertenencia v2 " + group;
                    case 0x17: return "Abandono de grupo " + group;
                    case 0x22: return "Informe de pertenencia v3";
                    default: return "IGMP tipo 0x" + t.ToString("x2");
                }
            }

            void Icmp(int o, int end)
            {
                Need(o, 4);
                var type = B[o]; var code = B[o + 1];
                Layer("Protocolo de mensajes de control de Internet", o, end - o);
                Proto("ICMP", CIcmp);
                R.Set("icmp.type", type); R.Set("icmp.code", code);
                string text;
                switch (type)
                {
                    case 0: case 8:
                        Need(o, 8);
                        var id = U16(o + 4); var seq = U16(o + 6);
                        text = (type == 8 ? "Solicitud de eco (ping)" : "Respuesta de eco (ping)") + $" id=0x{id:x4}, seq={seq}";
                        if (R.Fields.TryGetValue("ip.ttl", out var ttl)) text += ", ttl=" + ttl[0];
                        Add($"Identificador: 0x{id:x4}", o + 4, 2);
                        Add($"Secuencia: {seq}", o + 6, 2);
                        Add($"Datos: {end - o - 8} bytes", o + 8, end - o - 8);
                        break;
                    case 3: text = "Destino inalcanzable (" + UnreachName(code) + ")"; break;
                    case 5: text = "Redirección"; break;
                    case 11: text = code == 0 ? "Tiempo excedido (TTL expirado en tránsito)" : "Tiempo excedido (reensamblado)"; break;
                    case 9: text = "Anuncio de router"; break;
                    case 10: text = "Solicitud de router"; break;
                    default: text = $"Tipo {type}, código {code}"; break;
                }
                Add($"Tipo: {type}  Código: {code}", o, 2);
                Add($"Suma de verificación: 0x{U16(o + 2):x4}", o + 2, 2);
                R.Info = text;
                if (type == 3 || type == 11) R.Fore = Color.FromArgb(150, 0, 0);
            }

            static string UnreachName(int c)
            {
                switch (c)
                {
                    case 0: return "red inalcanzable";
                    case 1: return "host inalcanzable";
                    case 2: return "protocolo inalcanzable";
                    case 3: return "puerto inalcanzable";
                    case 4: return "necesita fragmentar y DF activo";
                    case 13: return "prohibido administrativamente";
                    default: return "código " + c;
                }
            }

            void Icmp6(int o, int end)
            {
                Need(o, 4);
                var type = B[o]; var code = B[o + 1];
                Layer("Protocolo de mensajes de control de Internet v6", o, end - o);
                Proto("ICMPv6", CIcmp);
                R.Set("icmpv6.type", type);
                Add($"Tipo: {type}  Código: {code}", o, 2);
                string text;
                switch (type)
                {
                    case 128: case 129:
                        Need(o, 8);
                        text = (type == 128 ? "Solicitud de eco (ping)" : "Respuesta de eco (ping)") + $" id=0x{U16(o + 4):x4}, seq={U16(o + 6)}";
                        break;
                    case 1: text = "Destino inalcanzable"; break;
                    case 2: text = "Paquete demasiado grande"; break;
                    case 3: text = "Tiempo excedido"; break;
                    case 133: text = "Solicitud de router"; break;
                    case 134: text = "Anuncio de router"; break;
                    case 135: Need(o, 24); text = "Solicitud de vecino para " + Ip6(o + 8); break;
                    case 136: Need(o, 24); text = "Anuncio de vecino " + Ip6(o + 8); break;
                    case 137: text = "Redirección"; break;
                    case 143: text = "Informe de escucha multicast v2"; break;
                    default: text = $"Tipo {type}, código {code}"; break;
                }
                R.Info = text;
            }

            // ---------- capa 4 ----------
            void Tcp(int o, int end)
            {
                Need(o, 20);
                int sp = U16(o), dp = U16(o + 2);
                uint seq = U32(o + 4), ack = U32(o + 8);
                var hl = (B[o + 12] >> 4) * 4;
                var flags = B[o + 13] | ((B[o + 12] & 1) << 8);
                var win = U16(o + 14);
                var plo = o + hl;
                var plen = Math.Max(0, end - plo);
                var fl = FlagsText(flags);
                Layer($"Protocolo de control de transmisión, Puerto origen: {sp}, Puerto destino: {dp}, Seq: {seq}, Len: {plen}", o, hl);
                Add($"Puerto origen: {sp}", o, 2);
                Add($"Puerto destino: {dp}", o + 2, 2);
                Add($"Número de secuencia: {seq}", o + 4, 4);
                Add($"Número de acuse (ACK): {ack}", o + 8, 4);
                Add($"Longitud de cabecera: {hl} bytes", o + 12, 1);
                Add($"Indicadores: 0x{flags:x3} ({fl})", o + 12, 2);
                Add($"Ventana: {win}", o + 14, 2);
                Add($"Suma de verificación: 0x{U16(o + 16):x4}", o + 16, 2);
                if (hl > 20) Add($"Opciones: {hl - 20} bytes" + TcpOptions(o + 20, o + hl), o + 20, hl - 20);
                Proto("TCP", CTcp);
                R.Set("tcp.srcport", sp); R.Set("tcp.dstport", dp); R.Set("tcp.port", sp); R.Set("tcp.port", dp);
                R.Set("tcp.len", plen); R.Set("tcp.seq", seq); R.Set("tcp.ack", ack); R.Set("tcp.window_size", win);
                R.Set("tcp.flags.syn", (flags & 2) != 0 ? 1 : 0); R.Set("tcp.flags.fin", (flags & 1) != 0 ? 1 : 0);
                R.Set("tcp.flags.rst", (flags & 4) != 0 ? 1 : 0); R.Set("tcp.flags.ack", (flags & 16) != 0 ? 1 : 0);
                R.Set("tcp.flags.push", (flags & 8) != 0 ? 1 : 0);
                R.IsTcp = true;
                R.TcpSrc = Endpoint(R.Src, sp); R.TcpDst = Endpoint(R.Dst, dp);
                R.TcpSeq = seq; R.PayloadOffset = plo; R.PayloadLength = plen;
                R.Info = $"{sp} → {dp} [{fl}] Seq={seq}" + ((flags & 16) != 0 ? $" Ack={ack}" : "") + $" Win={win} Len={plen}";
                if ((flags & 4) != 0) R.Back = CRst;
                else if ((flags & 3) != 0) R.Back = CSynFin;
                if (plen > 0) TcpApp(sp, dp, plo, plen);
            }

            static string Endpoint(string ip, int port) => (ip.Contains(":") ? "[" + ip + "]" : ip) + ":" + port;

            string TcpOptions(int o, int end)
            {
                var parts = new List<string>();
                try
                {
                    while (o < end)
                    {
                        var k = B[o];
                        if (k == 0) break;
                        if (k == 1) { o++; continue; }
                        var len = B[o + 1];
                        if (len < 2) break;
                        if (k == 2 && len == 4) parts.Add("MSS=" + U16(o + 2));
                        else if (k == 3 && len == 3) parts.Add("WS=" + (1 << B[o + 2]));
                        else if (k == 4) parts.Add("SACK_PERM");
                        else if (k == 5) parts.Add("SACK");
                        else if (k == 8) parts.Add("TSval=" + U32(o + 2));
                        o += len;
                    }
                }
                catch { }
                return parts.Count > 0 ? " (" + string.Join(", ", parts) + ")" : "";
            }

            static string FlagsText(int f)
            {
                var l = new List<string>();
                if ((f & 2) != 0) l.Add("SYN");
                if ((f & 16) != 0) l.Add("ACK");
                if ((f & 8) != 0) l.Add("PSH");
                if ((f & 1) != 0) l.Add("FIN");
                if ((f & 4) != 0) l.Add("RST");
                if ((f & 32) != 0) l.Add("URG");
                if ((f & 64) != 0) l.Add("ECE");
                if ((f & 128) != 0) l.Add("CWR");
                return l.Count == 0 ? "<ninguno>" : string.Join(", ", l);
            }

            void Udp(int o, int end)
            {
                Need(o, 8);
                int sp = U16(o), dp = U16(o + 2), len = U16(o + 4);
                var plo = o + 8;
                if (len >= 8) end = Math.Min(end, o + len);
                var plen = Math.Max(0, end - plo);
                Layer($"Protocolo de datagramas de usuario, Puerto origen: {sp}, Puerto destino: {dp}", o, 8);
                Add($"Puerto origen: {sp}", o, 2);
                Add($"Puerto destino: {dp}", o + 2, 2);
                Add($"Longitud: {len}", o + 4, 2);
                Add($"Suma de verificación: 0x{U16(o + 6):x4}", o + 6, 2);
                Proto("UDP", CUdp);
                R.Set("udp.srcport", sp); R.Set("udp.dstport", dp); R.Set("udp.port", sp); R.Set("udp.port", dp);
                R.Set("udp.length", len);
                R.Info = $"{sp} → {dp} Len={plen}";
                R.PayloadOffset = plo; R.PayloadLength = plen;
                if (plen > 0) UdpApp(sp, dp, plo, plen);
            }

            bool Port(int sp, int dp, int p) => sp == p || dp == p;

            // ---------- aplicación ----------
            void TcpApp(int sp, int dp, int o, int len)
            {
                if (Port(sp, dp, 53) && len > 2) { Dns(o + 2, len - 2, "DNS"); return; }
                if (len >= 5 && B[o] >= 20 && B[o] <= 23 && B[o + 1] == 3) { Tls(o, len); return; }
                var text = FirstLine(o, len);
                if (text != null)
                {
                    if (IsHttp(text)) { Http(o, len, text); return; }
                    if (text.StartsWith("SSH-")) { Proto("SSH", CTcp); R.Info = "Versión del servidor/cliente: " + text; Layer("SSH", o, len); return; }
                    string name = null;
                    if (Port(sp, dp, 21)) name = "FTP";
                    else if (Port(sp, dp, 25) || Port(sp, dp, 587)) name = "SMTP";
                    else if (Port(sp, dp, 110)) name = "POP";
                    else if (Port(sp, dp, 143)) name = "IMAP";
                    else if (Port(sp, dp, 23)) name = "Telnet";
                    else if (Port(sp, dp, 5060)) name = "SIP";
                    else if (Port(sp, dp, 6379)) name = "Redis";
                    if (name != null) { Proto(name, CHttp); R.Info = text; Layer(name, o, len).Add(text, o, Math.Min(len, text.Length)); return; }
                }
                if (Port(sp, dp, 22)) { Proto("SSH", CTcp); R.Info = "Datos cifrados SSH, " + len + " bytes"; Layer("SSH", o, len); return; }
                if (Port(sp, dp, 445) || Port(sp, dp, 139)) { Proto("SMB", CTcp); R.Info = "SMB, " + len + " bytes"; Layer("SMB", o, len); return; }
                if (Port(sp, dp, 3389)) { Proto("RDP", CTcp); R.Info = "Escritorio remoto, " + len + " bytes"; Layer("RDP", o, len); return; }
                if (Port(sp, dp, 1433)) { Proto("TDS", CTcp); R.Info = "SQL Server, " + len + " bytes"; return; }
                if (Port(sp, dp, 3306)) { Proto("MySQL", CTcp); R.Info = "MySQL, " + len + " bytes"; return; }
                Layer($"Datos ({len} bytes)", o, len);
            }

            void UdpApp(int sp, int dp, int o, int len)
            {
                if (Port(sp, dp, 53)) { Dns(o, len, "DNS"); return; }
                if (Port(sp, dp, 5353)) { Dns(o, len, "MDNS"); return; }
                if (Port(sp, dp, 5355)) { Dns(o, len, "LLMNR"); return; }
                if (Port(sp, dp, 137)) { Dns(o, len, "NBNS"); return; }
                if (Port(sp, dp, 67) || Port(sp, dp, 68)) { Dhcp(o, len); return; }
                if (Port(sp, dp, 123)) { Ntp(o, len); return; }
                if (Port(sp, dp, 443) || Port(sp, dp, 80)) { Proto("QUIC", CUdp); R.Info = ((B[o] & 0x80) != 0 ? "QUIC cabecera larga" : "QUIC cabecera corta") + ", " + len + " bytes"; Layer("QUIC", o, len); return; }
                if (Port(sp, dp, 1900)) { Proto("SSDP", CUdp); R.Info = FirstLine(o, len) ?? "SSDP"; TextLayer("Protocolo simple de descubrimiento de servicios", o, len); return; }
                if (Port(sp, dp, 5060)) { Proto("SIP", CUdp); R.Info = FirstLine(o, len) ?? "SIP"; TextLayer("SIP", o, len); return; }
                if (Port(sp, dp, 514)) { Proto("Syslog", CUdp); R.Info = Ascii(o, Math.Min(len, 200)); TextLayer("Syslog", o, len); return; }
                if (Port(sp, dp, 161) || Port(sp, dp, 162)) { Proto("SNMP", CUdp); R.Info = "SNMP, " + len + " bytes"; Layer("SNMP", o, len); return; }
                if (Port(sp, dp, 69)) { Proto("TFTP", CUdp); R.Info = "TFTP opcode " + (len >= 2 ? U16(o) : 0); return; }
                if (Port(sp, dp, 3478) || Port(sp, dp, 19302)) { Proto("STUN", CUdp); R.Info = "STUN, " + len + " bytes"; return; }
                if (Port(sp, dp, 500) || Port(sp, dp, 4500)) { Proto("ISAKMP", CUdp); R.Info = "IPsec IKE, " + len + " bytes"; return; }
                if (Port(sp, dp, 51820)) { Proto("WireGuard", CUdp); R.Info = "WireGuard, " + len + " bytes"; return; }
                Layer($"Datos ({len} bytes)", o, len);
            }

            string FirstLine(int o, int len)
            {
                var max = Math.Min(len, 300);
                int i = 0;
                for (; i < max; i++)
                {
                    var ch = B[o + i];
                    if (ch == '\r' || ch == '\n') break;
                    if (ch < 0x20 || ch > 0x7E) return null;
                }
                return i >= 3 ? Encoding.ASCII.GetString(B, o, i) : null;
            }

            string Ascii(int o, int len)
            {
                var sb = new StringBuilder(len);
                for (int i = 0; i < len && o + i < B.Length; i++)
                {
                    var ch = B[o + i];
                    sb.Append(ch >= 0x20 && ch < 0x7F ? (char)ch : ' ');
                }
                return sb.ToString().Trim();
            }

            void TextLayer(string title, int o, int len)
            {
                var n = Layer(title, o, len);
                if (n == null) return;
                var text = Encoding.ASCII.GetString(B, o, Math.Min(len, B.Length - o));
                int pos = 0;
                foreach (var line in text.Split('\n'))
                {
                    var l = line.TrimEnd('\r');
                    if (l.Length > 0) n.Add(l, o + pos, line.Length);
                    pos += line.Length + 1;
                    if (n.Children.Count > 60) break;
                }
            }

            static readonly string[] Methods = { "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE " };
            static bool IsHttp(string l) => l.StartsWith("HTTP/1.") || Methods.Any(m => l.StartsWith(m));

            void Http(int o, int len, string first)
            {
                Proto("HTTP", CHttp);
                R.Info = first;
                var text = Encoding.ASCII.GetString(B, o, Math.Min(len, B.Length - o));
                var head = text.Split(new[] { "\r\n\r\n" }, 2, StringSplitOptions.None)[0];
                if (first.StartsWith("HTTP/")) R.Set("http.response.code", first.Split(' ').Skip(1).FirstOrDefault());
                else R.Set("http.request.method", first.Split(' ')[0]);
                foreach (var line in head.Split(new[] { "\r\n" }, StringSplitOptions.None))
                {
                    var i = line.IndexOf(':');
                    if (i > 0 && line.Substring(0, i).Equals("Host", StringComparison.OrdinalIgnoreCase))
                        R.Set("http.host", line.Substring(i + 1).Trim());
                }
                TextLayer("Protocolo de transferencia de hipertexto", o, Math.Min(len, head.Length + 4));
            }

            void Tls(int o, int len)
            {
                Proto("TLS", CHttp);
                var n = Layer("Seguridad de la capa de transporte (TLS)", o, len);
                var infos = new List<string>();
                int p = o, end = o + len;
                while (p + 5 <= end && p + 5 <= B.Length)
                {
                    var ct = B[p]; var ver = U16(p + 1); var rl = U16(p + 3);
                    var rec = Add($"Registro {ContentType(ct)}, versión 0x{ver:x4}, longitud {rl}", p, 5 + rl, n);
                    if (ct == 22 && p + 9 <= B.Length)
                    {
                        var ht = B[p + 5];
                        var hname = HandshakeName(ht);
                        string extra = "";
                        if (ht == 1)
                        {
                            var sni = ParseSni(p + 9, Math.Min(end, p + 5 + rl));
                            if (sni != null)
                            {
                                extra = " (" + sni + ")";
                                R.Set("tls.handshake.extensions_server_name", sni);
                                R.Set("tls.sni", sni);
                                Add("Nombre del servidor (SNI): " + sni, p + 9, 0, rec);
                            }
                        }
                        Add("Handshake: " + hname, p + 5, 4, rec);
                        R.Set("tls.handshake.type", ht);
                        infos.Add(hname + extra);
                    }
                    else infos.Add(ContentType(ct));
                    p += 5 + rl;
                }
                R.Info = infos.Count == 0 ? "Datos TLS" : string.Join(", ", infos.Distinct());
            }

            static string ContentType(int t)
            {
                switch (t)
                {
                    case 20: return "Change Cipher Spec";
                    case 21: return "Alerta";
                    case 22: return "Handshake";
                    case 23: return "Datos de aplicación";
                    default: return "tipo " + t;
                }
            }

            static string HandshakeName(int t)
            {
                switch (t)
                {
                    case 1: return "Client Hello";
                    case 2: return "Server Hello";
                    case 4: return "New Session Ticket";
                    case 11: return "Certificate";
                    case 12: return "Server Key Exchange";
                    case 14: return "Server Hello Done";
                    case 16: return "Client Key Exchange";
                    default: return "Handshake cifrado";
                }
            }

            /// <summary>Busca la extensión server_name en un ClientHello (o = inicio del cuerpo).</summary>
            string ParseSni(int o, int end)
            {
                try
                {
                    int p = o + 2 + 32;            // versión + random
                    p += 1 + B[p];                 // session id
                    p += 2 + U16(p);               // cipher suites
                    p += 1 + B[p];                 // compresión
                    var extEnd = Math.Min(end, p + 2 + U16(p));
                    p += 2;
                    while (p + 4 <= extEnd)
                    {
                        var type = U16(p); var l = U16(p + 2);
                        if (type == 0 && l > 5)
                        {
                            var nameLen = U16(p + 7);
                            return Encoding.ASCII.GetString(B, p + 9, Math.Min(nameLen, B.Length - p - 9));
                        }
                        p += 4 + l;
                    }
                }
                catch { }
                return null;
            }

            // DNS / mDNS / LLMNR / NBNS
            void Dns(int o, int len, string name)
            {
                Proto(name, CDns);
                R.Protos.Add("dns");
                Need(o, 12);
                var id = U16(o); var flags = U16(o + 2);
                int qd = U16(o + 4), an = U16(o + 6), ns = U16(o + 8), ar = U16(o + 10);
                bool resp = (flags & 0x8000) != 0;
                var rcode = flags & 0xF;
                var n = Layer(name == "DNS" ? "Sistema de nombres de dominio (" + (resp ? "respuesta" : "consulta") + ")" : name, o, len);
                Add($"Id. de transacción: 0x{id:x4}", o, 2);
                Add($"Indicadores: 0x{flags:x4} {(resp ? "Respuesta" : "Consulta")}{(rcode != 0 ? ", error " + RcodeName(rcode) : "")}", o + 2, 2);
                Add($"Preguntas: {qd}  Respuestas: {an}  Autoridad: {ns}  Adicionales: {ar}", o + 4, 8);
                R.Set("dns.id", "0x" + id.ToString("x4"));
                R.Set("dns.flags.response", resp ? 1 : 0);
                R.Set("dns.flags.rcode", rcode);
                int p = o + 12;
                var qtexts = new List<string>();
                var qn = Add("Preguntas", p, 0, n);
                for (int i = 0; i < qd && i < 10; i++)
                {
                    var start = p;
                    var qname = ReadName(ref p, o);
                    var qtype = U16(p); p += 4;
                    R.Set("dns.qry.name", qname);
                    R.Set("dns.qry.type", TypeName(qtype));
                    qtexts.Add(TypeName(qtype) + " " + qname);
                    Add($"{qname}: tipo {TypeName(qtype)}", start, p - start, qn);
                }
                var atexts = new List<string>();
                var aNode = an > 0 ? Add("Respuestas", p, 0, n) : null;
                for (int i = 0; i < an && i < 30 && p < o + len; i++)
                {
                    var start = p;
                    var rname = ReadName(ref p, o);
                    var type = U16(p); var ttl = U32(p + 4); var rdl = U16(p + 8);
                    p += 10;
                    string val;
                    switch (type)
                    {
                        case 1: val = rdl == 4 ? Ip4(p) : "?"; R.Set("dns.a", val); break;
                        case 28: val = rdl == 16 ? Ip6(p) : "?"; R.Set("dns.aaaa", val); break;
                        case 5: case 12: case 2: { var q = p; val = ReadName(ref q, o); R.Set(type == 5 ? "dns.cname" : "dns.ptr", val); break; }
                        case 15: { var q = p + 2; val = ReadName(ref q, o); break; }
                        case 16: val = rdl > 1 ? Encoding.ASCII.GetString(B, p + 1, Math.Min(B[p], rdl - 1)) : ""; break;
                        default: val = rdl + " bytes"; break;
                    }
                    p += rdl;
                    atexts.Add(TypeName(type) + " " + val);
                    Add($"{rname}: tipo {TypeName(type)}, TTL {ttl}, {val}", start, p - start, aNode);
                }
                var kind = resp ? "Respuesta" : "Consulta";
                R.Info = $"{kind} 0x{id:x4} {string.Join(", ", qtexts)}" + (rcode != 0 ? " " + RcodeName(rcode) : "") + (atexts.Count > 0 ? "  → " + string.Join(", ", atexts.Take(4)) : "");
                if (rcode != 0) R.Fore = Color.FromArgb(150, 0, 0);
            }

            string ReadName(ref int p, int msgStart)
            {
                var parts = new List<string>();
                int jumps = 0, q = p;
                bool jumped = false;
                while (true)
                {
                    var l = B[q];
                    if (l == 0) { q++; break; }
                    if ((l & 0xC0) == 0xC0)
                    {
                        var ptr = ((l & 0x3F) << 8) | B[q + 1];
                        if (!jumped) p = q + 2;
                        jumped = true;
                        q = msgStart + ptr;
                        if (++jumps > 20) break;
                        continue;
                    }
                    parts.Add(Encoding.ASCII.GetString(B, q + 1, l));
                    q += 1 + l;
                    if (parts.Count > 64) break;
                }
                if (!jumped) p = q;
                return parts.Count == 0 ? "<raíz>" : string.Join(".", parts);
            }

            static string TypeName(int t)
            {
                switch (t)
                {
                    case 1: return "A";
                    case 2: return "NS";
                    case 5: return "CNAME";
                    case 6: return "SOA";
                    case 12: return "PTR";
                    case 15: return "MX";
                    case 16: return "TXT";
                    case 28: return "AAAA";
                    case 32: return "NB";
                    case 33: return "SRV";
                    case 65: return "HTTPS";
                    case 255: return "ANY";
                    default: return "TYPE" + t;
                }
            }

            static string RcodeName(int r)
            {
                switch (r)
                {
                    case 1: return "Error de formato";
                    case 2: return "Fallo del servidor";
                    case 3: return "No existe el dominio (NXDOMAIN)";
                    case 4: return "No implementado";
                    case 5: return "Rechazado";
                    default: return "rcode " + r;
                }
            }

            void Dhcp(int o, int len)
            {
                Need(o, 240);
                Proto("DHCP", CUdp);
                var op = B[o]; var xid = U32(o + 4);
                var ciaddr = Ip4(o + 12); var yiaddr = Ip4(o + 16); var siaddr = Ip4(o + 20);
                var chaddr = Mac(o + 28);
                var n = Layer("Protocolo de configuración dinámica de host", o, len);
                Add("Tipo de mensaje BOOTP: " + (op == 1 ? "petición (1)" : "respuesta (2)"), o, 1);
                Add($"Id. de transacción: 0x{xid:x8}", o + 4, 4);
                Add("IP del cliente: " + ciaddr, o + 12, 4);
                Add("IP asignada (tu IP): " + yiaddr, o + 16, 4);
                Add("IP del siguiente servidor: " + siaddr, o + 20, 4);
                Add("MAC del cliente: " + chaddr, o + 28, 6);
                R.Set("dhcp.hw.mac_addr", chaddr);
                R.Set("dhcp.ip.your", yiaddr);
                R.Protos.Add("bootp");
                string type = "";
                var opts = Add("Opciones", o + 240, len - 240, n);
                int p = o + 240, end = o + len;
                while (p < end && p < B.Length)
                {
                    var code = B[p];
                    if (code == 255) { Add("Fin", p, 1, opts); break; }
                    if (code == 0) { p++; continue; }
                    var l = B[p + 1];
                    string text;
                    switch (code)
                    {
                        case 53: type = DhcpType(B[p + 2]); text = "Tipo de mensaje DHCP: " + type; R.Set("dhcp.option.dhcp", B[p + 2]); break;
                        case 1: text = "Máscara de subred: " + Ip4(p + 2); break;
                        case 3: text = "Router: " + Ip4(p + 2); break;
                        case 6: text = "Servidores DNS: " + string.Join(", ", Enumerable.Range(0, l / 4).Select(i => Ip4(p + 2 + i * 4))); break;
                        case 12: text = "Nombre de host: " + Encoding.ASCII.GetString(B, p + 2, l); R.Set("dhcp.option.hostname", Encoding.ASCII.GetString(B, p + 2, l)); break;
                        case 15: text = "Dominio: " + Encoding.ASCII.GetString(B, p + 2, l); break;
                        case 50: text = "IP solicitada: " + Ip4(p + 2); break;
                        case 51: text = "Tiempo de concesión: " + TimeSpan.FromSeconds(U32(p + 2)); break;
                        case 54: text = "Servidor DHCP: " + Ip4(p + 2); R.Set("dhcp.option.dhcp_server_id", Ip4(p + 2)); break;
                        case 60: text = "Clase de fabricante: " + Encoding.ASCII.GetString(B, p + 2, l); break;
                        case 61: text = "Identificador de cliente"; break;
                        case 55: text = "Lista de parámetros solicitados (" + l + ")"; break;
                        default: text = $"Opción {code} ({l} bytes)"; break;
                    }
                    Add(text, p, 2 + l, opts);
                    p += 2 + l;
                }
                R.Info = $"DHCP {type} - Id. 0x{xid:x8}" + (yiaddr != "0.0.0.0" ? " - IP " + yiaddr : "") + " - " + chaddr;
            }

            static string DhcpType(int t)
            {
                switch (t)
                {
                    case 1: return "Discover";
                    case 2: return "Offer";
                    case 3: return "Request";
                    case 4: return "Decline";
                    case 5: return "ACK";
                    case 6: return "NAK";
                    case 7: return "Release";
                    case 8: return "Inform";
                    default: return "tipo " + t;
                }
            }

            void Ntp(int o, int len)
            {
                Need(o, 1);
                Proto("NTP", CUdp);
                var v = (B[o] >> 3) & 7; var mode = B[o] & 7;
                string[] modes = { "reservado", "activo simétrico", "pasivo simétrico", "cliente", "servidor", "difusión", "control", "privado" };
                Layer("Protocolo de tiempo de red", o, len).Add($"Versión {v}, modo {modes[mode]}", o, 1);
                R.Info = $"NTP versión {v}, {modes[mode]}";
                if (len >= 2) R.Info += ", estrato " + B[o + 1];
            }
        }
    }
}
