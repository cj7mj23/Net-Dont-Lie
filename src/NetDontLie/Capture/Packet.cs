using System;
using System.Collections.Generic;
using System.Drawing;

namespace NetDontLie.Capture
{
    /// <summary>Tipos de enlace de libpcap que entendemos.</summary>
    public static class LinkType
    {
        public const int Null = 0;       // loopback BSD (familia en 4 bytes)
        public const int Ethernet = 1;
        public const int Raw = 101;      // IP sin cabecera de enlace
        public const int IPv4 = 228;
        public const int IPv6 = 229;
    }

    /// <summary>Paquete capturado: datos crudos y resumen para la lista.</summary>
    public sealed class Packet
    {
        public int No;
        public DateTime Time;     // UTC
        public byte[] Data;
        public int Link;
        public int OrigLen;
        public string Src = "", Dst = "", Proto = "", Info = "";
        public Color Back = Color.White;
        public Color Fore = Color.Black;

        public void ApplySummary(Decoded d)
        {
            Src = d.Src; Dst = d.Dst; Proto = d.Proto; Info = d.Info; Back = d.Back; Fore = d.Fore;
        }
    }

    /// <summary>Nodo del árbol de detalle, con el rango de bytes que ocupa.</summary>
    public sealed class Node
    {
        public string Text;
        public int Start, Length;
        public readonly List<Node> Children = new List<Node>();

        public Node(string text, int start, int length) { Text = text; Start = start; Length = length; }

        public Node Add(string text, int start, int length)
        {
            var n = new Node(text, start, length);
            Children.Add(n);
            return n;
        }
    }

    /// <summary>Resultado de decodificar un paquete.</summary>
    public sealed class Decoded
    {
        public string Src = "", Dst = "", Proto = "", Info = "";
        public Color Back = Color.White, Fore = Color.Black;
        public Node Root;   // solo si se pidió árbol

        // Campos para el filtro de visualización
        public readonly HashSet<string> Protos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, List<string>> Fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        // Datos TCP para "Seguir flujo"
        public bool IsTcp;
        public string TcpSrc, TcpDst; // "ip:puerto"
        public uint TcpSeq;
        public int PayloadOffset, PayloadLength;

        public void Set(string key, object value)
        {
            if (value == null) return;
            if (!Fields.TryGetValue(key, out var l)) Fields[key] = l = new List<string>(2);
            l.Add(value.ToString());
        }
    }
}
