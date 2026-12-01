using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>nslookup: consulta cualquier registro DNS contra el servidor elegido y compara servidores.</summary>
    public sealed class NslookupTab : UserControl
    {
        private readonly ComboBox _name = new ComboBox { DropDownStyle = ComboBoxStyle.DropDown };
        private readonly ComboBox _type = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox _server = new ComboBox { DropDownStyle = ComboBoxStyle.DropDown };
        private readonly CheckBox _tcp = new CheckBox { Text = "Usar TCP", AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Button _go = Theme.Btn("Consultar", 90);
        private readonly Button _compare = Theme.Btn("Comparar servidores", 150);
        private readonly Label _summary = new Label();
        private readonly ListView _list = Theme.List();

        private static readonly (string ip, string name)[] Public =
        {
            ("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google"), ("9.9.9.9", "Quad9"), ("208.67.222.222", "OpenDNS"),
            ("1.0.0.1", "Cloudflare 2"), ("8.8.4.4", "Google 2")
        };

        public NslookupTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;
            var bar = Theme.Bar();
            Theme.AddField(bar, "Nombre o IP", _name, 260);
            Theme.AddField(bar, "Tipo", _type, 80);
            Theme.AddField(bar, "Servidor", _server, 220);
            _type.Items.AddRange(DnsClient.Types);
            _type.SelectedIndex = 0;
            bar.Controls.AddRange(new Control[] { _tcp, _go, _compare });
            var copy = Theme.Btn("Copiar", 70);
            copy.Click += (s, e) => { try { Clipboard.SetText(_summary.Text + Environment.NewLine + Theme.ListToText(_list, '\t')); } catch { } };
            bar.Controls.Add(copy);

            _summary.Tag = "semantic";
            _summary.Dock = DockStyle.Top;
            _summary.AutoSize = false;
            _summary.Height = Theme.Normal.Height * 2 + Theme.S(10);
            _summary.Padding = Theme.Pad(8, 4, 8, 2);
            _summary.Text = "Escribe un nombre (o una IP para la búsqueda inversa) y pulsa Consultar. «Comparar servidores» lanza la misma consulta contra tu DNS y varios públicos.";
            _summary.ForeColor = Theme.Muted;

            Controls.Add(_list);
            Controls.Add(_summary);
            Controls.Add(bar);

            _go.Click += async (s, e) => await Lookup();
            _compare.Click += async (s, e) => await Compare();
            _name.KeyDown += async (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; await Lookup(); } };
            SetColumns(("Sección", 90), ("Nombre", 260), ("Tipo", 70), ("TTL", 80), ("Valor", 600));
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            FillServers();
        }

        private void FillServers()
        {
            _server.Items.Clear();
            var sys = SystemDns();
            _server.Items.Add(sys != null ? $"Sistema ({sys})" : "Sistema (no detectado)");
            foreach (var p in Public) _server.Items.Add($"{p.ip}  {p.name}");
            _server.SelectedIndex = 0;
        }

        private static IPAddress SystemDns()
        {
            var ni = NetInfo.GetPrimaryInterface();
            if (ni == null) return null;
            var dns = NetInfo.GetDns(ni);
            return dns.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? dns.FirstOrDefault(a => !a.IsIPv6LinkLocal);
        }

        private IPAddress SelectedServer()
        {
            var t = _server.Text.Trim();
            if (t.StartsWith("Sistema")) return SystemDns() ?? throw new Exception("No se ha detectado el DNS del sistema; elige otro servidor.");
            var first = t.Split(new[] { ' ', '(' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (IPAddress.TryParse(first, out var ip)) return ip;
            throw new Exception("Escribe la IP del servidor DNS (p. ej. 1.1.1.1) o elige uno de la lista.");
        }

        private void SetColumns(params (string name, int width)[] cols)
        {
            _list.BeginUpdate();
            _list.Items.Clear();
            _list.Columns.Clear();
            foreach (var c in cols) _list.Columns.Add(c.name, Theme.S(c.width));
            _list.EndUpdate();
        }

        /// <summary>Devuelve el nombre a consultar y el tipo (una IP con tipo A pasa a PTR, como nslookup).</summary>
        private (string name, string type) Target()
        {
            var name = _name.Text.Trim();
            var type = _type.SelectedItem?.ToString() ?? "A";
            if (IPAddress.TryParse(name, out var ip) && (type == "A" || type == "AAAA" || type == "PTR"))
                return (DnsClient.ReverseName(ip), "PTR");
            return (name, type);
        }

        private void Remember()
        {
            var t = _name.Text.Trim();
            if (t.Length == 0) return;
            if (_name.Items.Contains(t)) _name.Items.Remove(t);
            _name.Items.Insert(0, t);
            while (_name.Items.Count > 20) _name.Items.RemoveAt(_name.Items.Count - 1);
            _name.Text = t;
        }

        private async Task Lookup()
        {
            if (_name.Text.Trim().Length == 0) { _name.Focus(); return; }
            Remember();
            SetColumns(("Sección", 90), ("Nombre", 260), ("Tipo", 70), ("TTL", 80), ("Valor", 600));
            var (name, type) = Target();
            _go.Enabled = _compare.Enabled = false;
            _summary.ForeColor = Theme.Muted;
            _summary.Text = $"Consultando {type} {name}…";
            try
            {
                var server = SelectedServer();
                var r = await DnsClient.QueryAsync(server, name, type, 3000, _tcp.Checked);
                var answers = r.Records.Count(x => x.Section == "Respuesta");
                _summary.Text = $"Servidor: {server}   ·   {r.Ms:0.0} ms{(r.ViaTcp ? " (TCP)" : "")}   ·   {r.RCodeText}\n" +
                                $"{(r.Authoritative ? "Respuesta autoritativa" : "Respuesta no autoritativa")}   ·   " +
                                $"{(r.RecursionAvailable ? "recursión disponible" : "sin recursión")}   ·   {answers} respuesta(s) para {type} {name}" +
                                (r.ExpandedAny ? "  (ANY = " + string.Join(", ", DnsClient.AnyExpansion) + " consultados uno a uno)" : "");
                _summary.ForeColor = r.RCode == 0 && answers > 0 ? Theme.OkText : r.RCode == 0 ? Theme.WarnText : Theme.Bad;
                _list.BeginUpdate();
                foreach (var x in r.Records)
                {
                    var it = new ListViewItem(new[] { x.Section, x.Name, x.Type, FormatTtl(x.Ttl), x.Value });
                    if (x.Section != "Respuesta") it.ForeColor = Theme.Muted;
                    _list.Items.Add(it);
                }
                _list.EndUpdate();
            }
            catch (Exception ex)
            {
                _summary.Text = ex.Message;
                _summary.ForeColor = Theme.Bad;
            }
            finally { _go.Enabled = _compare.Enabled = true; }
        }

        private async Task Compare()
        {
            if (_name.Text.Trim().Length == 0) { _name.Focus(); return; }
            Remember();
            var (name, type) = Target();
            SetColumns(("Servidor", 210), ("Tiempo", 80), ("Resultado", 220), ("Respuestas", 700));
            _go.Enabled = _compare.Enabled = false;
            _summary.ForeColor = Theme.Muted;
            _summary.Text = $"Comparando {type} {name} en varios servidores…";
            var servers = new List<(IPAddress ip, string label)>();
            var sys = SystemDns();
            if (sys != null) servers.Add((sys, "Sistema " + sys));
            foreach (var p in Public) servers.Add((IPAddress.Parse(p.ip), p.ip + " " + p.name));
            try
            {
                var tasks = servers.Select(async s =>
                {
                    try { return (s, r: await DnsClient.QueryAsync(s.ip, name, type, 3000, _tcp.Checked), err: (string)null); }
                    catch (Exception ex) { return (s, r: (DnsResult)null, err: ex.Message); }
                }).ToList();
                var results = await Task.WhenAll(tasks);
                var distinct = new HashSet<string>();
                _list.BeginUpdate();
                foreach (var x in results)
                {
                    ListViewItem it;
                    if (x.r == null)
                    {
                        it = new ListViewItem(new[] { x.s.label, "-", "Sin respuesta", x.err }) { ForeColor = Theme.Bad };
                    }
                    else
                    {
                        var ans = x.r.Records.Where(a => a.Section == "Respuesta").Select(a => a.Type + " " + a.Value).ToList();
                        var key = string.Join(" | ", ans.OrderBy(a => a));
                        distinct.Add(key);
                        it = new ListViewItem(new[] { x.s.label, x.r.Ms.ToString("0.0") + " ms", x.r.RCodeText, ans.Count == 0 ? "(sin registros)" : string.Join("   ", ans) });
                        if (x.r.RCode != 0) it.ForeColor = Theme.Bad;
                    }
                    _list.Items.Add(it);
                }
                _list.EndUpdate();
                var ok = results.Where(x => x.r != null).ToList();
                var fastest = ok.OrderBy(x => x.r.Ms).FirstOrDefault();
                _summary.Text = $"{type} {name}: {ok.Count} de {results.Length} servidores respondieron" +
                                (fastest.r != null ? $"   ·   más rápido: {fastest.s.label} ({fastest.r.Ms:0.0} ms)" : "") +
                                "\n" + (distinct.Count <= 1 ? "Todos los servidores devuelven lo mismo." :
                                    "Los servidores NO coinciden (puede ser geolocalización/CDN, caché antigua o un cambio de DNS aún propagándose).");
                _summary.ForeColor = distinct.Count <= 1 ? Theme.OkText : Theme.WarnText;
            }
            finally { _go.Enabled = _compare.Enabled = true; }
        }

        private static string FormatTtl(uint s)
        {
            if (s < 120) return s + " s";
            var t = TimeSpan.FromSeconds(s);
            return t.TotalHours >= 1 ? $"{(int)t.TotalHours} h {t.Minutes} min" : $"{t.Minutes} min {t.Seconds} s";
        }
    }
}
