using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Escáner de red por rangos: IP, MAC, fabricante, nombre, NetBIOS y puertos abiertos, con exportación CSV/HTML.</summary>
    public sealed class ScannerTab : UserControl
    {
        public event Action<string> PingRequested;
        public event Action<string> TraceRequested;
        public event Action<string, int> TcpRequested;
        public event Action<bool, string, int> TerminalRequested; // ssh?, host, puerto

        private readonly TextBox _range = new TextBox();
        private readonly ComboBox _preset = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox _ports = new TextBox();
        private readonly NumericUpDown _pingTimeout = Theme.Num(100, 5000, 700);
        private readonly NumericUpDown _portTimeout = Theme.Num(100, 5000, 600);
        private readonly NumericUpDown _parallel = Theme.Num(1, 256, 64);
        private readonly CheckBox _names = new CheckBox { Text = "Nombres (DNS)", Checked = true, AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly CheckBox _netbios = new CheckBox { Text = "NetBIOS", Checked = true, AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly CheckBox _all = new CheckBox { Text = "Escanear aunque no respondan", AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Button _start = Theme.Btn("Escanear", 100);
        private readonly ProgressBar _progress = new ProgressBar { Height = Theme.S(6), Dock = DockStyle.Top, Style = ProgressBarStyle.Continuous };
        private readonly Label _status = new Label();
        private readonly ListView _list = Theme.List(("IP", 115), ("Ping", 60), ("MAC", 130), ("Fabricante", 210), ("Nombre", 200),
            ("NetBIOS", 130), ("Grupo/dominio", 110), ("Sistema (TTL)", 140), ("Puertos abiertos", 420));
        private readonly ToolTip _tip = new ToolTip();

        private readonly List<ScanHost> _hosts = new List<ScanHost>();
        private CancellationTokenSource _cts;
        private DateTime _started;
        private string _lastRange = "";
        private List<int> _lastPorts = new List<int>();
        private int _total;

        private static readonly (string name, string ports)[] Presets =
        {
            ("Básicos (" + Scanner.BasicPorts.Length + " puertos)", string.Join(",", Scanner.BasicPorts)),
            ("Sin puertos (solo descubrir equipos)", ""),
            ("Web", "80,81,443,3000,5000,5001,8000,8008,8080,8081,8443,8888,9000,9090"),
            ("Gestión de equipos de red", "22,23,80,443,830,4343,8291,8443,8728,8729"),
            ("Windows", "88,135,139,389,445,636,3268,3389,5985,5986"),
            ("Impresoras", "80,443,515,631,9100"),
            ("Cámaras y grabadores (NVR/DVR)", "80,443,554,8000,8080,8899,34567,37777"),
            ("Bases de datos", "1433,1521,3306,5432,6379,9200,27017"),
            ("Puertos 1-1024", "1-1024"),
            ("Personalizados", null),
        };

        public ScannerTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;

            var bar1 = Theme.Bar();
            Theme.AddField(bar1, "Rango", _range, 300);
            _tip.SetToolTip(_range, "Ejemplos: 192.168.1.0/24 · 192.168.1.1-254 · 10.0.0.10-10.0.0.50 · varios separados por comas");
            var mine = Theme.Btn("Mi red", 70);
            _tip.SetToolTip(mine, "Rellenar con la red del adaptador principal");
            bar1.Controls.Add(mine);
            Theme.AddField(bar1, "Puertos", _preset, 230);
            _ports.Width = Theme.S(260);
            _ports.Margin = Theme.Pad(0, 3, 6, 3);
            _tip.SetToolTip(_ports, "Lista de puertos TCP: 22,80,443 o rangos 8000-8100. Si la cambias pasa a «Personalizados».");
            bar1.Controls.Add(_ports);
            bar1.Controls.Add(_start);

            var bar2 = Theme.Bar();
            Theme.AddField(bar2, "Timeout ping ms", _pingTimeout, 65);
            Theme.AddField(bar2, "Timeout puerto ms", _portTimeout, 65);
            Theme.AddField(bar2, "Equipos en paralelo", _parallel, 55);
            bar2.Controls.AddRange(new Control[] { _names, _netbios, _all });
            _tip.SetToolTip(_all, "Analiza los puertos de todas las IP del rango aunque no respondan a ping ni ARP (útil si hay cortafuegos). Es más lento.");
            var csv = Theme.Btn("Exportar CSV…", 110);
            var html = Theme.Btn("Informe HTML…", 110);
            var copy = Theme.Btn("Copiar", 70);
            bar2.Controls.AddRange(new Control[] { csv, html, copy });

            _status.Dock = DockStyle.Top;
            _status.AutoSize = false;
            _status.Height = Theme.Normal.Height + Theme.S(10);
            _status.Padding = Theme.Pad(8, 4, 8, 2);
            _status.Font = Theme.Bold;
            _status.Tag = "semantic";
            _status.ForeColor = Theme.Muted;
            _status.Text = "Indica un rango (o pulsa «Mi red») y pulsa Escanear. Doble clic en un equipo para hacerle ping; clic derecho para más acciones.";

            _list.ListViewItemSorter = new Sorter(0, true);
            _list.ColumnClick += (s, e) =>
            {
                var cur = (Sorter)_list.ListViewItemSorter;
                _list.ListViewItemSorter = new Sorter(e.Column, cur.Column == e.Column ? !cur.Asc : true);
            };
            _list.DoubleClick += (s, e) => { var h = Selected; if (h != null) PingRequested?.Invoke(h.Ip.ToString()); };
            _list.ContextMenuStrip = BuildMenu();

            Controls.Add(_list);
            Controls.Add(_progress);
            Controls.Add(_status);
            Controls.Add(bar2);
            Controls.Add(bar1);

            foreach (var p in Presets) _preset.Items.Add(p.name);
            _preset.SelectedIndex = 0;
            _ports.Text = Presets[0].ports;
            _preset.SelectedIndexChanged += (s, e) =>
            {
                var p = Presets[_preset.SelectedIndex];
                if (p.ports != null) { _settingPorts = true; _ports.Text = p.ports; _settingPorts = false; }
                else _ports.Focus();
            };
            _ports.TextChanged += (s, e) =>
            {
                if (_settingPorts) return;
                var idx = Array.FindIndex(Presets, p => p.ports != null && p.ports == _ports.Text.Replace(" ", ""));
                _preset.SelectedIndex = idx >= 0 ? idx : Presets.Length - 1;
            };
            mine.Click += (s, e) => _range.Text = Scanner.LocalRange();
            _start.Click += (s, e) => { if (_cts == null) Start(); else _cts.Cancel(); };
            _range.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; if (_cts == null) Start(); } };
            csv.Click += (s, e) => ExportCsv();
            html.Click += (s, e) => ExportHtml();
            copy.Click += (s, e) => { try { Clipboard.SetText(Theme.ListToText(_list, '\t')); } catch { } };
            OuiDb.Warm();
        }

        private bool _settingPorts;

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (_range.Text.Length == 0) _range.Text = Scanner.LocalRange();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _cts?.Cancel();
            base.Dispose(disposing);
        }

        private ScanHost Selected => _list.SelectedItems.Count == 0 ? null : _list.SelectedItems[0].Tag as ScanHost;

        // ---------------------------------------------------------------- escaneo

        private async void Start()
        {
            List<IPAddress> targets;
            List<int> ports;
            try
            {
                targets = Scanner.ParseTargets(_range.Text);
                ports = Scanner.ParsePorts(_ports.Text);
            }
            catch (FormatException ex) { MessageBox.Show(this, ex.Message, "Escáner", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            if (targets.Count == 0) { _range.Focus(); return; }
            var work = (long)targets.Count * Math.Max(1, ports.Count);
            if ((targets.Count > 4096 || (_all.Checked && work > 200_000)) &&
                MessageBox.Show(this, $"Vas a analizar {targets.Count:N0} direcciones" + (ports.Count > 0 ? $" × {ports.Count:N0} puertos" : "") +
                                      ". Puede tardar bastante. ¿Continuar?", "Escáner", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            _hosts.Clear();
            _list.Items.Clear();
            _total = targets.Count;
            _lastRange = _range.Text.Trim();
            _lastPorts = ports;
            _progress.Maximum = targets.Count;
            _progress.Value = 0;
            _started = DateTime.Now;
            _cts = new CancellationTokenSource();
            _start.Text = "Detener";
            SetStatus($"Escaneando {targets.Count:N0} direcciones" + (ports.Count > 0 ? $" y {ports.Count} puertos por equipo" : "") + "…", Theme.WarnText);
            var opts = new ScanOptions
            {
                Targets = targets, Ports = ports, PingTimeout = (int)_pingTimeout.Value, PortTimeout = (int)_portTimeout.Value,
                Parallel = (int)_parallel.Value, ResolveNames = _names.Checked, NetBios = _netbios.Checked, ScanUnresponsive = _all.Checked
            };
            var token = _cts.Token;
            int lastDone = 0;
            try
            {
                await Scanner.RunAsync(opts,
                    h => BeginInvoke((Action)(() => AddHost(h))),
                    (done, total) => { if (done - Volatile.Read(ref lastDone) >= Math.Max(1, total / 200) || done == total) { Volatile.Write(ref lastDone, done); BeginInvoke((Action)(() => Progress(done, total))); } },
                    token);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Escáner", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            var cancelled = token.IsCancellationRequested;
            _cts = null;
            _start.Text = "Escanear";
            _progress.Value = cancelled ? _progress.Value : _progress.Maximum;
            var secs = (DateTime.Now - _started).TotalSeconds;
            var withPorts = _hosts.Count(h => h.OpenPorts.Count > 0);
            SetStatus($"{(cancelled ? "Detenido" : "Terminado")}: {_hosts.Count} equipos activos de {targets.Count:N0} direcciones en {secs:0.0} s" +
                      (ports.Count > 0 ? $" · {withPorts} con puertos abiertos" : "") + ". Exporta con «Exportar CSV» o «Informe HTML».",
                      _hosts.Count > 0 ? Theme.OkText : Theme.WarnText);
        }

        private void Progress(int done, int total)
        {
            if (_cts == null) return;
            _progress.Value = Math.Min(_progress.Maximum, done);
            SetStatus($"Escaneando… {done:N0}/{total:N0} direcciones · {_hosts.Count} equipos activos · {(DateTime.Now - _started).TotalSeconds:0} s", Theme.WarnText);
        }

        private void SetStatus(string text, Color color)
        {
            _status.Text = text;
            _status.ForeColor = color;
        }

        private void AddHost(ScanHost h)
        {
            if (h.IsSelf && h.Mac.Length == 0) h.Mac = SelfMac(h.Ip);
            if (h.Mac.Length > 0 && h.Vendor.Length == 0) h.Vendor = OuiDb.Lookup(h.Mac);
            _hosts.Add(h);
            var it = new ListViewItem(new[]
            {
                h.Ip.ToString() + (h.IsSelf ? " (este equipo)" : ""),
                h.PingOk ? (h.PingMs < 1 ? "<1 ms" : h.PingMs.ToString("0") + " ms") : "no",
                h.Mac, h.Vendor, h.DnsName, h.NetBiosName, h.Workgroup, h.OsGuess, h.PortsText
            }) { Tag = h };
            if (!h.PingOk) it.ForeColor = Theme.Muted;
            if (h.IsSelf) it.Font = Theme.Bold;
            _list.Items.Add(it);
        }

        private static string SelfMac(IPAddress ip)
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                if (NetInfo.GetIPv4(ni).Any(u => u.Address.Equals(ip))) return NetInfo.FormatMac(ni).Replace('-', ':');
            return "";
        }

        // ---------------------------------------------------------------- acciones

        private ContextMenuStrip BuildMenu()
        {
            var m = new ContextMenuStrip();
            ToolStripMenuItem Add(string text, Action<ScanHost> a)
            {
                var item = new ToolStripMenuItem(text, null, (s, e) => { var h = Selected; if (h != null) a(h); });
                m.Items.Add(item);
                return item;
            }
            Add("Ping continuo", h => PingRequested?.Invoke(h.Ip.ToString()));
            Add("Traza (MTR)", h => TraceRequested?.Invoke(h.Ip.ToString()));
            var web = Add("Abrir en el navegador", h => OpenWeb(h));
            var ssh = Add("Conectar por SSH", h => TerminalRequested?.Invoke(true, h.Ip.ToString(), 22));
            var telnet = Add("Conectar por Telnet", h => TerminalRequested?.Invoke(false, h.Ip.ToString(), 23));
            var rdp = Add("Escritorio remoto (RDP)", h => { try { Process.Start("mstsc.exe", "/v:" + h.Ip); } catch { } });
            var smb = Add("Abrir carpetas compartidas (\\\\IP)", h => { try { Process.Start("explorer.exe", "\\\\" + h.Ip); } catch { } });
            var tcp = Add("Probar puerto abierto (TCPing)", h => TcpRequested?.Invoke(h.Ip.ToString(), h.OpenPorts.OrderBy(p => p).FirstOrDefault()));
            m.Items.Add(new ToolStripSeparator());
            Add("Analizar puertos 1-1024 de este equipo", h => RescanHost(h, Enumerable.Range(1, 1024).ToList()));
            Add("Analizar todos los puertos (1-65535) de este equipo", h =>
            {
                if (MessageBox.Show(this, "Analizar los 65.535 puertos de " + h.Ip + " puede tardar varios minutos. ¿Continuar?", "Escáner",
                        MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    RescanHost(h, Enumerable.Range(1, 65535).ToList());
            });
            m.Items.Add(new ToolStripSeparator());
            Add("Copiar IP", h => Copy(h.Ip.ToString()));
            Add("Copiar MAC", h => Copy(h.Mac));
            Add("Copiar fila", h => Copy(string.Join("\t", _list.SelectedItems[0].SubItems.Cast<ListViewItem.ListViewSubItem>().Select(x => x.Text))));
            m.Opening += (s, e) =>
            {
                var h = Selected;
                if (h == null) { e.Cancel = true; return; }
                bool Has(params int[] ps) => ps.Any(p => h.OpenPorts.Contains(p));
                web.Enabled = Has(80, 81, 443, 3000, 5000, 5001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 4343);
                ssh.Enabled = Has(22) || _lastPorts.Count == 0 || !_lastPorts.Contains(22);
                telnet.Enabled = Has(23) || _lastPorts.Count == 0 || !_lastPorts.Contains(23);
                rdp.Enabled = Has(3389) || !_lastPorts.Contains(3389);
                smb.Enabled = Has(445, 139) || !_lastPorts.Contains(445);
                tcp.Enabled = h.OpenPorts.Count > 0;
            };
            return m;
        }

        private static void Copy(string s) { if (!string.IsNullOrEmpty(s)) try { Clipboard.SetText(s); } catch { } }

        private static void OpenWeb(ScanHost h)
        {
            var https = new[] { 443, 8443, 5001, 4343 }.FirstOrDefault(p => h.OpenPorts.Contains(p));
            var http = new[] { 80, 8080, 8000, 81, 3000, 5000, 8008, 8081, 8888, 9000, 9090 }.FirstOrDefault(p => h.OpenPorts.Contains(p));
            var url = https != 0 ? "https://" + h.Ip + (https == 443 ? "" : ":" + https) : "http://" + h.Ip + (http == 80 || http == 0 ? "" : ":" + http);
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        }

        private async void RescanHost(ScanHost h, List<int> ports)
        {
            if (_cts != null) { MessageBox.Show(this, "Espera a que termine el escaneo en curso.", "Escáner", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            _cts = new CancellationTokenSource();
            _start.Text = "Detener";
            var token = _cts.Token;
            var found = new List<int>();
            int done = 0;
            var sw = Stopwatch.StartNew();
            var gate = new SemaphoreSlim(Math.Max(32, Math.Min(400, (int)_parallel.Value * 4)));
            _progress.Maximum = ports.Count;
            _progress.Value = 0;
            var tasks = ports.Select(async p =>
            {
                await gate.WaitAsync(token).ConfigureAwait(false);
                try { if (await Scanner.TcpOpen(h.Ip, p, (int)_portTimeout.Value).ConfigureAwait(false)) lock (found) found.Add(p); }
                finally
                {
                    gate.Release();
                    var d = Interlocked.Increment(ref done);
                    if (d % 200 == 0 || d == ports.Count)
                        BeginInvoke((Action)(() =>
                        {
                            _progress.Value = Math.Min(_progress.Maximum, d);
                            SetStatus($"Analizando {h.Ip}: {d:N0}/{ports.Count:N0} puertos · {found.Count} abiertos", Theme.WarnText);
                        }));
                }
            }).ToList();
            try { await System.Threading.Tasks.Task.WhenAll(tasks); } catch (OperationCanceledException) { }
            lock (h.OpenPorts) { foreach (var p in found) if (!h.OpenPorts.Contains(p)) h.OpenPorts.Add(p); }
            var item = _list.Items.Cast<ListViewItem>().FirstOrDefault(i => i.Tag == h);
            if (item != null) item.SubItems[8].Text = h.PortsText;
            SetStatus($"{h.Ip}: {found.Count} puertos abiertos de {done:N0} analizados en {sw.Elapsed.TotalSeconds:0.0} s" + (token.IsCancellationRequested ? " (detenido)" : "") +
                      (found.Count > 0 ? ": " + string.Join(", ", found.OrderBy(x => x).Take(40)) : ""), Theme.OkText);
            _cts = null;
            _start.Text = "Escanear";
        }

        // ---------------------------------------------------------------- exportar

        private List<ScanHost> SortedHosts() => _list.Items.Cast<ListViewItem>().Select(i => (ScanHost)i.Tag).ToList();

        private void ExportCsv()
        {
            if (_hosts.Count == 0) { MessageBox.Show(this, "No hay resultados que exportar.", "Exportar", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            string Q(string s) => s.Contains(";") || s.Contains("\"") ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
            var sb = new StringBuilder();
            sb.AppendLine("IP;Responde ping;Latencia ms;TTL;MAC;Fabricante;Nombre DNS;NetBIOS;Grupo/dominio;Sistema probable;Puertos abiertos");
            foreach (var h in SortedHosts())
                sb.AppendLine(string.Join(";", new[]
                {
                    h.Ip.ToString(), h.PingOk ? "Sí" : "No", h.PingOk ? h.PingMs.ToString("0") : "", h.Ttl > 0 ? h.Ttl.ToString() : "",
                    h.Mac, h.Vendor, h.DnsName, h.NetBiosName, h.Workgroup, h.OsGuess, string.Join(" ", h.OpenPorts.OrderBy(p => p))
                }.Select(Q)));
            Theme.SaveText(FindForm(), "escaneo-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".csv", "CSV para Excel (*.csv)|*.csv", sb.ToString());
        }

        private void ExportHtml()
        {
            if (_hosts.Count == 0) { MessageBox.Show(this, "No hay resultados que exportar.", "Exportar", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            string E(string s) => WebUtilityEncode(s);
            var hosts = SortedHosts();
            var sb = new StringBuilder();
            sb.Append("<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>Escaneo de red ").Append(E(_lastRange)).Append("</title><style>")
              .Append("body{font:14px Segoe UI,Arial,sans-serif;margin:24px;color:#1b2430;background:#fff}h1{font-size:20px;margin:0 0 4px}")
              .Append(".meta{color:#5b6573;margin-bottom:16px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}")
              .Append(".card{border:1px solid #d7dde5;border-radius:8px;padding:10px 14px;min-width:120px}.card b{display:block;font-size:22px}")
              .Append("table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #e3e7ed;padding:6px 8px;text-align:left;vertical-align:top}")
              .Append("th{background:#f2f5f9;position:sticky;top:0}tr:hover td{background:#f8fafc}.mono{font-family:Consolas,monospace}")
              .Append(".port{display:inline-block;background:#e8f1ff;border-radius:4px;padding:1px 6px;margin:1px;font-size:12px}.no{color:#8a94a3}")
              .Append("@media print{.card{break-inside:avoid}}</style></head><body>");
            sb.Append("<h1>Escaneo de red</h1><div class=\"meta\">Rango: <b>").Append(E(_lastRange)).Append("</b> · ")
              .Append(_started.ToString("dd/MM/yyyy HH:mm")).Append(" · Equipo: ").Append(E(Environment.MachineName))
              .Append(" · Generado por Net Don't Lie ").Append(E(Program.Version)).Append("</div>");
            var withPorts = hosts.Count(h => h.OpenPorts.Count > 0);
            var vendors = hosts.Where(h => h.Vendor.Length > 0).GroupBy(h => h.Vendor).OrderByDescending(g => g.Count()).Take(3).Select(g => $"{g.Key} ({g.Count()})");
            sb.Append("<div class=\"cards\"><div class=\"card\"><b>").Append(hosts.Count).Append("</b>equipos activos</div>")
              .Append("<div class=\"card\"><b>").Append(_total.ToString("N0")).Append("</b>direcciones analizadas</div>")
              .Append("<div class=\"card\"><b>").Append(withPorts).Append("</b>con puertos abiertos</div>")
              .Append("<div class=\"card\"><b>").Append(_lastPorts.Count).Append("</b>puertos por equipo</div></div>");
            if (vendors.Any()) sb.Append("<p class=\"meta\">Fabricantes más frecuentes: ").Append(E(string.Join(" · ", vendors))).Append("</p>");
            sb.Append("<table><thead><tr><th>IP</th><th>Ping</th><th>MAC</th><th>Fabricante</th><th>Nombre</th><th>NetBIOS</th><th>Sistema probable</th><th>Puertos abiertos</th></tr></thead><tbody>");
            foreach (var h in hosts)
            {
                sb.Append("<tr><td class=\"mono\">").Append(E(h.Ip.ToString())).Append(h.IsSelf ? " <span class=\"no\">(este equipo)</span>" : "").Append("</td>")
                  .Append("<td>").Append(h.PingOk ? E(h.PingMs.ToString("0")) + " ms" : "<span class=\"no\">no</span>").Append("</td>")
                  .Append("<td class=\"mono\">").Append(E(h.Mac)).Append("</td><td>").Append(E(h.Vendor)).Append("</td>")
                  .Append("<td>").Append(E(h.DnsName)).Append("</td><td>").Append(E(h.NetBiosName + (h.Workgroup.Length > 0 ? " / " + h.Workgroup : ""))).Append("</td>")
                  .Append("<td>").Append(E(h.OsGuess)).Append("</td><td>");
                foreach (var p in h.OpenPorts.OrderBy(x => x))
                    sb.Append("<span class=\"port\">").Append(p).Append(Scanner.ServiceName(p) is string sn ? " " + E(sn) : "").Append("</span>");
                sb.Append("</td></tr>");
            }
            sb.Append("</tbody></table></body></html>");
            Theme.SaveText(FindForm(), "escaneo-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".html", "Informe HTML (*.html)|*.html", sb.ToString());
        }

        private static string WebUtilityEncode(string s) => WebUtility.HtmlEncode(s ?? "");

        // ---------------------------------------------------------------- ordenación

        private sealed class Sorter : IComparer
        {
            public readonly int Column;
            public readonly bool Asc;
            public Sorter(int col, bool asc) { Column = col; Asc = asc; }

            public int Compare(object x, object y)
            {
                var a = (ScanHost)((ListViewItem)x).Tag;
                var b = (ScanHost)((ListViewItem)y).Tag;
                int r;
                switch (Column)
                {
                    case 0: r = a.IpNum.CompareTo(b.IpNum); break;
                    case 1: r = (a.PingOk ? a.PingMs : 1e9).CompareTo(b.PingOk ? b.PingMs : 1e9); break;
                    case 8: r = a.OpenPorts.Count.CompareTo(b.OpenPorts.Count); break;
                    default:
                        r = string.Compare(((ListViewItem)x).SubItems[Column].Text, ((ListViewItem)y).SubItems[Column].Text, StringComparison.CurrentCultureIgnoreCase);
                        if (r == 0) r = a.IpNum.CompareTo(b.IpNum);
                        break;
                }
                return Asc ? r : -r;
            }
        }
    }
}
