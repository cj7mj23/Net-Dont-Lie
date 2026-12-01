using System;
using System.Diagnostics;
using System.Drawing;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Test de puerto TCP continuo al estilo paping: mide el tiempo de conexión (handshake).</summary>
    public sealed class TcpingTab : UserControl
    {
        private readonly TextBox _host = new TextBox();
        private readonly NumericUpDown _port = Theme.Num(1, 65535, 443);
        private readonly NumericUpDown _interval = Theme.Num(100, 60000, 1000);
        private readonly NumericUpDown _timeout = Theme.Num(100, 30000, 2000);
        private readonly NumericUpDown _count = Theme.Num(0, 1000000, 0);
        private readonly CheckBox _v6 = new CheckBox { Text = "Preferir IPv6", AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Button _start = Theme.Btn("Iniciar");
        private readonly ListView _list = Theme.List(("#", 55), ("Hora", 70), ("Destino", 230), ("Tiempo", 90), ("Resultado", 320));
        private readonly Label _stats = new Label();
        private readonly Graph _graph = new Graph(300);
        private CancellationTokenSource _cts;
        private LatencyStats _st = new LatencyStats();
        private string _target;

        public TcpingTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;
            var bar = Theme.Bar();
            Theme.AddField(bar, "Destino", _host, 200);
            Theme.AddField(bar, "Puerto", _port, 70);
            Theme.AddField(bar, "Intervalo ms", _interval, 70);
            Theme.AddField(bar, "Timeout ms", _timeout, 65);
            Theme.AddField(bar, "Cantidad (0=∞)", _count, 75);
            bar.Controls.Add(_v6);
            bar.Controls.Add(_start);
            var common = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = Theme.S(150), Margin = Theme.Pad(6, 3, 3, 3) };
            common.Items.AddRange(new object[] { "Puertos comunes…", "22 SSH", "23 Telnet", "25 SMTP", "53 DNS", "80 HTTP", "110 POP3",
                "135 RPC", "139 NetBIOS", "143 IMAP", "443 HTTPS", "445 SMB", "465 SMTPS", "587 Submission", "993 IMAPS", "995 POP3S",
                "1433 SQL Server", "3306 MySQL", "3389 RDP", "5060 SIP", "5432 PostgreSQL", "5900 VNC", "8080 HTTP alt", "8443 HTTPS alt" });
            common.SelectedIndex = 0;
            common.SelectedIndexChanged += (s, e) =>
            {
                if (common.SelectedIndex > 0) _port.Value = int.Parse(common.SelectedItem.ToString().Split(' ')[0]);
            };
            bar.Controls.Add(common);
            var clear = Theme.Btn("Limpiar");
            clear.Click += (s, e) => Clear();
            var save = Theme.Btn("Guardar…");
            save.Click += (s, e) => Theme.SaveText(FindForm(), "tcping.csv", "CSV (*.csv)|*.csv|Texto (*.txt)|*.txt",
                Theme.ListToText(_list, ';') + Environment.NewLine + _stats.Text);
            bar.Controls.Add(clear);
            bar.Controls.Add(save);
            _start.Click += (s, e) => Toggle();
            _host.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; if (_cts == null) Toggle(); } };

            _stats.Tag = "semantic";
            _stats.Dock = DockStyle.Top;
            _stats.Height = Theme.S(26);
            _stats.Font = Theme.Bold;
            _stats.TextAlign = ContentAlignment.MiddleLeft;
            _stats.Padding = Theme.Pad(8, 0, 0, 0);
            _graph.Dock = DockStyle.Bottom;
            _graph.Height = Theme.S(120);
            _graph.AddSeries("ms", Theme.Down);
            _graph.Format = v => v.ToString("0") + " ms";
            _graph.MinScale = 10;
            Controls.Add(_list);
            Controls.Add(_graph);
            Controls.Add(_stats);
            Controls.Add(bar);
            UpdateStats();
        }

        private void Clear()
        {
            _list.Items.Clear();
            _graph.Clear();
            _st = new LatencyStats();
            UpdateStats();
        }

        /// <summary>Empieza un test continuo a host:puerto (desde otras pestañas).</summary>
        public void StartFor(string host, int port)
        {
            if (_cts != null) _cts.Cancel();
            _host.Text = host;
            if (port > 0) _port.Value = port;
            if (IsHandleCreated) BeginInvoke((Action)(() => { if (_cts == null) Toggle(); }));
            else if (_cts == null) Toggle();
        }

        private void Toggle()
        {
            if (_cts != null) { _cts.Cancel(); return; }
            var host = _host.Text.Trim();
            // Admite "host:puerto" (o "[ipv6]:puerto").
            var colon = host.LastIndexOf(':');
            if (colon > 0 && host.IndexOf(':') == colon && int.TryParse(host.Substring(colon + 1), out var p) && p > 0 && p < 65536)
            {
                _port.Value = p; host = host.Substring(0, colon); _host.Text = host;
            }
            else if (host.StartsWith("[") && host.Contains("]:"))
            {
                var end = host.IndexOf("]:");
                if (int.TryParse(host.Substring(end + 2), out p) && p > 0 && p < 65536)
                {
                    _port.Value = p; host = host.Substring(1, end - 1); _host.Text = host;
                }
            }
            if (host.Length == 0) { _host.Focus(); return; }
            _cts = new CancellationTokenSource();
            _start.Text = "Detener";
            _ = Loop(host, (int)_port.Value, _cts.Token);
        }

        private async Task Loop(string host, int port, CancellationToken token)
        {
            try
            {
                IPAddress ip;
                try { ip = await NetInfo.ResolveAsync(host, _v6.Checked); }
                catch (Exception ex) { Add("-", "", "", "No se pudo resolver: " + ex.Message, Theme.Bad); return; }
                var dest = (ip.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + ip + "]" : ip.ToString()) + ":" + port;
                _target = host == ip.ToString() ? dest : host + " (" + dest + ")";
                if (_list.Items.Count > 0) Add("", "", "", "— nueva sesión —", Theme.Muted);
                var count = (int)_count.Value;
                for (int n = 1; !token.IsCancellationRequested && (count == 0 || n <= count); n++)
                {
                    var t0 = DateTime.UtcNow;
                    var (ok, ms, msg) = await Probe(ip, port, (int)_timeout.Value);
                    if (ok)
                    {
                        _st.Add(ms);
                        _graph.Push(ms);
                        Add(n.ToString(), dest, ms.ToString("0.00") + " ms", "Conectado (TCP abierto)", Theme.OkText);
                    }
                    else
                    {
                        _st.AddLoss();
                        _graph.Push(double.NaN);
                        Add(n.ToString(), dest, "", msg, Theme.Bad);
                    }
                    UpdateStats();
                    var wait = (int)_interval.Value - (int)(DateTime.UtcNow - t0).TotalMilliseconds;
                    if (wait > 0) try { await Task.Delay(wait, token); } catch (TaskCanceledException) { }
                }
            }
            finally
            {
                _cts = null;
                _start.Text = "Iniciar";
            }
        }

        private static async Task<(bool ok, double ms, string msg)> Probe(IPAddress ip, int port, int timeout)
        {
            using (var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                sock.NoDelay = true;
                var sw = Stopwatch.StartNew();
                try
                {
                    var connect = Task.Factory.FromAsync(sock.BeginConnect, sock.EndConnect, new IPEndPoint(ip, port), null);
                    var done = await Task.WhenAny(connect, Task.Delay(timeout));
                    if (done != connect)
                    {
                        _ = connect.ContinueWith(t => { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return (false, 0, "Tiempo de espera agotado (filtrado o sin respuesta)");
                    }
                    await connect;
                    var ms = sw.Elapsed.TotalMilliseconds;
                    try { sock.Shutdown(SocketShutdown.Both); } catch { }
                    return (true, ms, null);
                }
                catch (SocketException ex)
                {
                    switch (ex.SocketErrorCode)
                    {
                        case SocketError.ConnectionRefused: return (false, 0, "Conexión rechazada (puerto cerrado) en " + sw.ElapsedMilliseconds + " ms");
                        case SocketError.HostUnreachable: return (false, 0, "Host inalcanzable");
                        case SocketError.NetworkUnreachable: return (false, 0, "Red inalcanzable");
                        case SocketError.TimedOut: return (false, 0, "Tiempo de espera agotado");
                        default: return (false, 0, ex.SocketErrorCode + ": " + ex.Message);
                    }
                }
                catch (Exception ex) { return (false, 0, ex.Message); }
            }
        }

        private void Add(string n, string dest, string time, string result, Color? color)
        {
            var it = new ListViewItem(new[] { n, Theme.Now(), dest, time, result });
            if (color.HasValue) it.ForeColor = color.Value;
            _list.BeginUpdate();
            _list.Items.Add(it);
            while (_list.Items.Count > 5000) _list.Items.RemoveAt(0);
            _list.EndUpdate();
            it.EnsureVisible();
        }

        private static string M2(double v) => double.IsNaN(v) ? "-" : v.ToString("0.00");

        private void UpdateStats()
        {
            var s = _st;
            _stats.Text = s.Sent == 0
                ? "Introduce destino y puerto (también vale host:puerto) y pulsa Iniciar."
                : $"{_target}   Intentos {s.Sent} · Conectados {s.Received} · Fallos {s.Sent - s.Received} ({s.LossPct:0.#}%)   " +
                  $"Mín {M2(s.Min)} · Med {M2(s.Avg)} · Máx {M2(s.Max)} ms · Jitter {LatencyStats.Ms(s.Jitter)} ms";
            _stats.ForeColor = s.Sent == 0 ? Theme.Muted : s.LossPct > 0 ? Theme.Bad : Theme.OkText;
        }
    }
}
