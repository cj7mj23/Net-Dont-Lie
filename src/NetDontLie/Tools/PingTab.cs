using System;
using System.Drawing;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Ping continuo o con número de paquetes, con estadísticas y gráfica.</summary>
    public sealed class PingTab : UserControl
    {
        private readonly TextBox _host = new TextBox();
        private readonly NumericUpDown _interval = Theme.Num(100, 60000, 1000);
        private readonly NumericUpDown _size = Theme.Num(0, 65500, 32);
        private readonly NumericUpDown _timeout = Theme.Num(100, 30000, 2000);
        private readonly NumericUpDown _ttl = Theme.Num(1, 255, 128);
        private readonly NumericUpDown _count = Theme.Num(0, 1000000, 0);
        private readonly CheckBox _df = new CheckBox { Text = "No fragmentar", AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly CheckBox _v6 = new CheckBox { Text = "Preferir IPv6", AutoSize = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Button _start = Theme.Btn("Iniciar");
        private readonly ListView _list = Theme.List(("#", 55), ("Hora", 70), ("Respuesta de", 200), ("Bytes", 55), ("Tiempo", 80), ("TTL", 50), ("Estado", 200));
        private readonly Label _stats = new Label();
        private readonly Graph _graph = new Graph(300);
        private CancellationTokenSource _cts;
        private LatencyStats _st = new LatencyStats();
        private string _target;

        public PingTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;
            var bar = Theme.Bar();
            Theme.AddField(bar, "Destino", _host, 200);
            Theme.AddField(bar, "Intervalo ms", _interval, 70);
            Theme.AddField(bar, "Tamaño", _size, 65);
            Theme.AddField(bar, "Timeout ms", _timeout, 65);
            Theme.AddField(bar, "TTL", _ttl, 55);
            Theme.AddField(bar, "Cantidad (0=∞)", _count, 75);
            bar.Controls.Add(_df);
            bar.Controls.Add(_v6);
            bar.Controls.Add(_start);
            var clear = Theme.Btn("Limpiar");
            clear.Click += (s, e) => Clear();
            var save = Theme.Btn("Guardar…");
            save.Click += (s, e) => Theme.SaveText(FindForm(), "ping.csv", "CSV (*.csv)|*.csv|Texto (*.txt)|*.txt",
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

        public void StartFor(string host)
        {
            if (_cts != null) Toggle();
            _host.Text = host;
            Clear();
            Toggle();
        }

        private void Clear()
        {
            _list.Items.Clear();
            _graph.Clear();
            _st = new LatencyStats();
            UpdateStats();
        }

        private void Toggle()
        {
            if (_cts != null) { _cts.Cancel(); return; }
            var host = _host.Text.Trim();
            if (host.Length == 0) { _host.Focus(); return; }
            _cts = new CancellationTokenSource();
            _start.Text = "Detener";
            _ = Loop(host, _cts.Token);
        }

        private async Task Loop(string host, CancellationToken token)
        {
            try
            {
                IPAddress ip;
                try { ip = await NetInfo.ResolveAsync(host, _v6.Checked); }
                catch (Exception ex) { AddRow("-", "", "", "", "No se pudo resolver: " + ex.Message, Theme.Bad); return; }
                _target = host == ip.ToString() ? host : host + " [" + ip + "]";
                if (_list.Items.Count > 0) AddRow("", "", "", "", "— nueva sesión —", Theme.Muted);
                var count = (int)_count.Value;
                var buffer = new byte[(int)_size.Value];
                for (int i = 0; i < buffer.Length; i++) buffer[i] = (byte)('a' + i % 23);
                var opts = new PingOptions((int)_ttl.Value, _df.Checked);
                using (var ping = new Ping())
                {
                    for (int n = 1; !token.IsCancellationRequested && (count == 0 || n <= count); n++)
                    {
                        var t0 = DateTime.UtcNow;
                        try
                        {
                            var r = await ping.SendPingAsync(ip, (int)_timeout.Value, buffer, opts);
                            if (r.Status == IPStatus.Success)
                            {
                                _st.Add(r.RoundtripTime);
                                _graph.Push(r.RoundtripTime);
                                AddRow(n.ToString(), r.Address.ToString(), r.Buffer.Length.ToString(),
                                    (r.RoundtripTime < 1 ? "<1" : r.RoundtripTime.ToString()) + " ms",
                                    r.Options?.Ttl.ToString() ?? "", "Correcto", null);
                            }
                            else
                            {
                                _st.AddLoss();
                                _graph.Push(double.NaN);
                                AddRow(n.ToString(), r.Address?.ToString() == "0.0.0.0" ? "" : r.Address?.ToString() ?? "", "", "", "",
                                    StatusText(r.Status), Theme.Bad);
                            }
                        }
                        catch (Exception ex)
                        {
                            _st.AddLoss();
                            _graph.Push(double.NaN);
                            AddRow(n.ToString(), "", "", "", "", ex.InnerException?.Message ?? ex.Message, Theme.Bad);
                        }
                        UpdateStats();
                        var wait = (int)_interval.Value - (int)(DateTime.UtcNow - t0).TotalMilliseconds;
                        if (wait > 0) try { await Task.Delay(wait, token); } catch (TaskCanceledException) { }
                    }
                }
            }
            finally
            {
                _cts = null;
                _start.Text = "Iniciar";
            }
        }

        public static string StatusText(IPStatus s)
        {
            switch (s)
            {
                case IPStatus.TimedOut: return "Tiempo de espera agotado";
                case IPStatus.DestinationHostUnreachable: return "Host de destino inalcanzable";
                case IPStatus.DestinationNetworkUnreachable: return "Red de destino inalcanzable";
                case IPStatus.DestinationPortUnreachable: return "Puerto inalcanzable";
                case IPStatus.TtlExpired: return "TTL expirado en tránsito";
                case IPStatus.PacketTooBig: return "Paquete demasiado grande (necesita fragmentar)";
                case IPStatus.BadRoute: return "Ruta incorrecta";
                default: return s.ToString();
            }
        }

        private void AddRow(string n, string from, string bytes, string time, string ttl, string status, Color? color)
        {
            var it = new ListViewItem(new[] { n, Theme.Now(), from, bytes, time, ttl, status });
            if (color.HasValue) it.ForeColor = color.Value;
            AddItem(it);
        }

        private void AddRow(string n, string from, string bytes, string time, string status, Color color) =>
            AddRow(n, from, bytes, time, "", status, color);

        private void AddItem(ListViewItem it)
        {
            _list.BeginUpdate();
            _list.Items.Add(it);
            while (_list.Items.Count > 5000) _list.Items.RemoveAt(0);
            _list.EndUpdate();
            it.EnsureVisible();
        }

        private void UpdateStats()
        {
            var s = _st;
            _stats.Text = s.Sent == 0
                ? "Introduce un destino y pulsa Iniciar (Enter)."
                : $"{_target}   Enviados {s.Sent} · Recibidos {s.Received} · Pérdida {s.LossPct:0.#}%   " +
                  $"Mín {LatencyStats.Ms(s.Min)} · Med {LatencyStats.Ms(s.Avg)} · Máx {LatencyStats.Ms(s.Max)} ms · Jitter {LatencyStats.Ms(s.Jitter)} ms";
            _stats.ForeColor = s.Sent == 0 ? Theme.Muted : s.LossPct > 0 ? Theme.Bad : Theme.Fore;
        }
    }
}
